//! Thread-safe direct PTY input registry bypassing `HeadlessServer::run()`.
//!
//! `pane.input.stream` raw text frames and eligible local `pane.send_text`
//! requests (`bracketed == false`, unfenced) push keystrokes straight into the
//! pane's `PtyIoActor` channel without waiting on the single-threaded app loop,
//! while recording causally sequenced metadata updates (composer baseline, turn
//! origin, turn abort) into an `App`-owned ordered queue shared with every
//! `DirectInputTarget`.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(test)]
use std::sync::Condvar;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::{mpsc, Notify};

use crate::api::schema::InputSource;
use crate::events::{next_app_event_order_seq, AppEvent, AppEventSender};
use crate::pane::DirectInputHandle;
use crate::terminal::{TerminalId, TurnOrigin};

/// Maximum time a direct fast-path write waits for a full PTY input channel to
/// drain before surfacing `pane_send_failed` instead of immediately dropping
/// pipelined keystrokes on transient bursts.
const DIRECT_SEND_BACKPRESSURE_TIMEOUT: Duration = Duration::from_secs(2);
const DIRECT_SEND_BACKPRESSURE_INITIAL_STEP: Duration = Duration::from_millis(1);
const DIRECT_SEND_BACKPRESSURE_MAX_STEP: Duration = Duration::from_millis(16);

static NEXT_ATTACHMENT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectSendError {
    /// The pane runtime has exited, been replaced, or been shut down.
    Closed,
    /// The PTY input channel stayed full for the entire backpressure budget.
    Full,
    /// The server or input stream stopped while waiting on backpressure.
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GuardedDirectSendError {
    Send(DirectSendError),
    /// Caller authorization (e.g. an owner browser grant) was revoked or
    /// narrowed before the frame could be enqueued; carries the wire error line.
    Guard(String),
}

/// One causally sequenced metadata record (or contiguous burst on the same
/// runtime with zero intervening `AppEvent`s) produced by direct PTY writes.
///
/// Invariant: every integer in `first_seq..=last_seq` was allocated exclusively
/// for direct-input writes folded into this entry, so no `AppEvent` has an
/// `order_seq` in `[first_seq, last_seq]`.
#[derive(Debug, Clone)]
pub(crate) struct SequencedDirectInputMeta {
    pub(crate) first_seq: u64,
    pub(crate) last_seq: u64,
    pub(crate) terminal_id: TerminalId,
    pub(crate) handle: DirectInputHandle,
    pub(crate) composer_baseline: u64,
    pub(crate) wrote_input: bool,
    pub(crate) saw_mine_origin: bool,
    pub(crate) last_origin: Option<TurnOrigin>,
    pub(crate) aborted_at: Option<Instant>,
}

/// `App`-owned ordered queue of direct-input metadata shared across registry
/// replacements so retiring or replacing a `DirectInputRegistry` never drops or
/// strands pending metadata.
pub(crate) struct DirectInputMetaQueue {
    entries: Mutex<VecDeque<SequencedDirectInputMeta>>,
    has_entries: AtomicBool,
    notify: Arc<Notify>,
}

impl Default for DirectInputMetaQueue {
    fn default() -> Self {
        Self {
            entries: Mutex::new(VecDeque::new()),
            has_entries: AtomicBool::new(false),
            notify: Arc::new(Notify::new()),
        }
    }
}

impl DirectInputMetaQueue {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn notify(&self) -> Arc<Notify> {
        Arc::clone(&self.notify)
    }

    pub(crate) fn notify_overflow(&self) {
        self.notify.notify_one();
    }

    pub(crate) fn has_entries(&self) -> bool {
        self.has_entries.load(Ordering::Acquire)
    }

    /// Record an accepted direct input write in strict causal `order_seq` order.
    ///
    /// Consecutive writes to the exact same runtime with zero intervening
    /// `AppEvent`s (`back.last_seq + 1 == seq`) coalesce in O(1) without ever
    /// crossing a state-change boundary. Returns `Some(seq)` when a new entry
    /// was pushed and needs a wake on `event_tx`, or `None` when folded into an
    /// existing entry whose wake/notify is already pending.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push(
        &self,
        terminal_id: &TerminalId,
        handle: &DirectInputHandle,
        composer_baseline: u64,
        wrote_input: bool,
        origin: Option<TurnOrigin>,
        aborted_at: Option<Instant>,
    ) -> Option<u64> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let seq = next_app_event_order_seq();
        if let Some(back) = entries.back_mut() {
            if back.last_seq + 1 == seq
                && &back.terminal_id == terminal_id
                && back.handle.same_runtime(handle)
            {
                back.last_seq = seq;
                back.composer_baseline = composer_baseline;
                back.wrote_input |= wrote_input;
                if let Some(origin) = origin {
                    if origin == TurnOrigin::Mine {
                        back.saw_mine_origin = true;
                    }
                    back.last_origin = Some(origin);
                }
                if let Some(at) = aborted_at {
                    back.aborted_at = Some(at);
                }
                return None;
            }
        }
        entries.push_back(SequencedDirectInputMeta {
            first_seq: seq,
            last_seq: seq,
            terminal_id: terminal_id.clone(),
            handle: handle.clone(),
            composer_baseline,
            wrote_input,
            saw_mine_origin: origin == Some(TurnOrigin::Mine),
            last_origin: origin,
            aborted_at,
        });
        self.has_entries.store(true, Ordering::Release);
        Some(seq)
    }

    /// Drain all entries causally at or before `up_to_seq`, leaving any later
    /// entries untouched for subsequent events.
    pub(crate) fn drain_up_to(&self, up_to_seq: u64) -> Vec<SequencedDirectInputMeta> {
        if !self.has_entries() {
            return Vec::new();
        }
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let mut drained = Vec::new();
        while entries
            .front()
            .is_some_and(|entry| entry.first_seq <= up_to_seq)
        {
            if let Some(entry) = entries.pop_front() {
                drained.push(entry);
            }
        }
        self.has_entries
            .store(!entries.is_empty(), Ordering::Release);
        drained
    }
}

pub(crate) struct DirectInputTarget {
    terminal_id: TerminalId,
    handle: DirectInputHandle,
    event_tx: AppEventSender,
    meta_queue: Arc<DirectInputMetaQueue>,
    #[cfg(test)]
    backpressure_attempts: (Mutex<usize>, Condvar),
}

impl std::fmt::Debug for DirectInputTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectInputTarget")
            .field("terminal_id", &self.terminal_id)
            .field("alive", &self.handle.is_alive())
            .finish_non_exhaustive()
    }
}

impl DirectInputTarget {
    pub(crate) fn new(
        terminal_id: TerminalId,
        handle: DirectInputHandle,
        event_tx: AppEventSender,
        meta_queue: Arc<DirectInputMetaQueue>,
    ) -> Arc<Self> {
        Arc::new(Self {
            terminal_id,
            handle,
            event_tx,
            meta_queue,
            #[cfg(test)]
            backpressure_attempts: (Mutex::new(0), Condvar::new()),
        })
    }

    #[cfg(test)]
    pub(crate) fn wait_for_backpressure_attempt(
        &self,
        min_attempts: usize,
        timeout: Duration,
    ) -> bool {
        let (lock, cv) = &self.backpressure_attempts;
        let deadline = Instant::now() + timeout;
        let mut count = lock.lock().unwrap_or_else(PoisonError::into_inner);
        while *count < min_attempts {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            let (guard, result) = cv
                .wait_timeout(count, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            count = guard;
            if result.timed_out() {
                return *count >= min_attempts;
            }
        }
        true
    }

    pub(crate) fn terminal_id(&self) -> &TerminalId {
        &self.terminal_id
    }

    pub(crate) fn handle(&self) -> &DirectInputHandle {
        &self.handle
    }

    pub(crate) fn is_alive(&self) -> bool {
        self.handle.is_alive()
    }

    /// Push raw text directly into the pane's PTY actor, waiting briefly on
    /// transient channel backpressure, and queue a causally ordered metadata
    /// update for `App`.
    #[cfg(test)]
    pub(crate) fn send_text(
        self: &Arc<Self>,
        text: &str,
        input_source: Option<InputSource>,
        running: Option<&AtomicBool>,
        stream_active: Option<&AtomicBool>,
    ) -> Result<(), DirectSendError> {
        self.send_text_with_timeout(
            text,
            input_source,
            running,
            stream_active,
            DIRECT_SEND_BACKPRESSURE_TIMEOUT,
        )
    }

    pub(crate) fn send_text_guarded(
        self: &Arc<Self>,
        text: &str,
        input_source: Option<InputSource>,
        running: Option<&AtomicBool>,
        stream_active: Option<&AtomicBool>,
        guard: Option<&mut (dyn FnMut() -> Option<String> + '_)>,
    ) -> Result<(), GuardedDirectSendError> {
        self.send_text_with_timeout_guarded(
            text,
            input_source,
            running,
            stream_active,
            DIRECT_SEND_BACKPRESSURE_TIMEOUT,
            guard,
        )
    }

    #[cfg(test)]
    pub(crate) fn send_text_with_timeout(
        self: &Arc<Self>,
        text: &str,
        input_source: Option<InputSource>,
        running: Option<&AtomicBool>,
        stream_active: Option<&AtomicBool>,
        backpressure_timeout: Duration,
    ) -> Result<(), DirectSendError> {
        match self.send_text_with_timeout_guarded(
            text,
            input_source,
            running,
            stream_active,
            backpressure_timeout,
            None,
        ) {
            Ok(()) => Ok(()),
            Err(GuardedDirectSendError::Send(err)) => Err(err),
            Err(GuardedDirectSendError::Guard(_)) => unreachable!("unguarded send has no guard"),
        }
    }

    pub(crate) fn send_text_with_timeout_guarded(
        self: &Arc<Self>,
        text: &str,
        input_source: Option<InputSource>,
        running: Option<&AtomicBool>,
        stream_active: Option<&AtomicBool>,
        backpressure_timeout: Duration,
        mut guard: Option<&mut (dyn FnMut() -> Option<String> + '_)>,
    ) -> Result<(), GuardedDirectSendError> {
        if !self.handle.is_alive() {
            return Err(GuardedDirectSendError::Send(DirectSendError::Closed));
        }

        let aborts_turn = crate::app::api_text_aborts_turn(text);
        let wrote_input = !text.is_empty();
        let mut bytes = Bytes::from(text.to_owned());

        let deadline = Instant::now() + backpressure_timeout;
        let mut backoff = DIRECT_SEND_BACKPRESSURE_INITIAL_STEP;
        let composer_baseline = loop {
            if !self.handle.is_alive() {
                return Err(GuardedDirectSendError::Send(DirectSendError::Closed));
            }
            if let Some(check) = guard.as_deref_mut() {
                if let Some(rejection) = check() {
                    return Err(GuardedDirectSendError::Guard(rejection));
                }
            }
            // Capture the screen-sequence baseline immediately before each
            // enqueue attempt so backpressure retries do not record a stale
            // baseline from before earlier screen output arrived.
            let baseline = self.handle.detection_content_seq();
            match self.handle.try_send_bytes(bytes) {
                Ok(()) => break baseline,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(GuardedDirectSendError::Send(DirectSendError::Closed));
                }
                Err(mpsc::error::TrySendError::Full(unsent)) => {
                    bytes = unsent;
                    #[cfg(test)]
                    {
                        let (lock, cv) = &self.backpressure_attempts;
                        let mut count = lock.lock().unwrap_or_else(PoisonError::into_inner);
                        *count += 1;
                        cv.notify_all();
                    }
                    if running.is_some_and(|flag| !flag.load(Ordering::Relaxed))
                        || stream_active.is_some_and(|flag| !flag.load(Ordering::Acquire))
                    {
                        return Err(GuardedDirectSendError::Send(DirectSendError::Cancelled));
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(GuardedDirectSendError::Send(DirectSendError::Full));
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    std::thread::sleep(backoff.min(remaining));
                    backoff = (backoff * 2).min(DIRECT_SEND_BACKPRESSURE_MAX_STEP);
                }
            }
        };

        self.enqueue_meta(composer_baseline, wrote_input, input_source, aborts_turn);
        Ok(())
    }

    fn enqueue_meta(
        &self,
        composer_baseline: u64,
        wrote_input: bool,
        input_source: Option<InputSource>,
        aborts_turn: bool,
    ) {
        let origin = wrote_input.then(|| crate::app::input_origin(input_source));
        let aborted_at = aborts_turn.then(Instant::now);
        if let Some(seq) = self.meta_queue.push(
            &self.terminal_id,
            &self.handle,
            composer_baseline,
            wrote_input,
            origin,
            aborted_at,
        ) {
            if self
                .event_tx
                .try_send_with_seq(seq, AppEvent::DirectInputMeta { up_to_seq: seq })
                .is_err()
            {
                self.meta_queue.notify_overflow();
            }
        }
    }
}

enum AttachmentSlot {
    /// Reserved while `pane.input.stream` waits on `PaneInputStreamOpen`.
    /// Removed on timeout/failure so a late open never leaks a target ref.
    Pending,
    Ready(Arc<DirectInputTarget>),
}

/// Per-server direct-input registry shared between `App` (writer) and API
/// connection threads (readers).
#[derive(Default)]
pub(crate) struct DirectInputRegistry {
    panes: RwLock<HashMap<String, Arc<DirectInputTarget>>>,
    targets: RwLock<HashMap<TerminalId, Arc<DirectInputTarget>>>,
    attachments: RwLock<HashMap<u64, AttachmentSlot>>,
}

impl Drop for DirectInputRegistry {
    fn drop(&mut self) {
        self.retire();
    }
}

impl DirectInputRegistry {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Clear all registered routes and pending stream attachments (used on
    /// registry replacement and drop). Pending direct-input metadata lives in
    /// `App`'s `DirectInputMetaQueue` and survives registry replacement intact.
    pub(crate) fn retire(&self) {
        self.panes
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.targets
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.attachments
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Replace all terminal and public-pane routes in one pass (used when
    /// seeding a fresh registry from live workspaces).
    pub(crate) fn replace_routes(
        &self,
        targets: HashMap<TerminalId, Arc<DirectInputTarget>>,
        panes: HashMap<String, Arc<DirectInputTarget>>,
    ) {
        *self.targets.write().unwrap_or_else(PoisonError::into_inner) = targets;
        *self.panes.write().unwrap_or_else(PoisonError::into_inner) = panes;
    }

    /// Reserve a pending attachment slot for an in-flight `pane.input.stream`
    /// open handshake. If the open times out or fails before the app runs it,
    /// `remove_attachment` clears the reservation and any late
    /// `register_attachment` becomes a no-op instead of leaking a target ref.
    pub(crate) fn reserve_attachment(&self) -> u64 {
        let id = NEXT_ATTACHMENT_ID.fetch_add(1, Ordering::Relaxed);
        self.attachments
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, AttachmentSlot::Pending);
        id
    }

    #[cfg(test)]
    pub(crate) fn register_pane(&self, public_pane_id: String, target: Arc<DirectInputTarget>) {
        self.targets
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(target.terminal_id().clone(), Arc::clone(&target));
        let mut panes = self.panes.write().unwrap_or_else(PoisonError::into_inner);
        panes.insert(public_pane_id, target);
    }

    /// Publish one canonical `DirectInputTarget` for a terminal under all of
    /// its current public pane IDs (canonical ID plus any aliases pointing at
    /// that pane), removing stale IDs previously mapped to the same terminal.
    pub(crate) fn publish_terminal_routes(
        &self,
        target: Arc<DirectInputTarget>,
        public_pane_ids: &[String],
    ) {
        let terminal_id = target.terminal_id().clone();
        self.targets
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(terminal_id.clone(), Arc::clone(&target));
        let mut panes = self.panes.write().unwrap_or_else(PoisonError::into_inner);
        panes.retain(|id, existing| {
            existing.terminal_id() != &terminal_id
                || public_pane_ids.iter().any(|wanted| wanted == id)
        });
        for id in public_pane_ids {
            panes.insert(id.clone(), Arc::clone(&target));
        }
    }

    /// Look up the canonical live target for a terminal so route updates and
    /// `pane.input.stream` attachments reuse one `Arc<DirectInputTarget>` per
    /// runtime.
    pub(crate) fn lookup_terminal(
        &self,
        terminal_id: &TerminalId,
    ) -> Option<Arc<DirectInputTarget>> {
        let target = {
            let targets = self.targets.read().unwrap_or_else(PoisonError::into_inner);
            targets.get(terminal_id).cloned()
        }?;
        if target.is_alive() {
            return Some(target);
        }
        let mut targets = self.targets.write().unwrap_or_else(PoisonError::into_inner);
        if targets
            .get(terminal_id)
            .is_some_and(|existing| !existing.is_alive())
        {
            targets.remove(terminal_id);
        }
        None
    }

    pub(crate) fn unregister_pane_if_target(
        &self,
        public_pane_id: &str,
        expected: &Arc<DirectInputTarget>,
    ) -> bool {
        let mut panes = self.panes.write().unwrap_or_else(PoisonError::into_inner);
        if panes
            .get(public_pane_id)
            .is_some_and(|existing| Arc::ptr_eq(existing, expected))
        {
            panes.remove(public_pane_id);
            return true;
        }
        false
    }

    pub(crate) fn unregister_terminal(&self, terminal_id: &TerminalId) {
        self.targets
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(terminal_id);
        let mut panes = self.panes.write().unwrap_or_else(PoisonError::into_inner);
        panes.retain(|_, target| target.terminal_id() != terminal_id && target.is_alive());
    }

    pub(crate) fn lookup_pane(&self, pane_id: &str) -> Option<Arc<DirectInputTarget>> {
        let target = {
            let panes = self.panes.read().unwrap_or_else(PoisonError::into_inner);
            panes.get(pane_id).cloned()
        }?;
        if target.is_alive() {
            return Some(target);
        }
        let mut panes = self.panes.write().unwrap_or_else(PoisonError::into_inner);
        if panes
            .get(pane_id)
            .is_some_and(|existing| !existing.is_alive())
        {
            panes.remove(pane_id);
        }
        None
    }

    /// Populate a previously reserved attachment slot. Returns `false` and drops
    /// `target` if the reservation was already cancelled (e.g. timed-out open).
    pub(crate) fn register_attachment(
        &self,
        attachment_id: u64,
        target: Arc<DirectInputTarget>,
    ) -> bool {
        let mut attachments = self
            .attachments
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(slot) = attachments.get_mut(&attachment_id) else {
            return false;
        };
        if !matches!(slot, AttachmentSlot::Pending) {
            return false;
        }
        *slot = AttachmentSlot::Ready(target);
        true
    }

    pub(crate) fn take_attachment(&self, attachment_id: u64) -> Option<Arc<DirectInputTarget>> {
        let slot = self
            .attachments
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&attachment_id)?;
        match slot {
            AttachmentSlot::Ready(target) => target.is_alive().then_some(target),
            AttachmentSlot::Pending => None,
        }
    }

    pub(crate) fn remove_attachment(&self, attachment_id: u64) {
        self.attachments
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&attachment_id);
    }

    #[cfg(test)]
    pub(crate) fn attachment_count_for_test(&self) -> usize {
        self.attachments
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::app_event_channel;

    #[test]
    fn dropping_or_retiring_registry_drops_targets_while_preserving_app_meta_queue() {
        let (pty_tx, mut pty_rx) = mpsc::channel::<Bytes>(4);
        let (event_tx, _event_rx) = app_event_channel(1);
        // Saturate event_tx so direct input overflows the wake channel.
        event_tx
            .try_send(AppEvent::UpdateReady {
                version: "1.0.0".into(),
                install_command: "herdr update".into(),
            })
            .unwrap();
        let alive = Arc::new(AtomicBool::new(true));
        let meta_queue = DirectInputMetaQueue::new();
        let registry = DirectInputRegistry::new();
        let target = DirectInputTarget::new(
            TerminalId::from_persisted("t_cycle".into()),
            DirectInputHandle::test_from_channel(pty_tx, alive),
            event_tx,
            Arc::clone(&meta_queue),
        );
        let weak_target = Arc::downgrade(&target);
        registry.register_pane("w1:p1".into(), Arc::clone(&target));
        target
            .send_text("x", Some(InputSource::App), None, None)
            .unwrap();
        assert_eq!(pty_rx.try_recv().unwrap(), Bytes::from_static(b"x"));
        assert!(meta_queue.has_entries());

        drop(target);
        assert_eq!(weak_target.strong_count(), 2); // targets + panes maps only (no cycle)

        // Dropping the registry must drop the target completely while preserving
        // its queued metadata inside the App-owned `DirectInputMetaQueue`.
        drop(registry);
        assert_eq!(
            weak_target.strong_count(),
            0,
            "dropping DirectInputRegistry with pending metadata must not retain targets via Arc cycle"
        );
        assert!(weak_target.upgrade().is_none());
        let drained = meta_queue.drain_up_to(u64::MAX);
        assert_eq!(drained.len(), 1);
        assert!(drained[0].saw_mine_origin);
    }

    #[test]
    fn unregister_pane_if_target_does_not_evict_replacement_route() {
        let (pty_tx_old, _pty_rx_old) = mpsc::channel::<Bytes>(4);
        let (pty_tx_new, _pty_rx_new) = mpsc::channel::<Bytes>(4);
        let (event_tx, _event_rx) = app_event_channel(4);
        let meta_queue = DirectInputMetaQueue::new();
        let terminal_id = TerminalId::from_persisted("t_replace".into());
        let old_target = DirectInputTarget::new(
            terminal_id.clone(),
            DirectInputHandle::test_from_channel(pty_tx_old, Arc::new(AtomicBool::new(false))),
            event_tx.clone(),
            Arc::clone(&meta_queue),
        );
        let new_target = DirectInputTarget::new(
            terminal_id,
            DirectInputHandle::test_from_channel(pty_tx_new, Arc::new(AtomicBool::new(true))),
            event_tx,
            meta_queue,
        );
        let registry = DirectInputRegistry::new();
        registry.publish_terminal_routes(Arc::clone(&old_target), &["w1:p1".into()]);
        registry.publish_terminal_routes(Arc::clone(&new_target), &["w1:p1".into()]);

        // Stale closed target must NEVER evict the newer replacement route.
        assert!(!registry.unregister_pane_if_target("w1:p1", &old_target));
        let current = registry
            .lookup_pane("w1:p1")
            .expect("replacement route must remain registered");
        assert!(Arc::ptr_eq(&current, &new_target));

        // Matching current target removes the route cleanly.
        assert!(registry.unregister_pane_if_target("w1:p1", &new_target));
        assert!(registry.lookup_pane("w1:p1").is_none());
    }

    #[test]
    fn backpressure_retry_records_composer_baseline_from_accepted_attempt() {
        let (pty_tx, mut pty_rx) = mpsc::channel::<Bytes>(1);
        pty_tx.try_send(Bytes::from_static(b"prefill")).unwrap();
        let alive = Arc::new(AtomicBool::new(true));
        let content_seq = Arc::new(AtomicU64::new(10));
        let (event_tx, _event_rx) = app_event_channel(4);
        let meta_queue = DirectInputMetaQueue::new();
        let target = DirectInputTarget::new(
            TerminalId::from_persisted("t_baseline".into()),
            DirectInputHandle::test_from_channel_with_content_seq(
                pty_tx,
                alive,
                Arc::clone(&content_seq),
            ),
            event_tx,
            Arc::clone(&meta_queue),
        );

        let sender_target = Arc::clone(&target);
        let sender = std::thread::spawn(move || {
            sender_target.send_text_with_timeout(
                "hello",
                Some(InputSource::App),
                None,
                None,
                Duration::from_secs(2),
            )
        });

        assert!(
            target.wait_for_backpressure_attempt(1, Duration::from_secs(2)),
            "expected send_text to enter backpressure retry"
        );
        // Advance screen content sequence WHILE backpressured, before freeing space.
        content_seq.store(42, Ordering::Release);
        assert_eq!(pty_rx.try_recv().unwrap(), Bytes::from_static(b"prefill"));

        sender.join().unwrap().unwrap();
        assert_eq!(pty_rx.try_recv().unwrap(), Bytes::from_static(b"hello"));

        let drained = meta_queue.drain_up_to(u64::MAX);
        assert_eq!(drained.len(), 1);
        assert_eq!(
            drained[0].composer_baseline, 42,
            "composer baseline must be sampled on the accepted enqueue attempt, not before backpressure"
        );
    }
}
