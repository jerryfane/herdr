//! Thread-safe direct PTY input registry bypassing `HeadlessServer::run()`.
//!
//! `pane.input.stream` raw text frames and eligible local `pane.send_text`
//! requests (`bracketed == false`, unfenced) push keystrokes straight into the
//! pane's `PtyIoActor` channel without waiting on the single-threaded app loop,
//! while coalescing lightweight metadata updates (composer baseline, turn
//! origin, turn abort) back onto `App` via a non-blocking `AppEvent`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::{mpsc, Notify};

use crate::api::schema::InputSource;
use crate::events::AppEvent;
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

#[derive(Debug, Clone)]
pub(crate) struct PendingDirectInputMeta {
    pub(crate) composer_baseline: u64,
    pub(crate) wrote_input: bool,
    pub(crate) saw_mine_origin: bool,
    pub(crate) last_origin: Option<TurnOrigin>,
    pub(crate) aborted_at: Option<Instant>,
}

#[derive(Default)]
struct PendingMetaState {
    meta: Option<PendingDirectInputMeta>,
    queued_in_registry: bool,
}

struct PendingMetaQueue {
    dirty: AtomicBool,
    targets: Mutex<Vec<Weak<DirectInputTarget>>>,
    notify: Arc<Notify>,
}

impl Default for PendingMetaQueue {
    fn default() -> Self {
        Self {
            dirty: AtomicBool::new(false),
            targets: Mutex::new(Vec::new()),
            notify: Arc::new(Notify::new()),
        }
    }
}

pub(crate) struct DirectInputTarget {
    terminal_id: TerminalId,
    handle: DirectInputHandle,
    event_tx: mpsc::Sender<AppEvent>,
    pending_meta: Mutex<PendingMetaState>,
    meta_queued: AtomicBool,
    pending_queue: Mutex<Weak<PendingMetaQueue>>,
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
        event_tx: mpsc::Sender<AppEvent>,
    ) -> Arc<Self> {
        Arc::new(Self {
            terminal_id,
            handle,
            event_tx,
            pending_meta: Mutex::new(PendingMetaState::default()),
            meta_queued: AtomicBool::new(false),
            pending_queue: Mutex::new(Weak::new()),
        })
    }

    fn attach_pending_queue(self: &Arc<Self>, queue: &Arc<PendingMetaQueue>) {
        {
            let mut slot = self
                .pending_queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *slot = Arc::downgrade(queue);
        }
        let needs_overflow = {
            let pending = self
                .pending_meta
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            pending.meta.is_some()
                && !pending.queued_in_registry
                && !self.meta_queued.load(Ordering::Acquire)
        };
        if needs_overflow {
            self.enqueue_overflow_meta();
        }
    }

    fn enqueue_overflow_meta(self: &Arc<Self>) {
        let queue = self
            .pending_queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade();
        let Some(queue) = queue else {
            return;
        };
        let mut pending = self
            .pending_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if pending.meta.is_some() && !pending.queued_in_registry {
            pending.queued_in_registry = true;
            let mut targets = queue.targets.lock().unwrap_or_else(PoisonError::into_inner);
            targets.push(Arc::downgrade(self));
            queue.dirty.store(true, Ordering::Release);
            queue.notify.notify_one();
        }
    }

    /// Re-enqueue an overflowed `AppEvent::DirectInputMeta` notice at the back
    /// of `event_tx` once space opens up so earlier queued internal events
    /// (such as a `Working -> Idle` turn completion) still run first.
    pub(crate) fn requeue_overflow_to_event_channel(self: &Arc<Self>) {
        let has_meta = {
            let pending = self
                .pending_meta
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            pending.meta.is_some()
        };
        if !has_meta {
            return;
        }
        if self
            .meta_queued
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
            && self
                .event_tx
                .try_send(AppEvent::DirectInputMeta {
                    target: Arc::clone(self),
                })
                .is_err()
        {
            self.meta_queued.store(false, Ordering::Release);
            self.enqueue_overflow_meta();
        }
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
    /// transient channel backpressure, and queue a coalesced non-blocking
    /// metadata update for `App`.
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

        let composer_baseline = self.handle.detection_content_seq();
        let aborts_turn = crate::app::api_text_aborts_turn(text);
        let wrote_input = !text.is_empty();
        let mut bytes = Bytes::from(text.to_owned());

        let deadline = Instant::now() + backpressure_timeout;
        let mut backoff = DIRECT_SEND_BACKPRESSURE_INITIAL_STEP;
        loop {
            if !self.handle.is_alive() {
                return Err(GuardedDirectSendError::Send(DirectSendError::Closed));
            }
            if let Some(check) = guard.as_deref_mut() {
                if let Some(rejection) = check() {
                    return Err(GuardedDirectSendError::Guard(rejection));
                }
            }
            match self.handle.try_send_bytes(bytes) {
                Ok(()) => break,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(GuardedDirectSendError::Send(DirectSendError::Closed));
                }
                Err(mpsc::error::TrySendError::Full(unsent)) => {
                    bytes = unsent;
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
        }

        self.enqueue_meta(composer_baseline, wrote_input, input_source, aborts_turn);
        Ok(())
    }

    fn enqueue_meta(
        self: &Arc<Self>,
        composer_baseline: u64,
        wrote_input: bool,
        input_source: Option<InputSource>,
        aborts_turn: bool,
    ) {
        let origin = wrote_input.then(|| crate::app::input_origin(input_source));
        let aborted_at = aborts_turn.then(Instant::now);
        {
            let mut pending = self
                .pending_meta
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match pending.meta.as_mut() {
                Some(existing) => {
                    existing.composer_baseline = composer_baseline;
                    existing.wrote_input |= wrote_input;
                    if let Some(origin) = origin {
                        if origin == TurnOrigin::Mine {
                            existing.saw_mine_origin = true;
                        }
                        existing.last_origin = Some(origin);
                    }
                    if let Some(at) = aborted_at {
                        existing.aborted_at = Some(at);
                    }
                }
                None => {
                    pending.meta = Some(PendingDirectInputMeta {
                        composer_baseline,
                        wrote_input,
                        saw_mine_origin: origin == Some(TurnOrigin::Mine),
                        last_origin: origin,
                        aborted_at,
                    });
                }
            }
        }
        if self
            .meta_queued
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
            && self
                .event_tx
                .try_send(AppEvent::DirectInputMeta {
                    target: Arc::clone(self),
                })
                .is_err()
        {
            self.meta_queued.store(false, Ordering::Release);
            // Only record in the overflow queue when `event_tx` could not
            // accept an ordered `AppEvent::DirectInputMeta` wake.
            self.enqueue_overflow_meta();
        }
    }

    /// Take any coalesced metadata written since the last app-loop drain.
    pub(crate) fn take_pending_meta(&self) -> Option<PendingDirectInputMeta> {
        let mut pending = self
            .pending_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let taken = pending.meta.take();
        pending.queued_in_registry = false;
        self.meta_queued.store(false, Ordering::Release);
        taken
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
    pending_meta: Arc<PendingMetaQueue>,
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

    /// Clear all registered routes, attachments, and overflow metadata
    /// references (used on registry replacement and drop).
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
        let mut targets = self
            .pending_meta
            .targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        targets.clear();
        self.pending_meta.dirty.store(false, Ordering::Release);
    }

    pub(crate) fn meta_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.pending_meta.notify)
    }

    pub(crate) fn has_pending_meta(&self) -> bool {
        self.pending_meta.dirty.load(Ordering::Acquire)
    }

    pub(crate) fn drain_pending_meta(&self) -> Vec<Arc<DirectInputTarget>> {
        if !self.has_pending_meta() {
            return Vec::new();
        }
        let raw = {
            let mut targets = self
                .pending_meta
                .targets
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.pending_meta.dirty.store(false, Ordering::Release);
            std::mem::take(&mut *targets)
        };
        let mut drained = Vec::with_capacity(raw.len());
        for weak in raw {
            let Some(target) = weak.upgrade() else {
                continue;
            };
            let mut pending = target
                .pending_meta
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if pending.queued_in_registry {
                pending.queued_in_registry = false;
                drop(pending);
                drained.push(target);
            }
        }
        drained
    }

    /// Replace all terminal and public-pane routes in one pass (used when
    /// seeding a fresh registry from live workspaces).
    pub(crate) fn replace_routes(
        &self,
        targets: HashMap<TerminalId, Arc<DirectInputTarget>>,
        panes: HashMap<String, Arc<DirectInputTarget>>,
    ) {
        for target in targets.values() {
            target.attach_pending_queue(&self.pending_meta);
        }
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
        target.attach_pending_queue(&self.pending_meta);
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
        target.attach_pending_queue(&self.pending_meta);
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
        target.attach_pending_queue(&self.pending_meta);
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

    #[test]
    fn dropping_or_retiring_registry_with_pending_meta_drops_targets() {
        let (pty_tx, mut pty_rx) = mpsc::channel::<Bytes>(4);
        let (event_tx, _event_rx) = mpsc::channel::<AppEvent>(1);
        // Saturate event_tx so direct input overflows into PendingMetaQueue.
        event_tx
            .try_send(AppEvent::UpdateReady {
                version: "1.0.0".into(),
                install_command: "herdr update".into(),
            })
            .unwrap();
        let alive = Arc::new(AtomicBool::new(true));
        let registry = DirectInputRegistry::new();
        let target = DirectInputTarget::new(
            TerminalId::from_persisted("t_cycle".into()),
            DirectInputHandle::test_from_channel(pty_tx, alive),
            event_tx,
        );
        let weak_target = Arc::downgrade(&target);
        registry.register_pane("w1:p1".into(), Arc::clone(&target));
        target
            .send_text("x", Some(InputSource::App), None, None)
            .unwrap();
        assert_eq!(pty_rx.try_recv().unwrap(), Bytes::from_static(b"x"));
        assert!(registry.has_pending_meta());

        drop(target);
        assert_eq!(weak_target.strong_count(), 2); // targets + panes maps only (no cycle)

        // Dropping the registry without draining PendingMetaQueue must drop the target completely.
        drop(registry);
        assert_eq!(
            weak_target.strong_count(),
            0,
            "dropping DirectInputRegistry with pending overflow metadata must not retain targets via Arc cycle"
        );
        assert!(weak_target.upgrade().is_none());
    }

    #[test]
    fn unregister_pane_if_target_does_not_evict_replacement_route() {
        let (pty_tx_old, _pty_rx_old) = mpsc::channel::<Bytes>(4);
        let (pty_tx_new, _pty_rx_new) = mpsc::channel::<Bytes>(4);
        let (event_tx, _event_rx) = mpsc::channel::<AppEvent>(4);
        let terminal_id = TerminalId::from_persisted("t_replace".into());
        let old_target = DirectInputTarget::new(
            terminal_id.clone(),
            DirectInputHandle::test_from_channel(pty_tx_old, Arc::new(AtomicBool::new(false))),
            event_tx.clone(),
        );
        let new_target = DirectInputTarget::new(
            terminal_id,
            DirectInputHandle::test_from_channel(pty_tx_new, Arc::new(AtomicBool::new(true))),
            event_tx,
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
}
