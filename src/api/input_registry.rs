//! Thread-safe direct PTY input registry bypassing `HeadlessServer::run()`.
//!
//! `pane.input.stream` raw text frames and eligible local `pane.send_text`
//! requests (`bracketed == false`, unfenced) push keystrokes straight into the
//! pane's `PtyIoActor` channel without waiting on the single-threaded app loop,
//! while recording causally sequenced metadata updates (composer baseline, turn
//! origin, turn abort) into an `App`-owned ordered queue shared with every
//! `DirectInputTarget`.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
#[cfg(test)]
use std::sync::Condvar;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::{mpsc, Notify};

use crate::api::schema::InputSource;
use crate::app::creation::{ByteZeroAttributionPayload, ByteZeroAttributionQueue};
use crate::events::{
    current_app_event_order_seq, next_app_event_order_seq, AppEvent, AppEventSender,
};
use crate::pane::DirectInputHandle;
use crate::terminal::{TerminalId, TurnOrigin};

/// Maximum time a direct fast-path write waits for a full PTY input channel to
/// drain before surfacing `pane_send_failed` instead of immediately dropping
/// pipelined keystrokes on transient bursts.
const DIRECT_SEND_BACKPRESSURE_TIMEOUT: Duration = Duration::from_secs(2);
const DIRECT_SEND_BACKPRESSURE_INITIAL_STEP: Duration = Duration::from_millis(1);
const DIRECT_SEND_BACKPRESSURE_MAX_STEP: Duration = Duration::from_millis(16);

/// Maximum distinct non-coalesced direct-input metadata records retained while
/// the main `App` loop is stalled. Beyond this bound, new direct writes that
/// cannot coalesce into the back entry backpressure as `Full` BEFORE touching
/// the PTY so metadata for accepted writes is never dropped and memory stays
/// strictly bounded.
const MAX_PENDING_DIRECT_INPUT_META: usize = 4096;

const META_STATE_IN_FLIGHT: u8 = 1 << 0;
const META_STATE_HAS_ENTRIES: u8 = 1 << 1;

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

/// Per-write byte-0 synchronization slot linking a direct PTY write to the
/// serialized PTY writer's monotonic `write_seq` timeline.
pub(crate) enum DirectWriteSeqSlot {
    /// Byte 0 has not written yet and `apply_direct_input_meta` has not run yet.
    Pending,
    /// Byte 0 already wrote on the serialized PTY writer with `write_seq`.
    Written(u64),
    /// `apply_direct_input_meta` already drained this metadata record while the
    /// write was still buffered in the PTY actor; when byte 0 later writes,
    /// retain ONLY this write's own attribution in `attribution_queue` and wake
    /// `event_tx`.
    Deferred {
        terminal_id: TerminalId,
        handle: DirectInputHandle,
        attribution_queue: Arc<ByteZeroAttributionQueue>,
        event_tx: AppEventSender,
        composer_baseline: u64,
        wrote_input: bool,
        origins: Vec<TurnOrigin>,
    },
}

/// Per-write attribution receipt carried inside [`SequencedDirectInputMeta`].
/// Coalescing contiguous direct writes shares a single wakeup entry without
/// mixing an unwritten (`Pending`) write's origin or composer baseline into an
/// earlier positive write.
#[derive(Debug, Clone)]
pub(crate) struct DirectWriteReceipt {
    pub(crate) composer_baseline: u64,
    pub(crate) wrote_input: bool,
    pub(crate) origins: Vec<TurnOrigin>,
    pub(crate) slot: Arc<Mutex<DirectWriteSeqSlot>>,
}

impl std::fmt::Debug for DirectWriteSeqSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => f.write_str("Pending"),
            Self::Written(seq) => f.debug_tuple("Written").field(seq).finish(),
            Self::Deferred { terminal_id, .. } => f
                .debug_struct("Deferred")
                .field("terminal_id", terminal_id)
                .finish_non_exhaustive(),
        }
    }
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
    pub(crate) event_tx: AppEventSender,
    pub(crate) aborted_at: Option<Instant>,
    pub(crate) receipts: Vec<DirectWriteReceipt>,
}

enum AtomicSendError {
    Closed,
    Cancelled,
    Full(Bytes),
}

struct ClearInFlightOnDrop<'a> {
    state: &'a AtomicU8,
    entries_non_empty: bool,
    armed: bool,
}

impl Drop for ClearInFlightOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.state.store(
                if self.entries_non_empty {
                    META_STATE_HAS_ENTRIES
                } else {
                    0
                },
                Ordering::Release,
            );
        }
    }
}

/// `App`-owned ordered queue of direct-input metadata shared across registry
/// replacements so retiring or replacing a `DirectInputRegistry` never drops or
/// strands pending metadata.
pub(crate) struct DirectInputMetaQueue {
    entries: Mutex<VecDeque<SequencedDirectInputMeta>>,
    /// Bitmask of `META_STATE_IN_FLIGHT | META_STATE_HAS_ENTRIES`.
    /// Set to include `META_STATE_IN_FLIGHT` before `try_send_bytes` under the
    /// `entries` lock and transitioned to `META_STATE_HAS_ENTRIES` before
    /// releasing the lock on `Ok(())`, so `drain_up_to` never skips locking
    /// while an accepted write's metadata is still being published.
    state: AtomicU8,
    max_entries: usize,
    notify: Arc<Notify>,
}

impl Default for DirectInputMetaQueue {
    fn default() -> Self {
        Self {
            entries: Mutex::new(VecDeque::new()),
            state: AtomicU8::new(0),
            max_entries: MAX_PENDING_DIRECT_INPUT_META,
            notify: Arc::new(Notify::new()),
        }
    }
}

impl DirectInputMetaQueue {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[cfg(test)]
    pub(crate) fn with_max_entries_for_test(max_entries: usize) -> Arc<Self> {
        Arc::new(Self {
            max_entries,
            ..Self::default()
        })
    }

    pub(crate) fn notify(&self) -> Arc<Notify> {
        Arc::clone(&self.notify)
    }

    pub(crate) fn notify_overflow(&self) {
        self.notify.notify_one();
    }

    pub(crate) fn has_entries(&self) -> bool {
        self.state.load(Ordering::Acquire) != 0
    }

    /// Atomically admit a direct PTY write and publish its causally sequenced
    /// metadata under the `entries` lock:
    /// 1. Verify runtime liveness and `running`/`stream_active` flags.
    /// 2. Enforce `max_entries` before touching the PTY (allowing in-place
    ///    coalescing into the back entry when zero intervening `AppEvent`s
    ///    occurred).
    /// 3. Mark `IN_FLIGHT` and stamp `seq` BEFORE `try_send_bytes` so any
    ///    `AppEvent` caused by the PTY bytes receives `obs_seq > seq` and any
    ///    concurrent `drain_up_to(obs_seq)` blocks until this push completes.
    /// 4. Publish/coalesce metadata before dropping the lock on `Ok(())`, or
    ///    leave the queue untouched on `Full`/`Closed`.
    #[allow(clippy::too_many_arguments)]
    fn try_send_and_push(
        &self,
        terminal_id: &TerminalId,
        handle: &DirectInputHandle,
        event_tx: &AppEventSender,
        bytes: Bytes,
        wrote_input: bool,
        origin: Option<TurnOrigin>,
        aborts_turn: bool,
        running: Option<&AtomicBool>,
        stream_active: Option<&AtomicBool>,
        #[cfg(test)] after_try_send_hook: &Mutex<Option<Box<dyn FnOnce() + Send>>>,
    ) -> Result<Option<u64>, AtomicSendError> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if !handle.is_alive() {
            return Err(AtomicSendError::Closed);
        }
        if running.is_some_and(|flag| !flag.load(Ordering::Relaxed))
            || stream_active.is_some_and(|flag| !flag.load(Ordering::Acquire))
        {
            return Err(AtomicSendError::Cancelled);
        }

        let at_capacity = entries.len() >= self.max_entries;
        let back_matches_target = entries.back().is_some_and(|back| {
            &back.terminal_id == terminal_id && back.handle.same_runtime(handle)
        });
        if at_capacity
            && (!back_matches_target
                || entries
                    .back()
                    .is_none_or(|back| back.last_seq != current_app_event_order_seq()))
        {
            drop(entries);
            self.notify_overflow();
            return Err(AtomicSendError::Full(bytes));
        }

        let mut in_flight_guard = ClearInFlightOnDrop {
            state: &self.state,
            entries_non_empty: !entries.is_empty(),
            armed: true,
        };
        self.state.fetch_or(META_STATE_IN_FLIGHT, Ordering::Release);

        let seq = next_app_event_order_seq();
        let can_coalesce = entries.back().is_some_and(|back| {
            back.last_seq + 1 == seq
                && &back.terminal_id == terminal_id
                && back.handle.same_runtime(handle)
        });
        if at_capacity && !can_coalesce {
            drop(in_flight_guard);
            drop(entries);
            self.notify_overflow();
            return Err(AtomicSendError::Full(bytes));
        }

        // Capture the screen-sequence baseline immediately before each
        // enqueue attempt so backpressure retries do not record a stale
        // baseline from before earlier screen output arrived.
        let composer_baseline = handle.detection_content_seq();
        let (write_seq_slot, first_byte_hook) = if bytes.is_empty() {
            (None, None)
        } else {
            let slot = Arc::new(Mutex::new(DirectWriteSeqSlot::Pending));
            let hook_slot = Arc::clone(&slot);
            let hook: Box<dyn FnOnce(u64) + Send> = Box::new(move |write_seq| {
                let mut guard = hook_slot.lock().unwrap_or_else(PoisonError::into_inner);
                match std::mem::replace(&mut *guard, DirectWriteSeqSlot::Written(write_seq)) {
                    DirectWriteSeqSlot::Pending | DirectWriteSeqSlot::Written(_) => {}
                    DirectWriteSeqSlot::Deferred {
                        terminal_id,
                        handle,
                        attribution_queue,
                        event_tx,
                        composer_baseline,
                        wrote_input,
                        origins,
                    } => {
                        drop(guard);
                        attribution_queue.push(
                            write_seq,
                            ByteZeroAttributionPayload::Ordinary {
                                terminal_id,
                                runtime_epoch: None,
                                direct_handle: Some(handle),
                                composer_write: Some((
                                    crate::terminal::ComposerInputSource::Api,
                                    composer_baseline,
                                    true,
                                    false,
                                )),
                                origins: if wrote_input { origins } else { Vec::new() },
                            },
                            &event_tx,
                        );
                    }
                }
            });
            (Some(slot), Some(hook))
        };
        match handle.try_send_bytes_with_hook(bytes, first_byte_hook) {
            Ok(()) => {
                #[cfg(test)]
                if let Some(hook) = after_try_send_hook
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                {
                    hook();
                }
                let aborted_at = aborts_turn.then(Instant::now);
                let new_receipt = write_seq_slot.map(|slot| DirectWriteReceipt {
                    composer_baseline,
                    wrote_input,
                    origins: origin.into_iter().collect(),
                    slot,
                });
                let wake_seq = if can_coalesce {
                    let back = entries.back_mut().expect("verified back entry");
                    back.last_seq = seq;
                    if let Some(at) = aborted_at {
                        back.aborted_at = Some(at);
                    }
                    if let Some(receipt) = new_receipt {
                        // Only fold consecutive receipts when BOTH have already
                        // positively reached the PTY writer (`Written`). Never
                        // mix an unwritten (`Pending`) write's origin/baseline
                        // into an earlier positive write.
                        let new_written_seq =
                            match *receipt.slot.lock().unwrap_or_else(PoisonError::into_inner) {
                                DirectWriteSeqSlot::Written(written_seq) => Some(written_seq),
                                _ => None,
                            };
                        let folded = if let (Some(new_seq), Some(prev)) =
                            (new_written_seq, back.receipts.last_mut())
                        {
                            let mut prev_guard =
                                prev.slot.lock().unwrap_or_else(PoisonError::into_inner);
                            if let DirectWriteSeqSlot::Written(prev_seq) = *prev_guard {
                                *prev_guard = DirectWriteSeqSlot::Written(prev_seq.max(new_seq));
                                drop(prev_guard);
                                prev.composer_baseline = receipt.composer_baseline;
                                prev.wrote_input |= receipt.wrote_input;
                                let saw_mine = prev.origins.contains(&TurnOrigin::Mine)
                                    || receipt.origins.contains(&TurnOrigin::Mine);
                                let last = receipt
                                    .origins
                                    .last()
                                    .copied()
                                    .or_else(|| prev.origins.last().copied());
                                prev.origins.clear();
                                if saw_mine {
                                    prev.origins.push(TurnOrigin::Mine);
                                }
                                if last == Some(TurnOrigin::Other) {
                                    prev.origins.push(TurnOrigin::Other);
                                }
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if !folded {
                            back.receipts.push(receipt);
                        }
                    }
                    None
                } else {
                    entries.push_back(SequencedDirectInputMeta {
                        first_seq: seq,
                        last_seq: seq,
                        terminal_id: terminal_id.clone(),
                        handle: handle.clone(),
                        event_tx: event_tx.clone(),
                        aborted_at,
                        receipts: new_receipt.into_iter().collect(),
                    });
                    Some(seq)
                };
                in_flight_guard.armed = false;
                self.state.store(META_STATE_HAS_ENTRIES, Ordering::Release);
                Ok(wake_seq)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(AtomicSendError::Closed),
            Err(mpsc::error::TrySendError::Full(unsent)) => Err(AtomicSendError::Full(unsent)),
        }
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
        self.state.store(
            if entries.is_empty() {
                0
            } else {
                META_STATE_HAS_ENTRIES
            },
            Ordering::Release,
        );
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
    #[cfg(test)]
    after_try_send_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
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
            #[cfg(test)]
            after_try_send_hook: Mutex::new(None),
        })
    }

    #[cfg(test)]
    pub(crate) fn set_after_try_send_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .after_try_send_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(hook));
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
        let origin = wrote_input.then(|| crate::app::input_origin(input_source));
        let mut bytes = Bytes::from(text.to_owned());

        let deadline = Instant::now() + backpressure_timeout;
        let mut backoff = DIRECT_SEND_BACKPRESSURE_INITIAL_STEP;
        let wake_seq = loop {
            if !self.handle.is_alive() {
                return Err(GuardedDirectSendError::Send(DirectSendError::Closed));
            }
            if running.is_some_and(|flag| !flag.load(Ordering::Relaxed))
                || stream_active.is_some_and(|flag| !flag.load(Ordering::Acquire))
            {
                return Err(GuardedDirectSendError::Send(DirectSendError::Cancelled));
            }
            if let Some(check) = guard.as_deref_mut() {
                if let Some(rejection) = check() {
                    return Err(GuardedDirectSendError::Guard(rejection));
                }
            }
            match self.meta_queue.try_send_and_push(
                &self.terminal_id,
                &self.handle,
                &self.event_tx,
                bytes,
                wrote_input,
                origin,
                aborts_turn,
                running,
                stream_active,
                #[cfg(test)]
                &self.after_try_send_hook,
            ) {
                Ok(wake_seq) => break wake_seq,
                Err(AtomicSendError::Closed) => {
                    return Err(GuardedDirectSendError::Send(DirectSendError::Closed));
                }
                Err(AtomicSendError::Cancelled) => {
                    return Err(GuardedDirectSendError::Send(DirectSendError::Cancelled));
                }
                Err(AtomicSendError::Full(unsent)) => {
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

        if let Some(seq) = wake_seq {
            if self
                .event_tx
                .try_send_with_seq(seq, AppEvent::DirectInputMeta { up_to_seq: seq })
                .is_err()
            {
                self.meta_queue.notify_overflow();
            }
        }
        Ok(())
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
        assert!(drained[0]
            .receipts
            .iter()
            .any(|r| r.origins.contains(&TurnOrigin::Mine)));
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
            drained[0].receipts[0].composer_baseline, 42,
            "composer baseline must be sampled on the accepted enqueue attempt, not before backpressure"
        );
    }

    #[test]
    fn drain_up_to_blocks_until_in_flight_try_send_publishes_meta() {
        let (pty_tx, mut pty_rx) = mpsc::channel::<Bytes>(4);
        let (event_tx, _event_rx) = app_event_channel(4);
        let alive = Arc::new(AtomicBool::new(true));
        let meta_queue = DirectInputMetaQueue::new();
        let target = DirectInputTarget::new(
            TerminalId::from_persisted("t_inflight".into()),
            DirectInputHandle::test_from_channel(pty_tx, alive),
            event_tx,
            Arc::clone(&meta_queue),
        );

        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (entered_hook_tx, entered_hook_rx) = std::sync::mpsc::channel::<()>();
        target.set_after_try_send_hook(move || {
            entered_hook_tx.send(()).unwrap();
            release_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("test should release in-flight push");
        });

        let sender_target = Arc::clone(&target);
        let sender = std::thread::spawn(move || {
            sender_target
                .send_text("\x03", Some(InputSource::App), None, None)
                .unwrap();
        });

        // Wait until `try_send_bytes` has succeeded and Ctrl+C is already in the PTY,
        // while the sender still holds the meta_queue lock before pushing metadata.
        entered_hook_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("sender should reach post-try_send_bytes hook");
        assert_eq!(pty_rx.try_recv().unwrap(), Bytes::from_static(b"\x03"));

        // Any event observed after Ctrl+C enters the PTY gets a strictly higher seq.
        let obs_seq = next_app_event_order_seq();
        let drain_queue = Arc::clone(&meta_queue);
        let (draining_tx, draining_rx) = std::sync::mpsc::channel::<()>();
        let drainer = std::thread::spawn(move || {
            draining_tx.send(()).unwrap();
            drain_queue.drain_up_to(obs_seq)
        });
        draining_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        // Give the drainer a moment to hit `entries.lock()` while sender is still in-flight.
        std::thread::sleep(Duration::from_millis(15));
        release_tx.send(()).unwrap();

        sender.join().unwrap();
        let drained = drainer.join().unwrap();
        assert_eq!(
            drained.len(),
            1,
            "drain_up_to(obs_seq) must block on in-flight publish instead of fast-pathing empty"
        );
        assert!(drained[0].last_seq < obs_seq);
        assert!(drained[0].aborted_at.is_some());
        assert!(drained[0]
            .receipts
            .iter()
            .any(|r| r.origins.contains(&TurnOrigin::Mine)));
    }

    #[test]
    fn backpressure_retry_rejects_when_running_or_stream_active_flips_before_slot_opens() {
        for test_running_flag in [true, false] {
            let (pty_tx, mut pty_rx) = mpsc::channel::<Bytes>(1);
            pty_tx.try_send(Bytes::from_static(b"prefill")).unwrap();
            let alive = Arc::new(AtomicBool::new(true));
            let running = Arc::new(AtomicBool::new(true));
            let stream_active = Arc::new(AtomicBool::new(true));
            let (event_tx, _event_rx) = app_event_channel(4);
            let meta_queue = DirectInputMetaQueue::new();
            let target = DirectInputTarget::new(
                TerminalId::from_persisted("t_cancel_retry".into()),
                DirectInputHandle::test_from_channel(pty_tx, alive),
                event_tx,
                Arc::clone(&meta_queue),
            );

            let sender_target = Arc::clone(&target);
            let sender_running = Arc::clone(&running);
            let sender_active = Arc::clone(&stream_active);
            let sender = std::thread::spawn(move || {
                sender_target.send_text_with_timeout(
                    "late",
                    Some(InputSource::App),
                    Some(sender_running.as_ref()),
                    Some(sender_active.as_ref()),
                    Duration::from_secs(2),
                )
            });

            assert!(
                target.wait_for_backpressure_attempt(1, Duration::from_secs(2)),
                "expected send_text to enter backpressure retry"
            );
            // Flip the flag false BEFORE freeing the PTY slot so the next retry
            // sees an open PTY slot AND a cancelled flag simultaneously.
            if test_running_flag {
                running.store(false, Ordering::Release);
            } else {
                stream_active.store(false, Ordering::Release);
            }
            assert_eq!(pty_rx.try_recv().unwrap(), Bytes::from_static(b"prefill"));

            let result = sender.join().unwrap();
            assert_eq!(
                result,
                Err(DirectSendError::Cancelled),
                "retry must reject cancelled send before touching freed PTY slot (running_flag={test_running_flag})"
            );
            assert!(
                pty_rx.try_recv().is_err(),
                "cancelled write must never be enqueued into newly freed PTY slot"
            );
            assert!(meta_queue.drain_up_to(u64::MAX).is_empty());
        }
    }

    #[test]
    fn meta_queue_capacity_rejects_full_before_accepting_pty_bytes_and_preserves_metadata() {
        let (pty_tx, mut pty_rx) = mpsc::channel::<Bytes>(8);
        let (event_tx, _event_rx) = app_event_channel(8);
        let alive = Arc::new(AtomicBool::new(true));
        let meta_queue = DirectInputMetaQueue::with_max_entries_for_test(2);
        let target = DirectInputTarget::new(
            TerminalId::from_persisted("t_cap".into()),
            DirectInputHandle::test_from_channel(pty_tx, alive),
            event_tx,
            Arc::clone(&meta_queue),
        );

        // Fill meta_queue to capacity (2 distinct entries separated by intervening seqs).
        target
            .send_text("a", Some(InputSource::App), None, None)
            .unwrap();
        let _ = next_app_event_order_seq();
        target
            .send_text("b", Some(InputSource::App), None, None)
            .unwrap();

        // With zero intervening events, a write to the same target coalesces into
        // entry #2 without exceeding the capacity bound.
        target
            .send_text("b2", Some(InputSource::App), None, None)
            .unwrap();

        // Once an intervening event advances the order seq, a new write would need
        // entry #3 and MUST fail with `Full` BEFORE touching the PTY.
        let _ = next_app_event_order_seq();
        let rejected = target.send_text_with_timeout(
            "c",
            Some(InputSource::App),
            None,
            None,
            Duration::from_millis(20),
        );
        assert_eq!(rejected, Err(DirectSendError::Full));

        assert_eq!(pty_rx.try_recv().unwrap(), Bytes::from_static(b"a"));
        assert_eq!(pty_rx.try_recv().unwrap(), Bytes::from_static(b"b"));
        assert_eq!(pty_rx.try_recv().unwrap(), Bytes::from_static(b"b2"));
        assert!(
            pty_rx.try_recv().is_err(),
            "rejected write at meta_queue capacity must never enter PTY"
        );

        // Metadata for every accepted write is preserved intact.
        let drained = meta_queue.drain_up_to(u64::MAX);
        assert_eq!(drained.len(), 2);
        assert!(drained.iter().all(|m| !m.receipts.is_empty()
            && m.receipts
                .iter()
                .all(|r| r.wrote_input && r.origins.contains(&TurnOrigin::Mine))));

        // After draining, new writes succeed again.
        target
            .send_text("c", Some(InputSource::App), None, None)
            .unwrap();
        assert_eq!(pty_rx.try_recv().unwrap(), Bytes::from_static(b"c"));
    }
}
