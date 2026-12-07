//! Thread-safe direct PTY input registry bypassing `HeadlessServer::run()`.
//!
//! `pane.input.stream` raw text frames and eligible local `pane.send_text`
//! requests (`bracketed == false`, unfenced) push keystrokes straight into the
//! pane's `PtyIoActor` channel without waiting on the single-threaded app loop,
//! while coalescing lightweight metadata updates (composer baseline, turn
//! origin, turn abort) back onto `App` via a non-blocking `AppEvent`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::mpsc;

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

#[derive(Debug, Clone)]
pub(crate) struct PendingDirectInputMeta {
    pub(crate) composer_baseline: u64,
    pub(crate) wrote_input: bool,
    pub(crate) saw_mine_origin: bool,
    pub(crate) last_origin: Option<TurnOrigin>,
    pub(crate) aborted_at: Option<Instant>,
}

pub(crate) struct DirectInputTarget {
    terminal_id: TerminalId,
    handle: DirectInputHandle,
    event_tx: mpsc::Sender<AppEvent>,
    pending_meta: Mutex<Option<PendingDirectInputMeta>>,
    meta_queued: AtomicBool,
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
            pending_meta: Mutex::new(None),
            meta_queued: AtomicBool::new(false),
        })
    }

    pub(crate) fn terminal_id(&self) -> &TerminalId {
        &self.terminal_id
    }

    pub(crate) fn is_alive(&self) -> bool {
        self.handle.is_alive()
    }

    /// Push raw text directly into the pane's PTY actor, waiting briefly on
    /// transient channel backpressure, and queue a coalesced non-blocking
    /// metadata update for `App`.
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

    pub(crate) fn send_text_with_timeout(
        self: &Arc<Self>,
        text: &str,
        input_source: Option<InputSource>,
        running: Option<&AtomicBool>,
        stream_active: Option<&AtomicBool>,
        backpressure_timeout: Duration,
    ) -> Result<(), DirectSendError> {
        if !self.handle.is_alive() {
            return Err(DirectSendError::Closed);
        }

        let composer_baseline = self.handle.detection_content_seq();
        let aborts_turn = crate::app::api_text_aborts_turn(text);
        let wrote_input = !text.is_empty();
        let mut bytes = Bytes::from(text.to_owned());

        let deadline = Instant::now() + backpressure_timeout;
        let mut backoff = DIRECT_SEND_BACKPRESSURE_INITIAL_STEP;
        loop {
            if !self.handle.is_alive() {
                return Err(DirectSendError::Closed);
            }
            match self.handle.try_send_bytes(bytes) {
                Ok(()) => break,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(DirectSendError::Closed);
                }
                Err(mpsc::error::TrySendError::Full(unsent)) => {
                    bytes = unsent;
                    if running.is_some_and(|flag| !flag.load(Ordering::Relaxed))
                        || stream_active.is_some_and(|flag| !flag.load(Ordering::Acquire))
                    {
                        return Err(DirectSendError::Cancelled);
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(DirectSendError::Full);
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
            match pending.as_mut() {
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
                    *pending = Some(PendingDirectInputMeta {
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
        }
    }

    /// Take any coalesced metadata written since the last app-loop drain.
    pub(crate) fn take_pending_meta(&self) -> Option<PendingDirectInputMeta> {
        let mut pending = self
            .pending_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let taken = pending.take();
        self.meta_queued.store(false, Ordering::Release);
        taken
    }
}

/// Per-server direct-input registry shared between `App` (writer) and API
/// connection threads (readers).
#[derive(Default)]
pub(crate) struct DirectInputRegistry {
    panes: RwLock<HashMap<String, Arc<DirectInputTarget>>>,
    attachments: RwLock<HashMap<u64, Arc<DirectInputTarget>>>,
}

impl DirectInputRegistry {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn next_attachment_id(&self) -> u64 {
        NEXT_ATTACHMENT_ID.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn register_pane(&self, public_pane_id: String, target: Arc<DirectInputTarget>) {
        let mut panes = self.panes.write().unwrap_or_else(PoisonError::into_inner);
        panes.insert(public_pane_id, target);
    }

    pub(crate) fn unregister_pane(&self, public_pane_id: &str) {
        let mut panes = self.panes.write().unwrap_or_else(PoisonError::into_inner);
        panes.remove(public_pane_id);
    }

    pub(crate) fn unregister_terminal(&self, terminal_id: &TerminalId) {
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

    pub(crate) fn register_attachment(&self, attachment_id: u64, target: Arc<DirectInputTarget>) {
        let mut attachments = self
            .attachments
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        attachments.insert(attachment_id, target);
    }

    pub(crate) fn take_attachment(&self, attachment_id: u64) -> Option<Arc<DirectInputTarget>> {
        let target = self
            .attachments
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&attachment_id)?;
        target.is_alive().then_some(target)
    }

    pub(crate) fn remove_attachment(&self, attachment_id: u64) {
        self.attachments
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&attachment_id);
    }
}
