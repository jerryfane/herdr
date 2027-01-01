//! Internal app events delivered via channel.
//!
//! Background tasks (PTY child watchers, future hook listeners, etc.) send
//! events to the main loop through this channel. No polling needed.

use std::cmp::{Ordering as CmpOrdering, Reverse};
use std::collections::{BTreeSet, BinaryHeap};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use tokio::sync::{mpsc, Notify};

use crate::detect::{Agent, AgentState};
use crate::layout::PaneId;
use crate::workspace::{GitStatusCacheEntry, WorkspaceGitStatus};

/// Global monotonic sequence clock shared between internal `AppEvent`s and
/// off-loop direct PTY input metadata so causal ordering (e.g. direct Ctrl+C
/// vs. `Working -> Idle` turn completion) is preserved even across channel
/// saturation, batching, and registry replacement.
static APP_EVENT_ORDER_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) fn next_app_event_order_seq() -> u64 {
    APP_EVENT_ORDER_SEQ.fetch_add(1, Ordering::AcqRel)
}

pub(crate) fn current_app_event_order_seq() -> u64 {
    APP_EVENT_ORDER_SEQ
        .load(Ordering::Acquire)
        .saturating_sub(1)
}

/// An [`AppEvent`] paired with its monotonic causal sequence number stamped
/// when the observation or request entered the event stream.
#[derive(Debug)]
pub struct SequencedAppEvent {
    pub(crate) order_seq: u64,
    pub(crate) event: AppEvent,
}

#[derive(Debug)]
struct OrderedAppEvent(SequencedAppEvent);

impl PartialEq for OrderedAppEvent {
    fn eq(&self, other: &Self) -> bool {
        self.0.order_seq == other.0.order_seq
    }
}

impl Eq for OrderedAppEvent {}

impl PartialOrd for OrderedAppEvent {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for OrderedAppEvent {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        self.0.order_seq.cmp(&other.0.order_seq)
    }
}

#[derive(Debug, Default)]
struct PendingSendSets {
    all: BTreeSet<u64>,
    lifecycle: BTreeSet<u64>,
}

#[derive(Debug, Default)]
struct PendingEventSends {
    count: AtomicUsize,
    lifecycle_count: AtomicUsize,
    seqs: Mutex<PendingSendSets>,
    notify: Notify,
}

impl PendingEventSends {
    fn begin_send(&self, affects_lifecycle: bool) -> (u64, PendingSendGuard<'_>) {
        let mut seqs = self.seqs.lock().unwrap_or_else(PoisonError::into_inner);
        let seq = next_app_event_order_seq();
        seqs.all.insert(seq);
        self.count.fetch_add(1, Ordering::AcqRel);
        if affects_lifecycle {
            seqs.lifecycle.insert(seq);
            self.lifecycle_count.fetch_add(1, Ordering::AcqRel);
        }
        (
            seq,
            PendingSendGuard {
                pending: self,
                seq,
                affects_lifecycle,
            },
        )
    }

    fn remove(&self, seq: u64, affects_lifecycle: bool) {
        let mut seqs = self.seqs.lock().unwrap_or_else(PoisonError::into_inner);
        let removed = seqs.all.remove(&seq);
        let removed_lifecycle = affects_lifecycle && seqs.lifecycle.remove(&seq);
        drop(seqs);
        if removed_lifecycle {
            self.lifecycle_count.fetch_sub(1, Ordering::AcqRel);
        }
        if removed {
            self.count.fetch_sub(1, Ordering::AcqRel);
            self.notify.notify_waiters();
        }
    }

    fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    fn min_seq(&self) -> Option<u64> {
        if self.count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.seqs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .all
            .first()
            .copied()
    }

    fn min_lifecycle_seq(&self) -> Option<u64> {
        if self.lifecycle_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.seqs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .lifecycle
            .first()
            .copied()
    }
}

struct PendingSendGuard<'a> {
    pending: &'a PendingEventSends,
    seq: u64,
    affects_lifecycle: bool,
}

impl Drop for PendingSendGuard<'_> {
    fn drop(&mut self) {
        self.pending.remove(self.seq, self.affects_lifecycle);
    }
}

/// Sender half of the internal app event channel. Stamps every event with a
/// monotonic causal sequence number before enqueueing (and before awaiting
/// channel space on backpressure).
#[derive(Debug, Clone)]
pub struct AppEventSender {
    inner: mpsc::Sender<SequencedAppEvent>,
    pending_sends: Arc<PendingEventSends>,
}

impl AppEventSender {
    pub async fn send(&self, event: AppEvent) -> Result<(), mpsc::error::SendError<AppEvent>> {
        let (order_seq, _guard) = self
            .pending_sends
            .begin_send(event.affects_agent_lifecycle());
        match self.inner.try_send(SequencedAppEvent { order_seq, event }) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(item)) => Err(mpsc::error::SendError(item.event)),
            Err(mpsc::error::TrySendError::Full(item)) => self
                .inner
                .send(item)
                .await
                .map_err(|err| mpsc::error::SendError(err.0.event)),
        }
    }

    #[allow(clippy::result_large_err)]
    pub fn try_send(&self, event: AppEvent) -> Result<(), mpsc::error::TrySendError<AppEvent>> {
        let (order_seq, _guard) = self
            .pending_sends
            .begin_send(event.affects_agent_lifecycle());
        self.try_send_with_seq(order_seq, event)
    }

    #[allow(clippy::result_large_err)]
    pub(crate) fn try_send_with_seq(
        &self,
        order_seq: u64,
        event: AppEvent,
    ) -> Result<(), mpsc::error::TrySendError<AppEvent>> {
        self.inner
            .try_send(SequencedAppEvent { order_seq, event })
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(item) => {
                    mpsc::error::TrySendError::Full(item.event)
                }
                mpsc::error::TrySendError::Closed(item) => {
                    mpsc::error::TrySendError::Closed(item.event)
                }
            })
    }

    #[allow(clippy::result_large_err)]
    pub fn blocking_send(&self, event: AppEvent) -> Result<(), mpsc::error::SendError<AppEvent>> {
        let (order_seq, _guard) = self
            .pending_sends
            .begin_send(event.affects_agent_lifecycle());
        match self.inner.try_send(SequencedAppEvent { order_seq, event }) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(item)) => Err(mpsc::error::SendError(item.event)),
            Err(mpsc::error::TrySendError::Full(item)) => self
                .inner
                .blocking_send(item)
                .map_err(|err| mpsc::error::SendError(err.0.event)),
        }
    }
}

/// Receiver half of the internal app event channel. Reorders already-queued
/// events by monotonic `order_seq` and holds back higher-seq events while an
/// earlier-stamped send is still awaiting channel capacity.
#[derive(Debug)]
pub struct AppEventReceiver {
    inner: mpsc::Receiver<SequencedAppEvent>,
    pending_sends: Arc<PendingEventSends>,
    buffered: BinaryHeap<Reverse<OrderedAppEvent>>,
    capacity: usize,
}

impl AppEventReceiver {
    fn drain_inner_into_buffer(&mut self) {
        while self.buffered.len() < self.capacity {
            match self.inner.try_recv() {
                Ok(ev) => self.buffered.push(Reverse(OrderedAppEvent(ev))),
                Err(_) => break,
            }
        }
        // If an earlier pending send just landed in `inner` behind a full
        // buffer of newer events, pull until we surface an event before it or
        // drain `inner` so the pending send cannot stay blocked on channel space.
        if let Some(min_pending) = self.pending_sends.min_seq() {
            while self
                .buffered
                .peek()
                .is_some_and(|top| top.0 .0.order_seq >= min_pending)
            {
                match self.inner.try_recv() {
                    Ok(ev) => self.buffered.push(Reverse(OrderedAppEvent(ev))),
                    Err(_) => break,
                }
            }
        }
    }

    pub(crate) async fn recv_sequenced(&mut self) -> Option<SequencedAppEvent> {
        loop {
            match self.try_recv_sequenced() {
                Ok(ev) => return Some(ev),
                Err(mpsc::error::TryRecvError::Disconnected) => return None,
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
            let pending_sends = Arc::clone(&self.pending_sends);
            let pending_notified = pending_sends.notified();
            tokio::pin!(pending_notified);
            pending_notified.as_mut().enable();
            match self.try_recv_sequenced() {
                Ok(ev) => return Some(ev),
                Err(mpsc::error::TryRecvError::Disconnected) => return None,
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
            tokio::select! {
                maybe = self.inner.recv() => {
                    match maybe {
                        Some(ev) => self.buffered.push(Reverse(OrderedAppEvent(ev))),
                        None => {
                            if let Some(Reverse(OrderedAppEvent(ev))) = self.buffered.pop() {
                                return Some(ev);
                            }
                            return None;
                        }
                    }
                }
                _ = &mut pending_notified => {}
            }
        }
    }

    pub(crate) fn try_recv_sequenced(
        &mut self,
    ) -> Result<SequencedAppEvent, mpsc::error::TryRecvError> {
        self.drain_inner_into_buffer();
        let min_pending = self.pending_sends.min_seq();
        if let Some(Reverse(OrderedAppEvent(top))) = self.buffered.peek() {
            if min_pending.is_none_or(|pending| top.order_seq < pending) {
                return Ok(self.buffered.pop().expect("peeked buffered event").0 .0);
            }
            return Err(mpsc::error::TryRecvError::Empty);
        }
        if self.inner.is_closed() {
            Err(mpsc::error::TryRecvError::Disconnected)
        } else {
            Err(mpsc::error::TryRecvError::Empty)
        }
    }

    #[cfg(test)]
    pub(crate) async fn recv(&mut self) -> Option<AppEvent> {
        self.recv_sequenced().await.map(|item| item.event)
    }

    #[cfg(test)]
    pub(crate) fn try_recv(&mut self) -> Result<AppEvent, mpsc::error::TryRecvError> {
        self.try_recv_sequenced().map(|item| item.event)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.buffered.is_empty() && self.inner.is_empty()
    }

    pub(crate) fn len(&self) -> usize {
        self.buffered.len() + self.inner.len()
    }

    pub(crate) fn min_pending_send_seq(&self) -> Option<u64> {
        self.pending_sends.min_seq()
    }

    pub(crate) fn min_pending_lifecycle_send_seq(&self) -> Option<u64> {
        self.pending_sends.min_lifecycle_seq()
    }

    pub(crate) fn min_queued_seq(&mut self) -> Option<u64> {
        self.drain_inner_into_buffer();
        self.buffered.peek().map(|top| top.0 .0.order_seq)
    }

    /// Remove a specific already-consumed `ByteZeroAttributionWake` by its
    /// unique `order_seq` when a synchronous caller eagerly drained the queue
    /// inline, avoiding a spurious no-op wakeup event on `event_rx`.
    pub(crate) fn discard_byte_zero_wake(&mut self, target_seq: u64) {
        self.drain_inner_into_buffer();
        let matches_target = |entry: &Reverse<OrderedAppEvent>| {
            entry.0 .0.order_seq == target_seq
                && matches!(
                    entry.0 .0.event,
                    AppEvent::ByteZeroAttributionWake { up_to_seq } if up_to_seq == target_seq
                )
        };
        if self.buffered.iter().any(matches_target) {
            self.buffered = std::mem::take(&mut self.buffered)
                .into_iter()
                .filter(|entry| !matches_target(entry))
                .collect();
        }
    }

    /// Lowest causal `order_seq` among already-queued internal events that
    /// affect agent lifecycle or turn attribution. Falls back conservatively to
    /// the lowest buffered `order_seq` if the bounded channel still holds
    /// uninspected events beyond `buffered`.
    pub(crate) fn min_queued_lifecycle_seq(&mut self) -> Option<u64> {
        self.drain_inner_into_buffer();
        let buffered_lifecycle = self
            .buffered
            .iter()
            .filter(|entry| entry.0 .0.event.affects_agent_lifecycle())
            .map(|entry| entry.0 .0.order_seq)
            .min();
        if !self.inner.is_empty() {
            let buffered_min = self.buffered.peek().map(|top| top.0 .0.order_seq);
            return match (buffered_lifecycle, buffered_min) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
        buffered_lifecycle
    }
}

pub fn app_event_channel(buffer: usize) -> (AppEventSender, AppEventReceiver) {
    let (tx, rx) = mpsc::channel(buffer);
    let pending_sends = Arc::new(PendingEventSends::default());
    (
        AppEventSender {
            inner: tx,
            pending_sends: Arc::clone(&pending_sends),
        },
        AppEventReceiver {
            inner: rx,
            pending_sends,
            buffered: BinaryHeap::new(),
            capacity: buffer.max(1),
        },
    )
}

#[derive(Debug)]
pub struct ApiWorktreeAddRequest {
    pub id: String,
    pub operation_id: u64,
    pub checkout_key: std::path::PathBuf,
    pub source_workspace_id: Option<String>,
    pub source_existing_membership: Option<crate::workspace::WorktreeSpaceMembership>,
    pub source_checkout_path: std::path::PathBuf,
    pub source_repo_root: std::path::PathBuf,
    pub repo_key: String,
    pub repo_name: String,
    pub label: Option<String>,
    pub focus: bool,
    pub respond_to: std::sync::mpsc::Sender<String>,
}

#[derive(Debug)]
pub struct WorktreeAddResult {
    pub path: std::path::PathBuf,
    pub api_request: Option<ApiWorktreeAddRequest>,
    pub result: Result<(), String>,
}

#[derive(Debug)]
pub struct ApiWorktreeRemoveRequest {
    pub id: String,
    pub operation_id: u64,
    pub checkout_key: std::path::PathBuf,
    pub shutdown_panes: Vec<crate::layout::PaneId>,
    pub respond_to: std::sync::mpsc::Sender<String>,
}

/// What a background transcript read found for one terminal-typed prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptLogTextPage {
    /// The transcript session the page came from.
    pub session_id: String,
    /// Owner prompts inside the lookup window, oldest first: `(ts_ms, text)`.
    pub prompts: Vec<(u64, String)>,
}

#[derive(Debug)]
pub struct WorktreeRemoveResult {
    pub workspace_id: String,
    pub path: std::path::PathBuf,
    pub workspace: Option<Box<crate::api::schema::WorkspaceInfo>>,
    pub worktree: Option<Box<crate::api::schema::WorktreeInfo>>,
    pub forced: bool,
    pub api_request: Option<ApiWorktreeRemoveRequest>,
    pub result: Result<(), String>,
}

#[derive(Debug)]
pub struct WorktreeReadResult {
    // Keep the slot until completion is consumed, including time queued on the app loop.
    pub(crate) _permit: tokio::sync::OwnedSemaphorePermit,
    pub(crate) client_local: bool,
    pub(crate) request: crate::api::schema::Request,
    pub(crate) source_workspace_id: Option<String>,
    pub(crate) source_cwd: Option<std::path::PathBuf>,
    pub(crate) result: Result<WorktreeReadData, (String, String)>,
    pub(crate) respond_to: std::sync::mpsc::Sender<String>,
}

#[derive(Debug)]
pub(crate) struct WorktreeReadData {
    pub source_checkout_path: std::path::PathBuf,
    pub source_repo_root: std::path::PathBuf,
    pub repo_key: String,
    pub repo_name: String,
    pub entries: Vec<crate::worktree::ExistingWorktree>,
}

/// An event from a background task to the main loop.
#[derive(Debug)]
pub enum AppEvent {
    /// A pane's child process exited.
    PaneDied {
        pane_id: PaneId,
        /// Identifies the exact PTY runtime that exited. `None` is reserved for
        /// synthetic/test events that intentionally target the current runtime.
        runtime_epoch: Option<u64>,
        exit_reason: crate::platform::ChildExitReason,
    },
    /// A worktree-removal runtime could not be restored normally.
    WorktreeRuntimeRestoreFailed { pane_id: PaneId, operation_id: u64 },
    /// Process detection identified an agent before its screen state was confirmed.
    AgentProcessDetected {
        pane_id: PaneId,
        /// Runtime that produced this detector observation. `None` is reserved
        /// for synthetic/test events targeting the current runtime.
        runtime_epoch: Option<u64>,
        agent: Agent,
        observed_at: Instant,
    },
    /// The current Codex input screen is visible during managed startup.
    CodexPromptObserved { pane_id: PaneId, ready: bool },
    /// Fallback detector state changed in a pane.
    StateChanged {
        pane_id: PaneId,
        /// Runtime that produced this detector observation. `None` is reserved
        /// for synthetic/test events targeting the current runtime.
        runtime_epoch: Option<u64>,
        agent: Option<Agent>,
        state: AgentState,
        visible_blocker: bool,
        visible_working: bool,
        process_exited: bool,
        observed_at: Instant,
    },
    /// Orthogonal live input-prompt presence changed in a pane.
    InputStateChanged {
        pane_id: PaneId,
        /// Runtime that produced this detector observation. `None` is reserved
        /// for synthetic/test events targeting the current runtime.
        runtime_epoch: Option<u64>,
        prompt: Option<crate::detect::InputPrompt>,
    },
    /// Hook-authoritative agent state was reported for a pane.
    HookStateReported {
        pane_id: PaneId,
        source: String,
        agent_label: String,
        state: AgentState,
        message: Option<String>,
        seq: Option<u64>,
        session_ref: Option<crate::agent_resume::AgentSessionRef>,
        /// Active native tree leaf reported with this state observation.
        session_cursor: Option<String>,
        /// Harness process that owns `session_cursor`.
        process_pid: Option<u32>,
        /// In-process background jobs the agent counted with this report;
        /// `None` when the report carried no count.
        background_jobs: Option<u32>,
        /// Active context compaction state reported by the agent hook.
        compacting: Option<crate::api::schema::PaneAgentCompacting>,
        /// Why the run that this report ends stopped.
        stop_reason: Option<crate::api::schema::AgentStopReason>,
        /// The provider wait that holds the current run.
        provider_wait: Option<crate::terminal::ProviderWait>,
        /// The sign-in or setup the agent reports it needs first.
        setup_required: Option<crate::detect::SetupReason>,
        heartbeat: bool,
    },
    /// Agent session identity was reported without state authority.
    AgentSessionReported {
        pane_id: PaneId,
        source: String,
        agent_label: String,
        seq: Option<u64>,
        session_ref: Option<crate::agent_resume::AgentSessionRef>,
        session_path: Option<String>,
        session_cursor: Option<String>,
        process_pid: Option<u32>,
        session_start_source: Option<String>,
    },
    /// A worker thread found a relocated omp session file in a sibling folder
    /// after `/move`; update the terminal's remembered path if it still points
    /// at `old_path`.
    OmpSessionPathRelocated {
        terminal_id: crate::terminal::TerminalId,
        old_path: std::path::PathBuf,
        new_path: std::path::PathBuf,
    },
    /// Background transcript staging and destination-file verification finished.
    AgentSessionTransferPrepared {
        terminal_id: crate::terminal::TerminalId,
        transfer_id: String,
        result: Box<
            Result<
                crate::session_transfer::PreparedTransfer,
                crate::session_transfer::TransferError,
            >,
        >,
    },
    /// Background source/destination fingerprint verification finished after
    /// the user confirmed, while the source runtime was still alive.
    AgentSessionTransferCutoverVerified {
        terminal_id: crate::terminal::TerminalId,
        transfer_id: String,
        result: Result<(), crate::session_transfer::TransferError>,
    },
    /// Background native JSONL verification finished for an exact Codex
    /// target or rollback process.
    AgentSessionTransferRuntimeVerified {
        terminal_id: crate::terminal::TerminalId,
        transfer_id: String,
        kind: crate::session_transfer::RuntimeVerificationKind,
        process_pid: u32,
        result: Result<(), crate::session_transfer::TransferError>,
    },
    /// A reporter supplied the command that resumes its own session.
    AgentResumeReported {
        pane_id: PaneId,
        source: String,
        agent_label: String,
        seq: Option<u64>,
        argv: Vec<String>,
    },
    /// A pane held by a self-reported agent is back at its idle shell.
    ReportedAgentShellReturned {
        pane_id: PaneId,
        observed_at: std::time::Instant,
    },
    /// Display-only agent metadata was reported for a pane.
    HookMetadataReported {
        pane_id: PaneId,
        source: String,
        agent_label: Option<String>,
        applies_to_source: Option<String>,
        title: Option<String>,
        display_agent: Option<String>,
        state_labels: std::collections::HashMap<String, String>,
        clear_title: bool,
        clear_display_agent: bool,
        clear_state_labels: bool,
        seq: Option<u64>,
        ttl: Option<std::time::Duration>,
    },
    /// Hook authority was explicitly cleared for a pane.
    HookAuthorityCleared {
        pane_id: PaneId,
        source: Option<String>,
        seq: Option<u64>,
    },
    /// The current detected agent gracefully released this pane back to the shell.
    HookAgentReleased {
        pane_id: PaneId,
        source: String,
        agent_label: String,
        known_agent: Option<Agent>,
        seq: Option<u64>,
    },
    /// A new version is available through the active installation manager.
    UpdateReady {
        version: String,
        install_command: String,
    },
    /// Remote agent detection manifest update check finished.
    AgentDetectionManifestsUpdated {
        updated: Vec<crate::detect::manifest_update::ManifestUpdateCommit>,
        activated: Vec<crate::detect::Agent>,
        status: crate::detect::manifest_update::ManifestUpdateStatus,
    },
    /// A pane child emitted one or more executable BEL characters.
    /// The host-facing process forwards them to its outer terminal.
    TerminalBell { pane_id: PaneId, count: u16 },
    /// A pane child emitted a valid OSC 52 clipboard write. The main loop
    /// re-emits it through herdr's own clipboard writer.
    ClipboardWrite { content: Vec<u8> },
    /// A pane child reported its shell current directory through terminal
    /// metadata such as OSC 7.
    TerminalCwdReported {
        pane_id: PaneId,
        cwd: std::path::PathBuf,
    },
    /// Background git status refresh completed for workspaces.
    GitStatusRefreshed {
        results: Vec<WorkspaceGitStatus>,
        cache_updates: Vec<(std::path::PathBuf, GitStatusCacheEntry)>,
    },
    /// Background validation of a saved membership after session restore.
    RestoredWorktreeSpaceChecked {
        workspace_id: String,
        expected: crate::workspace::WorktreeSpaceMembership,
        valid: bool,
    },
    /// A configured tab bar status command finished.
    TabBarCommandFinished {
        generation: u64,
        segment_index: usize,
        result: Result<Option<String>, String>,
    },
    /// One topic of an omp agent changed, read from endpoint `generation` of
    /// the terminal's control socket (`agent.topics.changed`).
    #[cfg(unix)]
    AgentTopicsChanged {
        terminal_id: String,
        generation: u64,
        change: crate::agent_topics::control::TopicChange,
    },
    /// An omp agent was asked for its topics, and answered or failed to: a
    /// `when_idle` Topics switch waiting for them can go on.
    #[cfg(unix)]
    AgentTopicsAsked {
        terminal_id: String,
        generation: u64,
    },
    /// A background live account-usage fetch finished. On any failure/timeout the
    /// handler leaves the cache untouched; the error decides when to try again.
    UsageRefreshed {
        account_id: String,
        usage: Result<(crate::api::schema::AccountUsage, bool), crate::app::UsageFetchError>,
    },
    /// The background work worker answered a batch of agents
    /// (`App::sync_background_work`): their counts, each for the session it
    /// read.
    AgentBackgroundWorkRefreshed {
        results: Vec<crate::app::BackgroundWorkResult>,
    },
    /// The agent-files watcher finished a batch and found panes whose file list
    /// revision changed.
    AgentFilesRefreshed { changed: Vec<(String, u64)> },
    /// A background transcript read for a terminal-typed prompt finished.
    /// `page` is `None` when the transcript could not be read.
    PromptLogTextResolved {
        entry_id: String,
        page: Option<PromptLogTextPage>,
    },
    /// The `agent.prompt` submission behind a pending chat prompt log entry
    /// finished: `delivered` is true once Enter reached the agent.
    PromptLogSubmissionSettled { entry_id: String, delivered: bool },
    /// A tracked `agent.prompt` submission confirmed Enter reached the agent.
    /// The terminal's brokered prompt log settles from here, so the delivery
    /// (and any forgotten span it widens) reaches the pane snapshot without
    /// waiting for the next agent state change or prompt.
    BrokeredPromptDelivered { terminal_id: String },
    /// These omps run without gitmoot's add-on; `None` when it was just
    /// installed for the first time, so that all that run do.
    OmpsLackAddOn { terminal_ids: Option<Vec<String>> },
    /// An omp was told to read its add-ons again; `try_again` when it could
    /// not take that now.
    OmpReloadEnded {
        terminal_id: String,
        try_again: bool,
    },
    /// A plugin action or event command finished.
    PluginCommandFinished {
        log_id: String,
        finished_unix_ms: u64,
        exit_code: Option<i32>,
        stdout: String,
        stderr: String,
        error: Option<String>,
    },
    /// Background `git worktree add` completed.
    WorktreeAddFinished(Box<WorktreeAddResult>),
    /// Background `git worktree remove` completed.
    WorktreeRemoveFinished(Box<WorktreeRemoveResult>),
    /// Background worktree discovery completed for an API list/open request.
    WorktreeReadFinished(Box<WorktreeReadResult>),
    /// Direct fast-path PTY input was written off the app loop; drain
    /// ordered composer/origin/turn-abort metadata up to `up_to_seq` onto `AppState`.
    DirectInputMeta { up_to_seq: u64 },
    /// Wakeup for retained byte-0 PTY attribution entries queued durably in
    /// `App::byte_zero_attribution_queue` up to `up_to_seq`.
    ByteZeroAttributionWake { up_to_seq: u64 },
}

impl AppEvent {
    pub(crate) fn affects_agent_lifecycle(&self) -> bool {
        matches!(
            self,
            Self::PaneDied { .. }
                | Self::WorktreeRuntimeRestoreFailed { .. }
                | Self::AgentProcessDetected { .. }
                | Self::StateChanged { .. }
                | Self::InputStateChanged { .. }
                | Self::HookStateReported { .. }
                | Self::ReportedAgentShellReturned { .. }
                | Self::HookAuthorityCleared { .. }
                | Self::HookAgentReleased { .. }
        )
    }

    /// The pane an agent's own report (a hook or a self-reported shell return)
    /// is about.
    pub(crate) fn agent_report_pane_id(&self) -> Option<PaneId> {
        match self {
            Self::HookStateReported { pane_id, .. }
            | Self::HookMetadataReported { pane_id, .. }
            | Self::HookAuthorityCleared { pane_id, .. }
            | Self::HookAgentReleased { pane_id, .. }
            | Self::AgentSessionReported { pane_id, .. }
            | Self::AgentResumeReported { pane_id, .. }
            | Self::ReportedAgentShellReturned { pane_id, .. } => Some(*pane_id),
            _ => None,
        }
    }

    pub(crate) fn detector_runtime(&self) -> Option<(PaneId, Option<u64>)> {
        match self {
            Self::AgentProcessDetected {
                pane_id,
                runtime_epoch,
                ..
            }
            | Self::StateChanged {
                pane_id,
                runtime_epoch,
                ..
            }
            | Self::InputStateChanged {
                pane_id,
                runtime_epoch,
                ..
            } => Some((*pane_id, *runtime_epoch)),
            _ => None,
        }
    }
}
