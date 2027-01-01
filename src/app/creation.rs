use std::path::PathBuf;

use super::{
    api_helpers::{pane_agent_status, tab_attention_priority},
    App, Mode,
};
use crate::api::schema::{EventData, EventEnvelope, EventKind};
use crate::{config::NewTerminalCwdConfig, workspace::Workspace};

/// How current the facts of a pane must be that cost a screen read or a `/proc` lookup.
#[derive(Clone, Copy)]
pub(super) enum PaneRead {
    /// Read now. For one pane, and for every decision about writing into it.
    Exact,
    /// For listings of every pane, which clients repeat several times a second: the composer
    /// is read again only when the screen changed, the foreground directory is a few
    /// seconds old at most. Never for an event: clients keep that value until the next one.
    Listed,
    /// For an event sent on every title change: the composer as in a listing, the foreground
    /// directory read now.
    TitleEvent,
}

pub(crate) fn resolve_new_terminal_cwd(
    policy: &NewTerminalCwdConfig,
    follow_cwd: Option<PathBuf>,
) -> PathBuf {
    match policy {
        NewTerminalCwdConfig::Follow => follow_cwd
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("/")),
        NewTerminalCwdConfig::Home => std::env::var_os("HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("/")),
        NewTerminalCwdConfig::Current => {
            std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"))
        }
        NewTerminalCwdConfig::Path(path) => crate::worktree::expand_tilde_path(path),
    }
}

fn composer_info_from_assessment(
    assessment: crate::terminal::ComposerAssessment,
) -> crate::api::schema::ComposerInfo {
    use crate::api::schema::{
        ComposerCursorEvidence as Cursor, ComposerProvenance as Provenance,
        ComposerRegionEvidence as Region, ComposerState as State, ComposerStyleEvidence as Style,
    };
    use crate::terminal::{
        ComposerAssessmentState, ComposerCursorObservation, ComposerInputSource,
        ComposerRegionObservation, ComposerStyleObservation,
    };

    crate::api::schema::ComposerInfo {
        submit_abandoned: false,
        author: match assessment.source {
            Some(ComposerInputSource::Human) => Some(crate::api::schema::ComposerAuthor::Human),
            Some(ComposerInputSource::Api) | Some(ComposerInputSource::AgentPrompt) => {
                Some(crate::api::schema::ComposerAuthor::ApiClient)
            }
            None => None,
        },
        state: match assessment.state {
            ComposerAssessmentState::Empty => State::Empty,
            ComposerAssessmentState::DraftPresent => State::DraftPresent,
            ComposerAssessmentState::Unknown => State::Unknown,
        },
        attempt_id: assessment.attempt_id,
        evidence: crate::api::schema::ComposerEvidence {
            provenance: match assessment.source {
                Some(ComposerInputSource::Human) => Provenance::Human,
                Some(ComposerInputSource::Api) => Provenance::Api,
                Some(ComposerInputSource::AgentPrompt) => Provenance::AgentPrompt,
                None => Provenance::None,
            },
            region: match assessment.visual.region {
                ComposerRegionObservation::Empty => Region::Empty,
                ComposerRegionObservation::Text => Region::Text,
                ComposerRegionObservation::Missing => Region::Missing,
                ComposerRegionObservation::Unavailable => Region::Unavailable,
            },
            cursor: match assessment.visual.cursor {
                ComposerCursorObservation::Draft => Cursor::Draft,
                ComposerCursorObservation::Suggestion => Cursor::Suggestion,
                ComposerCursorObservation::Conflict => Cursor::Conflict,
                ComposerCursorObservation::Unavailable => Cursor::Unavailable,
            },
            style: match assessment.visual.style {
                ComposerStyleObservation::Neutral => Style::Neutral,
                ComposerStyleObservation::Conflict => Style::Conflict,
                ComposerStyleObservation::Unavailable => Style::Unavailable,
            },
            frame_stable: assessment.visual.frame_stable,
        },
    }
}

/// Build a fresh [`crate::api::schema::ComposerInfo`] for a newly committed
/// `agent.prompt` write from the live composer frame, its committed
/// [`crate::terminal::ComposerWrite`], and its active [`crate::terminal::PromptSubmitWatch`].
/// Never patches onto a stale pre-write snapshot.
pub(crate) fn composer_info_for_committed_prompt(
    agent: crate::detect::Agent,
    frame: &crate::pane::TerminalComposerFrame,
    content_seq: u64,
    write: &crate::terminal::ComposerWrite,
    watch: &crate::terminal::PromptSubmitWatch,
    displaced_submit_unknown: bool,
) -> crate::api::schema::ComposerInfo {
    use std::sync::atomic::Ordering;

    let assessment = crate::terminal::assess_composer(
        Some(write),
        crate::detect::manifest::composer_visual_observation(
            agent,
            &frame.screen,
            frame.cursor,
            frame.frame_stable,
            content_seq,
        ),
    );
    let mut composer = composer_info_from_assessment(assessment);
    composer.submit_abandoned = displaced_submit_unknown || watch.abandoned.load(Ordering::SeqCst);
    if !composer.submit_abandoned
        && composer.evidence.provenance == crate::api::schema::ComposerProvenance::AgentPrompt
    {
        if composer.state == crate::api::schema::ComposerState::DraftPresent {
            watch.draft_observed.store(true, Ordering::SeqCst);
        } else if watch.submitted.load(Ordering::SeqCst)
            && watch.draft_observed.load(Ordering::SeqCst)
            && composer.evidence.is_stable_empty()
        {
            composer.state = crate::api::schema::ComposerState::Empty;
        }
    }
    composer
}

pub(super) fn launch_cwd_for_terminal(
    terminal_id: &crate::terminal::TerminalId,
    terminals: &std::collections::HashMap<
        crate::terminal::TerminalId,
        crate::terminal::TerminalState,
    >,
    terminal_runtimes: &crate::terminal::TerminalRuntimeRegistry,
) -> Option<PathBuf> {
    terminal_runtimes
        .get(terminal_id)
        .and_then(|runtime| runtime.follow_cwd())
        .or_else(|| {
            terminals
                .get(terminal_id)
                .map(|terminal| terminal.cwd.clone())
        })
}

/// Whose a write is: `mine` for a HerdrUp client acting for the owner,
/// `other` for anyone else.
pub(crate) fn input_origin(
    input_source: Option<crate::api::schema::InputSource>,
) -> crate::terminal::TurnOrigin {
    match input_source {
        Some(crate::api::schema::InputSource::App) => crate::terminal::TurnOrigin::Mine,
        None => crate::terminal::TurnOrigin::Other,
    }
}

const ATTRIBUTION_STATE_IN_FLIGHT: u8 = 1 << 0;
const ATTRIBUTION_STATE_HAS_ENTRIES: u8 = 1 << 1;

struct ClearAttributionInFlightOnDrop<'a> {
    state: &'a std::sync::atomic::AtomicU8,
    entries_non_empty: bool,
    armed: bool,
}

impl Drop for ClearAttributionInFlightOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.state.store(
                if self.entries_non_empty {
                    ATTRIBUTION_STATE_HAS_ENTRIES
                } else {
                    0
                },
                std::sync::atomic::Ordering::Release,
            );
        }
    }
}

/// Allocation-free 2-scalar summary of any sequence of [`crate::terminal::TurnOrigin`]
/// writes (lossless under `TerminalState::record_input_origin`: remembers
/// whether any owner write occurred and the final origin).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TurnOriginSummary {
    pub(crate) saw_mine: bool,
    pub(crate) last_origin: Option<crate::terminal::TurnOrigin>,
}

impl TurnOriginSummary {
    pub(crate) const fn from_origin(origin: Option<crate::terminal::TurnOrigin>) -> Self {
        Self {
            saw_mine: matches!(origin, Some(crate::terminal::TurnOrigin::Mine)),
            last_origin: origin,
        }
    }

    pub(crate) fn merge(&mut self, next: Self) {
        self.saw_mine |= next.saw_mine;
        if next.last_origin.is_some() {
            self.last_origin = next.last_origin;
        }
    }

    pub(crate) fn to_origins(self) -> ([crate::terminal::TurnOrigin; 2], usize) {
        let mut out = [crate::terminal::TurnOrigin::Other; 2];
        let mut len = 0;
        if self.saw_mine {
            out[len] = crate::terminal::TurnOrigin::Mine;
            len += 1;
        }
        if self.last_origin == Some(crate::terminal::TurnOrigin::Other) {
            out[len] = crate::terminal::TurnOrigin::Other;
            len += 1;
        }
        (out, len)
    }
}

#[derive(Debug)]
pub(crate) enum ByteZeroAttributionPayload {
    Prompt {
        terminal_id: crate::terminal::TerminalId,
        runtime_epoch: u64,
        attempt_id: String,
        baseline_content_seq: u64,
        origin: crate::terminal::TurnOrigin,
        submit_watch: std::sync::Arc<crate::terminal::PromptSubmitWatch>,
    },
    Ordinary {
        terminal_id: crate::terminal::TerminalId,
        runtime_epoch: Option<u64>,
        direct_handle: Option<crate::pane::DirectInputHandle>,
        composer_write: Option<(crate::terminal::ComposerInputSource, u64, bool, bool)>,
        origins: TurnOriginSummary,
        _receipt_permit: Option<crate::api::input_registry::DirectReceiptPermit>,
    },
}

#[derive(Debug)]
pub(crate) struct SequencedByteZeroAttribution {
    pub(crate) order_seq: u64,
    pub(crate) last_order_seq: u64,
    pub(crate) write_seq: u64,
    pub(crate) payload: ByteZeroAttributionPayload,
}

/// Durable, causally ordered queue retaining stamped byte-0 PTY attribution
/// completions until `App` consumes them.
///
/// The bounded `AppEventSender` channel is used strictly as a wakeup mechanism:
/// even when the channel is saturated, entries remain retained in `entries` with
/// their exact causal `order_seq` stamped before subsequent lifecycle
/// observations (`StateChanged`), so `App` always drains them before processing
/// any later lifecycle event or status query.
pub(crate) struct ByteZeroAttributionQueue {
    entries: std::sync::Mutex<std::collections::VecDeque<SequencedByteZeroAttribution>>,
    state: std::sync::atomic::AtomicU8,
    notify: std::sync::Arc<tokio::sync::Notify>,
}

impl Default for ByteZeroAttributionQueue {
    fn default() -> Self {
        Self {
            entries: std::sync::Mutex::new(std::collections::VecDeque::new()),
            state: std::sync::atomic::AtomicU8::new(0),
            notify: std::sync::Arc::new(tokio::sync::Notify::new()),
        }
    }
}

impl ByteZeroAttributionQueue {
    pub(crate) fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::default())
    }

    pub(crate) fn notify(&self) -> std::sync::Arc<tokio::sync::Notify> {
        std::sync::Arc::clone(&self.notify)
    }

    pub(crate) fn notify_overflow(&self) {
        self.notify.notify_one();
    }

    pub(crate) fn has_entries(&self) -> bool {
        self.state.load(std::sync::atomic::Ordering::Acquire) != 0
    }

    fn insert_ordered(
        entries: &mut std::collections::VecDeque<SequencedByteZeroAttribution>,
        entry: SequencedByteZeroAttribution,
    ) {
        if entries
            .back()
            .is_none_or(|back| back.order_seq <= entry.order_seq)
        {
            entries.push_back(entry);
        } else {
            let pos = entries
                .iter()
                .rposition(|existing| existing.order_seq <= entry.order_seq)
                .map_or(0, |idx| idx + 1);
            entries.insert(pos, entry);
        }
    }

    /// Durably record a byte-0 completion with a pre-stamped causal `order_seq`
    /// without emitting a channel wake.
    pub(crate) fn push_retained_with_seq(
        &self,
        order_seq: u64,
        write_seq: u64,
        payload: ByteZeroAttributionPayload,
    ) -> u64 {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut in_flight_guard = ClearAttributionInFlightOnDrop {
            state: &self.state,
            entries_non_empty: !entries.is_empty(),
            armed: true,
        };
        self.state.fetch_or(
            ATTRIBUTION_STATE_IN_FLIGHT,
            std::sync::atomic::Ordering::Release,
        );
        Self::insert_ordered(
            &mut entries,
            SequencedByteZeroAttribution {
                order_seq,
                last_order_seq: order_seq,
                write_seq,
                payload,
            },
        );
        in_flight_guard.armed = false;
        self.state.store(
            ATTRIBUTION_STATE_HAS_ENTRIES,
            std::sync::atomic::Ordering::Release,
        );
        order_seq
    }

    /// Durably record a byte-0 completion with a pre-stamped causal `order_seq`
    /// and wake the app loop. Never drops the completion on a full channel.
    pub(crate) fn push_with_seq(
        &self,
        order_seq: u64,
        write_seq: u64,
        payload: ByteZeroAttributionPayload,
        event_tx: &crate::events::AppEventSender,
    ) -> u64 {
        let order_seq = self.push_retained_with_seq(order_seq, write_seq, payload);
        if event_tx
            .try_send_with_seq(
                order_seq,
                crate::events::AppEvent::ByteZeroAttributionWake {
                    up_to_seq: order_seq,
                },
            )
            .is_err()
        {
            self.notify.notify_one();
        }
        order_seq
    }

    /// Durably record a byte-0 completion with a fresh monotonic causal
    /// `order_seq` and wake the app loop.
    #[cfg(test)]
    pub(crate) fn push(
        &self,
        write_seq: u64,
        payload: ByteZeroAttributionPayload,
        event_tx: &crate::events::AppEventSender,
    ) -> u64 {
        let order_seq = crate::events::next_app_event_order_seq();
        self.push_with_seq(order_seq, write_seq, payload, event_tx)
    }

    /// Record a direct-input byte-0 completion with its pre-stamped causal
    /// `order_seq`, coalescing in-place into the back entry when zero
    /// intervening events/prompts occurred on this runtime (dropping the
    /// redundant `receipt_permit` immediately so retained memory stays O(1)).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push_direct_with_seq(
        &self,
        order_seq: u64,
        write_seq: u64,
        terminal_id: crate::terminal::TerminalId,
        handle: crate::pane::DirectInputHandle,
        composer_baseline: u64,
        origins: TurnOriginSummary,
        receipt_permit: crate::api::input_registry::DirectReceiptPermit,
        event_tx: &crate::events::AppEventSender,
    ) {
        let wake_seq = {
            let mut entries = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut in_flight_guard = ClearAttributionInFlightOnDrop {
                state: &self.state,
                entries_non_empty: !entries.is_empty(),
                armed: true,
            };
            self.state.fetch_or(
                ATTRIBUTION_STATE_IN_FLIGHT,
                std::sync::atomic::Ordering::Release,
            );
            let coalesced = entries.back_mut().is_some_and(|back| {
                if back.last_order_seq + 1 != order_seq || write_seq < back.write_seq {
                    return false;
                }
                let ByteZeroAttributionPayload::Ordinary {
                    terminal_id: back_tid,
                    runtime_epoch: None,
                    direct_handle: Some(back_handle),
                    composer_write: back_composer_write,
                    origins: back_origins,
                    ..
                } = &mut back.payload
                else {
                    return false;
                };
                if back_tid != &terminal_id || !back_handle.same_runtime(&handle) {
                    return false;
                }
                back.last_order_seq = order_seq;
                back.write_seq = write_seq;
                *back_composer_write = Some((
                    crate::terminal::ComposerInputSource::Api,
                    composer_baseline,
                    true,
                    false,
                ));
                back_origins.merge(origins);
                true
            });
            if coalesced {
                // Dropping `receipt_permit` here immediately releases the
                // folded receipt slot so total retained receipts stays bounded.
                drop(receipt_permit);
                in_flight_guard.armed = false;
                self.state.store(
                    ATTRIBUTION_STATE_HAS_ENTRIES,
                    std::sync::atomic::Ordering::Release,
                );
                None
            } else {
                Self::insert_ordered(
                    &mut entries,
                    SequencedByteZeroAttribution {
                        order_seq,
                        last_order_seq: order_seq,
                        write_seq,
                        payload: ByteZeroAttributionPayload::Ordinary {
                            terminal_id,
                            runtime_epoch: None,
                            direct_handle: Some(handle),
                            composer_write: Some((
                                crate::terminal::ComposerInputSource::Api,
                                composer_baseline,
                                true,
                                false,
                            )),
                            origins,
                            _receipt_permit: Some(receipt_permit),
                        },
                    },
                );
                in_flight_guard.armed = false;
                self.state.store(
                    ATTRIBUTION_STATE_HAS_ENTRIES,
                    std::sync::atomic::Ordering::Release,
                );
                Some(order_seq)
            }
        };
        if let Some(order_seq) = wake_seq {
            if event_tx
                .try_send_with_seq(
                    order_seq,
                    crate::events::AppEvent::ByteZeroAttributionWake {
                        up_to_seq: order_seq,
                    },
                )
                .is_err()
            {
                self.notify.notify_one();
            }
        }
    }

    /// Drain all retained entries causally at or before `up_to_seq`, ordered
    /// strictly by ascending PTY `write_seq` so an earlier positive write can
    /// never be suppressed by a later write's watermark.
    pub(crate) fn drain_up_to(&self, up_to_seq: u64) -> Vec<SequencedByteZeroAttribution> {
        if !self.has_entries() {
            return Vec::new();
        }
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut drained = Vec::new();
        while entries
            .front()
            .is_some_and(|entry| entry.order_seq <= up_to_seq)
        {
            if let Some(entry) = entries.pop_front() {
                drained.push(entry);
            }
        }
        self.state.store(
            if entries.is_empty() {
                0
            } else {
                ATTRIBUTION_STATE_HAS_ENTRIES
            },
            std::sync::atomic::Ordering::Release,
        );
        drained.sort_by_key(|entry| entry.write_seq);
        drained
    }
}

#[derive(Debug, Clone)]
pub(crate) struct OrdinaryInputAttribution {
    pub(crate) terminal_id: crate::terminal::TerminalId,
    pub(crate) runtime_epoch: u64,
    pub(crate) composer_write: Option<(crate::terminal::ComposerInputSource, u64, bool, bool)>,
    pub(crate) origins: TurnOriginSummary,
}

/// Bridges ordinary user/API PTY writes (`pane.send_text`, `pane.send_input`,
/// `pane.send_keys`, `agent.send_keys`, interactive terminal attach/shell
/// input) onto the exact same serialized writer byte-0 `write_seq` timeline as
/// `agent.prompt`.
///
/// The byte-0 hook ALWAYS publishes directly into `ByteZeroAttributionQueue`
/// inside the writer callback (never deferred until `finish()`), so a later
/// direct write or lifecycle event can NEVER drain ahead of an earlier ordinary
/// write and advance `last_prompt_write_seq` past it.
pub(crate) struct PendingByteZeroAttribution {
    published_order_seq: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl std::fmt::Debug for PendingByteZeroAttribution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingByteZeroAttribution")
            .field(
                "published_order_seq",
                &self
                    .published_order_seq
                    .load(std::sync::atomic::Ordering::Relaxed),
            )
            .finish()
    }
}

impl PendingByteZeroAttribution {
    pub(crate) fn new(
        attribution_queue: std::sync::Arc<ByteZeroAttributionQueue>,
        event_tx: crate::events::AppEventSender,
        attribution: OrdinaryInputAttribution,
    ) -> (Self, Box<dyn FnOnce(u64, u64) + Send>) {
        let published_order_seq = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let hook_published = std::sync::Arc::clone(&published_order_seq);
        let hook: Box<dyn FnOnce(u64, u64) + Send> = Box::new(move |write_seq, order_seq| {
            let order_seq = attribution_queue.push_with_seq(
                order_seq,
                write_seq,
                ByteZeroAttributionPayload::Ordinary {
                    terminal_id: attribution.terminal_id,
                    runtime_epoch: Some(attribution.runtime_epoch),
                    direct_handle: None,
                    composer_write: attribution.composer_write,
                    origins: attribution.origins,
                    _receipt_permit: None,
                },
                &event_tx,
            );
            hook_published.store(order_seq, std::sync::atomic::Ordering::Release);
        });
        (
            Self {
                published_order_seq,
            },
            hook,
        )
    }

    /// If byte 0 already fired synchronously on this call, eagerly drain up to
    /// its published `order_seq` whenever no earlier internal event or pending
    /// send precedes it (keeping synchronous callers immediately consistent
    /// without ever overtaking earlier events).
    pub(crate) fn finish(self, app: &mut App) {
        let order_seq = self
            .published_order_seq
            .load(std::sync::atomic::Ordering::Acquire);
        if order_seq == 0 {
            return;
        }
        let mut cutoff = order_seq;
        if let Some(min_pending) = app.event_rx.min_pending_lifecycle_send_seq() {
            cutoff = cutoff.min(min_pending.saturating_sub(1));
        }
        if let Some(min_queued) = app.event_rx.min_queued_lifecycle_seq() {
            if min_queued < order_seq {
                cutoff = cutoff.min(min_queued.saturating_sub(1));
            }
        }
        if cutoff > 0 {
            app.drain_direct_input_meta_up_to(cutoff);
        }
        if cutoff == order_seq {
            app.event_rx.discard_byte_zero_wake(order_seq);
        }
    }
}

impl App {
    /// Look up the currently active runtime for `terminal_id`, respecting
    /// test-injected runtimes in `#[cfg(test)]`.
    pub(crate) fn runtime_for_terminal_id(
        &self,
        terminal_id: &crate::terminal::TerminalId,
    ) -> Option<&crate::terminal::TerminalRuntime> {
        #[cfg(test)]
        if let Some((ws_idx, pane_id)) = self.state.pane_location_for_terminal(terminal_id) {
            if let Some(runtime) = self
                .state
                .workspaces
                .get(ws_idx)
                .and_then(|ws| ws.test_runtimes.get(&pane_id))
            {
                return Some(runtime);
            }
            if let Some(runtime) = self
                .state
                .workspaces
                .get(ws_idx)
                .and_then(|ws| ws.tabs.iter().find_map(|tab| tab.runtimes.get(&pane_id)))
            {
                return Some(runtime);
            }
        }
        self.terminal_runtimes.get(terminal_id)
    }

    /// Commit ordinary PTY input attribution in strictly serialized byte-0
    /// `write_seq` order. Stale completions from a superseded PTY runtime
    /// (mismatched `runtime_epoch` or `direct_handle`) or with
    /// `write_seq <= last_prompt_write_seq` are ignored.
    pub(crate) fn handle_input_attribution_committed(
        &mut self,
        terminal_id: &str,
        runtime_epoch: Option<u64>,
        direct_handle: Option<&crate::pane::DirectInputHandle>,
        write_seq: u64,
        composer_write: Option<(crate::terminal::ComposerInputSource, u64, bool, bool)>,
        origins: &[crate::terminal::TurnOrigin],
    ) {
        if direct_handle.is_some() || runtime_epoch.is_some() {
            let terminal_key = crate::terminal::TerminalId::from_persisted(terminal_id.to_owned());
            let Some(runtime) = self.runtime_for_terminal_id(&terminal_key) else {
                return;
            };
            if let Some(handle) = direct_handle {
                if !runtime.matches_direct_input_handle(handle) {
                    return;
                }
            }
            if let Some(expected_epoch) = runtime_epoch {
                if runtime.epoch() != expected_epoch {
                    return;
                }
            }
        }
        let Some(terminal) = self.state.terminals.get_mut(terminal_id) else {
            return;
        };
        terminal.commit_input_attribution(write_seq, composer_write, origins);
    }

    pub(crate) fn pane_terminal_id(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
    ) -> Option<crate::terminal::TerminalId> {
        self.state
            .workspaces
            .get(ws_idx)?
            .terminal_id(pane_id)
            .cloned()
    }

    /// Admit a brokered prompt sent for `origin` (the owner's or anyone
    /// else's), before it is written, so the transcript can mark its user turn
    /// once the submission reports it delivered through the returned handle.
    /// `None` when the pane has no terminal; an error while too many of that
    /// origin are still submitting.
    pub(crate) fn admit_pane_brokered_prompt(
        &mut self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
        text: &str,
        origin: crate::terminal::TurnOrigin,
    ) -> Result<
        Option<crate::agent_transcript::PromptOutcome>,
        crate::agent_transcript::TooManyPendingPrompts,
    > {
        let Some(terminal_id) = self
            .state
            .workspaces
            .get(ws_idx)
            .and_then(|workspace| workspace.terminal_id(pane_id))
            .cloned()
        else {
            return Ok(None);
        };
        let Some(terminal) = self.state.terminals.get_mut(&terminal_id) else {
            return Ok(None);
        };
        let saved_changed = terminal.brokered_prompts.prune();
        let outcome = terminal.brokered_prompts.admit(
            text,
            crate::app::actions::current_unix_ms(),
            origin,
        )?;
        if saved_changed {
            self.state.mark_session_dirty();
        }
        Ok(Some(outcome))
    }

    pub(super) fn seed_cwd_from_workspace(&self, ws_idx: usize) -> Option<PathBuf> {
        self.state
            .workspaces
            .get(ws_idx)?
            .resolved_identity_cwd_from(&self.state.terminals, &self.terminal_runtimes)
    }

    pub(super) fn launch_cwd_for_pane_in_workspace(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
    ) -> Option<PathBuf> {
        let workspace = self.state.workspaces.get(ws_idx)?;
        let tab = workspace
            .tabs
            .get(workspace.find_tab_index_for_pane(pane_id)?)?;
        launch_cwd_for_terminal(
            tab.terminal_id(pane_id)?,
            &self.state.terminals,
            &self.terminal_runtimes,
        )
    }

    pub(super) fn focused_pane_cwd_in_workspace(&self, ws_idx: usize) -> Option<PathBuf> {
        let pane_id = self.state.workspaces.get(ws_idx)?.focused_pane_id()?;
        self.launch_cwd_for_pane_in_workspace(ws_idx, pane_id)
    }

    pub(super) fn resolve_new_terminal_cwd(&self, follow_cwd: Option<PathBuf>) -> PathBuf {
        resolve_new_terminal_cwd(&self.state.new_terminal_cwd, follow_cwd)
    }

    pub(crate) fn resolved_new_workspace_cwd_from(&self, ws_idx: usize) -> PathBuf {
        let tab_idx = self
            .state
            .workspaces
            .get(ws_idx)
            .map(crate::workspace::Workspace::active_tab_index);
        self.resolved_new_workspace_cwd_from_tab(ws_idx, tab_idx)
    }

    pub(crate) fn resolved_new_workspace_cwd_from_tab(
        &self,
        ws_idx: usize,
        tab_idx: Option<usize>,
    ) -> PathBuf {
        let follow_cwd = tab_idx
            .and_then(|tab_idx| self.state.workspaces.get(ws_idx)?.tabs.get(tab_idx))
            .map(|tab| tab.layout.focused())
            .and_then(|pane_id| self.launch_cwd_for_pane_in_workspace(ws_idx, pane_id))
            .or_else(|| self.seed_cwd_from_workspace(ws_idx));
        self.resolve_new_terminal_cwd(follow_cwd)
    }

    pub(super) fn workspace_creation_source(&self) -> Option<usize> {
        if self.state.mode == Mode::Navigate
            && self.state.workspaces.get(self.state.selected).is_some()
        {
            return Some(self.state.selected);
        }

        self.state.active.or_else(|| {
            self.state
                .workspaces
                .get(self.state.selected)
                .map(|_| self.state.selected)
        })
    }

    pub(crate) fn create_workspace_with_options(
        &mut self,
        initial_cwd: PathBuf,
        focus: bool,
    ) -> std::io::Result<usize> {
        self.create_workspace_with_launch_env(initial_cwd, focus, Vec::new())
    }

    pub(crate) fn create_workspace_with_launch_env(
        &mut self,
        initial_cwd: PathBuf,
        focus: bool,
        extra_env: Vec<(String, String)>,
    ) -> std::io::Result<usize> {
        let (rows, cols) = self.state.new_pane_size(crate::ui::NewPanePlacement::Alone);
        let (ws, terminal, runtime) = Workspace::new_with_extra_env(
            initial_cwd,
            rows,
            cols,
            self.state.pane_scrollback_limit_bytes,
            self.state.host_terminal_theme,
            self.pane_host_terminal_appearance(),
            crate::pane::PaneShellConfig::new(&self.state.default_shell, self.state.shell_mode),
            self.event_tx.clone(),
            self.render_notify.clone(),
            self.render_dirty.clone(),
            extra_env,
        )?;
        let terminal_id = terminal.id.clone();
        self.state.terminals.insert(terminal_id.clone(), terminal);
        self.state.workspaces.push(ws);
        let idx = self.state.workspaces.len() - 1;
        self.state
            .remove_alias_shadowed_by_new_pane(self.state.workspaces[idx].tabs[0].root_pane);
        self.insert_terminal_runtime(terminal_id, runtime);
        let workspace_id = self.state.workspaces[idx].id.clone();
        let root_pane = self.state.workspaces[idx].tabs[0].root_pane.raw();
        crate::logging::workspace_created(&workspace_id, root_pane);
        if focus || self.state.active.is_none() {
            self.state.switch_workspace(idx);
            self.state.mode = Mode::Terminal;
        }
        self.schedule_session_save();
        Ok(idx)
    }

    pub(super) fn collect_panes_for_workspace(
        &self,
        workspace_id: Option<&str>,
    ) -> Result<Vec<crate::api::schema::PaneInfo>, (String, String)> {
        if let Some(workspace_id) = workspace_id {
            let Some(ws_idx) = self.parse_workspace_id(workspace_id) else {
                return Err((
                    "workspace_not_found".into(),
                    format!("workspace {workspace_id} not found"),
                ));
            };
            let Some(ws) = self.state.workspaces.get(ws_idx) else {
                return Err((
                    "workspace_not_found".into(),
                    format!("workspace {workspace_id} not found"),
                ));
            };
            Ok(ws
                .tabs
                .iter()
                .flat_map(|tab| tab.layout.pane_ids().into_iter())
                .filter_map(|pane_id| self.listed_pane_info(ws_idx, pane_id))
                .collect())
        } else {
            Ok(self
                .state
                .workspaces
                .iter()
                .enumerate()
                .flat_map(|(ws_idx, ws)| {
                    ws.tabs
                        .iter()
                        .flat_map(|tab| tab.layout.pane_ids().into_iter())
                        .filter_map(move |pane_id| self.listed_pane_info(ws_idx, pane_id))
                })
                .collect())
        }
    }

    /// True when `terminal`'s restore or deferred agent resume failed and nothing runs
    /// in its pane: `restore_error` is set and no runtime exists.
    pub(crate) fn terminal_restore_failed(
        &self,
        terminal: &crate::terminal::TerminalState,
    ) -> bool {
        terminal.restore_error.is_some() && self.terminal_runtimes.get(&terminal.id).is_none()
    }

    /// The agent state to report for `terminal`. A failed restore leaves the state the
    /// pane was restored with — `idle` for a deferred agent resume — although no process
    /// runs there, so callers would keep addressing an agent that can never answer.
    /// Such a pane reports `unknown` until something starts in it again.
    pub(crate) fn reported_agent_state(
        &self,
        terminal: &crate::terminal::TerminalState,
    ) -> crate::detect::AgentState {
        if self.terminal_restore_failed(terminal) {
            crate::detect::AgentState::Unknown
        } else {
            terminal.state
        }
    }

    pub(super) fn tab_info(
        &self,
        ws_idx: usize,
        tab_idx: usize,
    ) -> Option<crate::api::schema::TabInfo> {
        let ws = self.state.workspaces.get(ws_idx)?;
        let tab = ws.tabs.get(tab_idx)?;
        let (agg_state, seen) = tab
            .panes
            .values()
            .filter_map(|pane| {
                self.state
                    .terminals
                    .get(&pane.attached_terminal_id)
                    .map(|terminal| (self.reported_agent_state(terminal), pane.seen))
            })
            .max_by_key(|(state, seen)| tab_attention_priority(*state, *seen))
            .unwrap_or((crate::detect::AgentState::Unknown, true));
        Some(crate::api::schema::TabInfo {
            tab_id: self.public_tab_id(ws_idx, tab_idx)?,
            workspace_id: self.public_workspace_id(ws_idx),
            number: tab.number,
            label: ws.tab_display_name(tab_idx)?,
            focused: self.state.active == Some(ws_idx) && ws.active_tab == tab_idx,
            pane_count: tab.panes.len(),
            agent_status: pane_agent_status(agg_state, seen),
            machine_id: None,
            machine_profile_id: None,
            machine_label: None,
        })
    }

    pub(crate) fn emit_workspace_open_events(&mut self, ws_idx: usize) {
        let workspace_info = self.workspace_info(ws_idx);
        let Some(tab) = self.tab_info(ws_idx, 0) else {
            return;
        };
        let Some(root_pane) = self.root_pane_info(ws_idx, 0) else {
            return;
        };
        self.emit_event(EventEnvelope {
            event: EventKind::WorkspaceCreated,
            data: EventData::WorkspaceCreated {
                workspace: workspace_info,
            },
        });
        self.emit_tab_and_pane_created_events(tab, root_pane);
        self.emit_layout_updated_event(ws_idx, 0);
    }

    pub(crate) fn emit_tab_created_events(&mut self, ws_idx: usize, tab_idx: usize) {
        let Some(tab) = self.tab_info(ws_idx, tab_idx) else {
            return;
        };
        let Some(root_pane) = self.root_pane_info(ws_idx, tab_idx) else {
            return;
        };
        self.emit_tab_and_pane_created_events(tab, root_pane);
        self.emit_layout_updated_event(ws_idx, tab_idx);
    }

    fn emit_tab_and_pane_created_events(
        &mut self,
        tab: crate::api::schema::TabInfo,
        root_pane: crate::api::schema::PaneInfo,
    ) {
        self.emit_event(EventEnvelope {
            event: EventKind::TabCreated,
            data: EventData::TabCreated { tab },
        });
        self.emit_event(EventEnvelope {
            event: EventKind::PaneCreated,
            data: EventData::PaneCreated { pane: root_pane },
        });
    }

    pub(super) fn workspace_created_result(
        &self,
        ws_idx: usize,
    ) -> Option<crate::api::schema::ResponseResult> {
        Some(crate::api::schema::ResponseResult::WorkspaceCreated {
            workspace: self.workspace_info(ws_idx),
            tab: self.tab_info(ws_idx, 0)?,
            root_pane: self.root_pane_info(ws_idx, 0)?,
        })
    }

    pub(super) fn tab_created_result(
        &self,
        ws_idx: usize,
        tab_idx: usize,
    ) -> Option<crate::api::schema::ResponseResult> {
        Some(crate::api::schema::ResponseResult::TabCreated {
            tab: self.tab_info(ws_idx, tab_idx)?,
            root_pane: self.root_pane_info(ws_idx, tab_idx)?,
        })
    }

    pub(super) fn root_pane_info(
        &self,
        ws_idx: usize,
        tab_idx: usize,
    ) -> Option<crate::api::schema::PaneInfo> {
        let ws = self.state.workspaces.get(ws_idx)?;
        let tab = ws.tabs.get(tab_idx)?;
        self.pane_info(ws_idx, tab.root_pane)
    }

    /// One pane, read now.
    pub(super) fn pane_info(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
    ) -> Option<crate::api::schema::PaneInfo> {
        self.pane_info_read(ws_idx, pane_id, PaneRead::Exact)
    }

    /// One pane as part of a listing of every pane, see [`PaneRead::Listed`].
    pub(super) fn listed_pane_info(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
    ) -> Option<crate::api::schema::PaneInfo> {
        self.pane_info_read(ws_idx, pane_id, PaneRead::Listed)
    }

    /// One pane for the event of a changed title, see [`PaneRead::TitleEvent`].
    pub(super) fn title_event_pane_info(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
    ) -> Option<crate::api::schema::PaneInfo> {
        self.pane_info_read(ws_idx, pane_id, PaneRead::TitleEvent)
    }

    /// [`Self::listed_pane_info`] without the scroll position.
    pub(super) fn listed_pane_metadata(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
    ) -> Option<crate::api::schema::PaneInfo> {
        self.pane_metadata(ws_idx, pane_id, PaneRead::Listed)
    }

    fn pane_info_read(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
        read: PaneRead,
    ) -> Option<crate::api::schema::PaneInfo> {
        let mut pane = self.pane_metadata(ws_idx, pane_id, read)?;
        pane.scroll = self
            .state
            .runtime_for_pane_in_workspace(&self.terminal_runtimes, ws_idx, pane_id)
            .and_then(|runtime| runtime.scroll_metrics())
            .map(|metrics| crate::api::schema::PaneScrollInfo {
                offset_from_bottom: metrics.offset_from_bottom as u64,
                max_offset_from_bottom: metrics.max_offset_from_bottom as u64,
                viewport_rows: metrics.viewport_rows as u64,
            });
        pane.alternate_screen = self
            .state
            .runtime_for_pane_in_workspace(&self.terminal_runtimes, ws_idx, pane_id)
            .and_then(|runtime| runtime.active_screen())
            .map(|screen| screen == crate::ghostty::ActiveScreen::Alternate)
            .unwrap_or(false);
        Some(pane)
    }

    pub(super) fn pane_metadata(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
        read: PaneRead,
    ) -> Option<crate::api::schema::PaneInfo> {
        let ws = self.state.workspaces.get(ws_idx)?;
        let pane = ws.pane_state(pane_id)?;
        let terminal = self.state.terminals.get(&pane.attached_terminal_id)?;
        let tab_idx = ws.find_tab_index_for_pane(pane_id)?;
        let focused = self.state.active == Some(ws_idx)
            && ws.active_tab == tab_idx
            && ws
                .focused_pane_id()
                .is_some_and(|focused| focused == pane_id);
        let presentation = terminal.effective_presentation();
        let composer = self
            .state
            .runtime_for_pane_in_workspace(&self.terminal_runtimes, ws_idx, pane_id)
            .and_then(|runtime| {
                terminal.effective_known_agent().map(|agent| {
                    crate::terminal::assess_composer(
                        terminal.composer_write.as_ref(),
                        match read {
                            PaneRead::Exact => runtime.composer_visual_observation(agent),
                            PaneRead::Listed | PaneRead::TitleEvent => {
                                runtime.cached_composer_visual_observation(agent)
                            }
                        },
                    )
                })
            })
            .map(composer_info_from_assessment)
            .map(|mut composer| {
                use std::sync::atomic::Ordering;
                let watch = terminal.prompt_submit_abandoned.as_ref();
                // Union of both lines: master's displaced-watch signal (#32 F2)
                // OR this watch's own abandonment.
                composer.submit_abandoned = terminal.displaced_submit_unknown
                    || watch.is_some_and(|watch| watch.abandoned.load(Ordering::SeqCst));

                // #31: a submitted prompt empties the composer, so it cannot be
                // the author of text seen afterwards. Without this, keyboard
                // input inherits the last prompter's identity and a stale
                // attempt_id — reported confidently, and wrongly.
                // Retire the prompt's claim only when the key was written AND a
                // turn has COMPLETED since. `turn` increments in
                // record_completed_turn_at (src/terminal/state.rs:388), so it
                // counts completions, not starts — an earlier comment here
                // claimed "a turn has begun" and was wrong.
                //
                // Completion is a conservative proxy: it lags, so a prompt that
                // submitted but whose turn is still running keeps its claim for
                // longer than strictly necessary. That errs toward RETAINING
                // attribution, which is the safe direction — the failure this
                // issue exists to fix is claiming authorship we cannot support,
                // not holding a true claim slightly too long. A stranded prompt
                // never completes a turn, so it keeps its draft forever, which
                // is correct.
                // Set by record_completed_turn_at when a SUBMITTED watch was
                // discarded. Reading it here cannot race the clear, because the
                // clear is what produces it.
                let spent = terminal.prompt_claim_retired;
                if spent
                    && composer.evidence.provenance
                        == crate::api::schema::ComposerProvenance::AgentPrompt
                {
                    let confirmed_retired_clear = !composer.submit_abandoned
                        && composer.evidence.is_stable_empty()
                        && composer.attempt_id.is_some()
                        && terminal.last_confirmed_submit_attempt_id == composer.attempt_id;
                    if confirmed_retired_clear {
                        composer.state = crate::api::schema::ComposerState::Empty;
                        composer.author = None;
                    } else {
                        composer.state = crate::api::schema::ComposerState::Unknown;
                        composer.evidence.provenance = crate::api::schema::ComposerProvenance::None;
                        composer.attempt_id = None;
                        composer.author = None;
                    }
                } else if !spent
                    && !composer.submit_abandoned
                    && composer.evidence.provenance
                        == crate::api::schema::ComposerProvenance::AgentPrompt
                {
                    if let Some(watch) = watch {
                        if composer.state == crate::api::schema::ComposerState::DraftPresent {
                            watch.draft_observed.store(true, Ordering::SeqCst);
                        } else if watch.submitted.load(Ordering::SeqCst)
                            && watch.draft_observed.load(Ordering::SeqCst)
                            && composer.evidence.is_stable_empty()
                        {
                            composer.state = crate::api::schema::ComposerState::Empty;
                        }
                    }
                }
                composer
            })
            .unwrap_or_default();
        Some(crate::api::schema::PaneInfo {
            pane_id: self.public_pane_id(ws_idx, pane_id)?,
            terminal_id: terminal.id.to_string(),
            workspace_id: self.public_workspace_id(ws_idx),
            tab_id: self.public_tab_id(ws_idx, tab_idx)?,
            focused,
            cwd: ws.tabs[tab_idx]
                .cwd_for_pane(pane_id, &self.state.terminals, &self.terminal_runtimes)
                .map(|cwd| cwd.display().to_string()),
            foreground_cwd: match read {
                PaneRead::Exact | PaneRead::TitleEvent => {
                    ws.tabs[tab_idx].foreground_cwd_for_pane(pane_id, &self.terminal_runtimes)
                }
                PaneRead::Listed => ws.tabs[tab_idx]
                    .listed_foreground_cwd_for_pane(pane_id, &self.terminal_runtimes),
            }
            .map(|cwd| cwd.display().to_string()),
            restore_error: terminal.restore_error.clone(),
            hibernated: terminal.hibernation.is_some(),
            hibernated_since_unix_ms: terminal
                .hibernation
                .as_ref()
                .map(|hibernation| hibernation.since_unix_ms),
            label: terminal.manual_label.clone(),
            agent: terminal.reported_agent_label().map(str::to_string),
            title: presentation.title,
            terminal_title: terminal.terminal_title.clone(),
            terminal_title_stripped: terminal.terminal_title_stripped(),
            display_agent: presentation.display_agent,
            agent_status: pane_agent_status(self.reported_agent_state(terminal), pane.seen),
            input_pending: terminal.input_pending,
            input_prompt_kind: terminal.input_prompt_kind,
            stop_reason: terminal.stop_reason(),
            provider_wait: terminal.provider_wait().map(|wait| wait.reason),
            provider_reset_unix_ms: terminal.provider_wait().and_then(|wait| wait.reset_unix_ms),
            setup_required: terminal.setup_required().map(Into::into),
            composer,
            state_labels: presentation.state_labels,
            tokens: terminal.metadata_tokens.values(),
            agent_session: terminal_agent_session_info(terminal),
            state_stale: terminal.state_stale(crate::app::actions::current_unix_ms),
            last_completed_turn: terminal.last_completed_turn().map(|record| {
                crate::api::schema::LastCompletedTurn {
                    turn_origin: record.turn_origin,
                    turn: record.turn,
                    turn_epoch: record.turn_epoch,
                    completed_unix_ms: record.completed_unix_ms,
                }
            }),
            turn: terminal.is_agent_terminal().then_some(terminal.turn),
            turn_epoch: terminal.is_agent_terminal().then_some(terminal.turn_epoch),
            scroll: None,
            alternate_screen: false,
            revision: terminal.revision,
        })
    }

    pub(super) fn lookup_runtime(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
    ) -> Option<(&crate::terminal::TerminalRuntime, String)> {
        let runtime =
            self.state
                .runtime_for_pane_in_workspace(&self.terminal_runtimes, ws_idx, pane_id)?;
        Some((runtime, self.public_workspace_id(ws_idx)))
    }

    pub(super) fn lookup_runtime_sender(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
    ) -> Option<&crate::terminal::TerminalRuntime> {
        self.state
            .runtime_for_pane_in_workspace(&self.terminal_runtimes, ws_idx, pane_id)
    }

    pub(super) fn workspace_info(&self, index: usize) -> crate::api::schema::WorkspaceInfo {
        let ws = &self.state.workspaces[index];
        let (agg_state, seen) = ws.aggregate_state(&self.state.terminals);
        crate::api::schema::WorkspaceInfo {
            workspace_id: self.public_workspace_id(index),
            number: index + 1,
            label: ws.display_name_from(&self.state.terminals, &self.terminal_runtimes),
            focused: self.state.active == Some(index),
            pane_count: ws.public_pane_numbers.len(),
            tab_count: ws.tabs.len(),
            active_tab_id: self.public_tab_id(index, ws.active_tab).unwrap_or_else(|| {
                crate::workspace::public_tab_id_for_number(&ws.id, ws.active_tab + 1)
            }),
            agent_status: pane_agent_status(agg_state, seen),
            tokens: ws.metadata_tokens.values(),
            worktree: ws
                .worktree_space()
                .map(|space| crate::api::schema::WorkspaceWorktreeInfo {
                    repo_key: space.key.clone(),
                    repo_name: space.label.clone(),
                    repo_root: space.repo_root.display().to_string(),
                    checkout_path: space.checkout_path.display().to_string(),
                    is_linked_worktree: space.is_linked_worktree,
                }),
            machine_id: None,
            machine_profile_id: None,
            machine_label: None,
            reachability: None,
            last_known_status: None,
        }
    }
}

pub(super) fn terminal_agent_session_info(
    terminal: &crate::terminal::TerminalState,
) -> Option<crate::api::schema::AgentSessionInfo> {
    if let Some(authority) = terminal.hook_authority.as_ref() {
        if let Some(session_ref) = authority.session_ref.as_ref() {
            return Some(crate::api::schema::AgentSessionInfo {
                source: authority.source.clone(),
                agent: authority.agent_label.clone(),
                kind: session_ref.kind,
                value: session_ref.value.clone(),
            });
        }
    }

    terminal
        .persisted_agent_session
        .as_ref()
        .map(|session| crate::api::schema::AgentSessionInfo {
            source: session.source.clone(),
            agent: session.agent.clone(),
            kind: session.session_ref.kind,
            value: session.session_ref.value.clone(),
        })
}
