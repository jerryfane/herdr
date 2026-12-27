//! Keeps omp and agy agents' background work (`AgentInfo.background_work`)
//! current while a client follows it: subscribed to
//! `agent.background_work_changed`, or listed agents within
//! [`AGENT_LIST_INTEREST`]. Idle hibernation follows it too while enabled:
//! an agent whose work still runs is never hibernated.
//!
//! The main thread only walks the panes every [`PROBE_INTERVAL`] (sooner after
//! an agent status change) and hands the omp/agy agents to one long-lived
//! worker thread. The worker stats each session and recounts only when it grew,
//! when forced, or every `RUNNING_RECOUNT` while work runs; one
//! `AppEvent::AgentBackgroundWorkRefreshed` per batch brings the counts back.
//! `agent.list` copies the stored counts and reads no file.
//!
//! A batch is out only while the worker that took it still runs
//! ([`BackgroundWorker`]): a worker that stops without answering (it
//! panicked, or returned) releases the probes by being gone, so no answer
//! has to reach the app for the next probe to start another worker.
//!
//! A stored count carries the session it was counted from
//! ([`StoredBackgroundWork`]), and is reported only while its terminal still
//! runs that session: a count herdr cannot tie to the current session is
//! unknown (`null`), never a stale number.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{mpsc, Arc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tracing::warn;

use crate::agent_transcript::background_work::{BackgroundWorkProbe, SessionSource};
use crate::api::schema::{AgentBackgroundWork, EventData, EventEnvelope, EventKind};
use crate::detect::{Agent, AgentState};
use crate::events::{AppEvent, AppEventSender};
use crate::terminal::{TerminalId, TerminalState};

use super::App;

/// How often the followed agents are probed.
const PROBE_INTERVAL: Duration = Duration::from_secs(5);
/// A client that listed agents this recently still follows their work.
const AGENT_LIST_INTEREST: Duration = Duration::from_secs(60);

/// Where an agent's background work is counted from: an omp agent's session
/// file, or the process an agy agent runs in, whose open conversation the
/// worker looks up ([`session_source`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BackgroundWorkTarget {
    Omp { path: PathBuf },
    Agy { shell_pid: Option<u32> },
}

/// The session a terminal runs now, as its background work count sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BackgroundWorkSession {
    pub(crate) target: BackgroundWorkTarget,
    /// The agy conversation herdr last accepted for the terminal (reported
    /// by its hook, restored or transferred). It never picks the conversation
    /// counted, which is the one agy holds open; it only invalidates a count
    /// of another conversation once it changes ([`counted_for`]).
    pub(crate) accepted: Option<String>,
}

/// Whether a count taken under `session`, from the agy conversation
/// `conversation` (if any), still reports the session `current`: the same
/// target, and no session change accepted since, unless the newly accepted
/// conversation is the one counted.
fn counted_for(
    session: &BackgroundWorkSession,
    conversation: Option<&str>,
    current: &BackgroundWorkSession,
) -> bool {
    session.target == current.target
        && (session.accepted == current.accepted
            || current
                .accepted
                .as_deref()
                .is_some_and(|accepted| conversation == Some(accepted)))
}

/// One agent the worker counts.
pub(super) struct ProbeItem {
    pub(super) terminal_id: TerminalId,
    pub(super) session: BackgroundWorkSession,
    /// Its status or session changed (or it is new): count it now.
    pub(super) force: bool,
}

/// What the worker counted for one agent.
#[derive(Debug, Default)]
pub(crate) struct Counted {
    /// The agy conversation the count was taken from.
    pub(super) conversation: Option<String>,
    pub(super) work: Option<AgentBackgroundWork>,
    /// Reviews and CI checks in the count that are still `Unknown`: it may
    /// rise once their poller answers.
    pub(super) unresolved: AgentBackgroundWork,
}

/// One agent's count, the session it was asked for and the conversation it
/// was taken from: a count no longer [`counted_for`] the terminal's session
/// is dropped.
#[derive(Debug)]
pub(crate) struct BackgroundWorkResult {
    pub(super) terminal_id: TerminalId,
    pub(super) session: BackgroundWorkSession,
    pub(super) counted: Counted,
}

/// The worker thread batches are handed to.
pub(super) struct BackgroundWorker {
    batches: mpsc::Sender<Vec<ProbeItem>>,
    /// The worker thread holds the only other reference until it is gone
    /// (returned, or unwound from a panic), whether or not it answered.
    alive: Arc<()>,
    /// It took a batch it has not answered yet.
    counting: bool,
}

impl BackgroundWorker {
    /// Starts a worker that counts each batch's agents with `count`.
    pub(super) fn spawn(
        event_tx: AppEventSender,
        count: impl FnMut(&mut BackgroundWorkProbe, &ProbeItem) -> Counted + Send + 'static,
    ) -> std::io::Result<(Self, JoinHandle<()>)> {
        let (batches, rx) = mpsc::channel();
        let alive = Arc::new(());
        let worker_alive = Arc::clone(&alive);
        let thread = crate::thread_spawn::spawn_named("herdr-background-work", move || {
            let _alive = worker_alive;
            run_worker(rx, event_tx, count);
        })?;
        Ok((
            Self {
                batches,
                alive,
                counting: false,
            },
            thread,
        ))
    }

    /// The worker thread is gone; it takes no batch and answers none.
    fn is_gone(&self) -> bool {
        Arc::strong_count(&self.alive) == 1
    }

    /// A worker the test drives by hand: it takes the batches the returned
    /// queue receives, and is gone once the test drops the returned token.
    #[cfg(test)]
    pub(super) fn by_hand() -> (Self, mpsc::Receiver<Vec<ProbeItem>>, Arc<()>) {
        let (batches, rx) = mpsc::channel();
        let alive = Arc::new(());
        let token = Arc::clone(&alive);
        (
            Self {
                batches,
                alive,
                counting: false,
            },
            rx,
            token,
        )
    }
}

/// One terminal's count, the session it was counted for and the agy
/// conversation it was taken from.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredBackgroundWork {
    session: BackgroundWorkSession,
    conversation: Option<String>,
    work: AgentBackgroundWork,
    /// The reviews and CI checks of unknown status in this count, if any.
    unknown: Option<UnknownWork>,
}

/// How long a review or CI check that was never answered holds hibernation
/// back. Long enough for a first answer; some never get one (`gh` logged out,
/// a pull request without CI), and those must not keep the agent awake for good.
const UNANSWERED_WORK_HOLD: Duration = Duration::from_secs(5 * 60);
/// The same for work last seen running, whose status cannot be asked right
/// now. GitHub gives a used-up quota back within an hour.
const LOST_WORK_HOLD: Duration = Duration::from_secs(90 * 60);

/// Work of unknown status, from count to count of one session. Each kind is followed for
/// itself: a finished subagent says nothing about a CI check that cannot be asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnknownWork {
    /// Since when nothing ran and something was unknown.
    since: Instant,
    reviews: UnknownKind,
    ci_checks: UnknownKind,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct UnknownKind {
    count: u32,
    /// Work that ran became unknown: more than this many are unknown until it
    /// is answered.
    lost_above: Option<u32>,
}

impl UnknownKind {
    /// `count` are unknown and `runs` run, after `self` was unknown and `ran` ran.
    fn next(self, ran: u32, runs: u32, count: u32) -> Self {
        let still_lost = self.lost_above.filter(|above| count > *above);
        let lost_above = if runs < ran && count > self.count {
            Some(still_lost.unwrap_or(self.count))
        } else {
            still_lost
        };
        Self { count, lost_above }
    }
}

impl UnknownWork {
    /// What the `unresolved` items beside `work` mean after `previous`, the
    /// last count of the same session.
    pub(super) fn after(
        previous: Option<(AgentBackgroundWork, Option<Self>)>,
        work: AgentBackgroundWork,
        unresolved: AgentBackgroundWork,
        now: Instant,
    ) -> Option<Self> {
        if unresolved.total() == 0 {
            return None;
        }
        let (ran, unknown) = previous.unwrap_or_default();
        let kinds = |unknown: &Self| (unknown.reviews, unknown.ci_checks);
        let (reviews, ci_checks) = unknown.as_ref().map(kinds).unwrap_or_default();
        let mut next = Self {
            since: now,
            reviews: reviews.next(ran.reviews, work.reviews, unresolved.reviews),
            ci_checks: ci_checks.next(ran.ci_checks, work.ci_checks, unresolved.ci_checks),
        };
        if let Some(unknown) = unknown {
            if ran.total() == 0 && unknown.lost() == next.lost() {
                next.since = unknown.since;
            }
        }
        Some(next)
    }

    /// Something that ran became unknown and was not answered since.
    pub(crate) fn lost(&self) -> bool {
        self.reviews.lost_above.is_some() || self.ci_checks.lost_above.is_some()
    }

    /// How much longer this holds hibernation back.
    pub(crate) fn hold_left(&self, now: Instant) -> Option<Duration> {
        let hold = if self.lost() {
            LOST_WORK_HOLD
        } else {
            UNANSWERED_WORK_HOLD
        };
        hold.checked_sub(now.saturating_duration_since(self.since))
            .filter(|left| !left.is_zero())
    }
}

impl StoredBackgroundWork {
    fn counts_for(&self, current: &BackgroundWorkSession) -> bool {
        counted_for(&self.session, self.conversation.as_deref(), current)
    }
}

/// The main thread's side of the background work refresh.
#[derive(Default)]
pub(crate) struct BackgroundWorkRefresher {
    pub(super) worker: Option<BackgroundWorker>,
    /// Followed omp/agy agents, with the status and session each had at the
    /// last probe.
    tracked: HashMap<TerminalId, (AgentState, BackgroundWorkSession)>,
    /// An agent's status changed since the last probe.
    status_changed: bool,
    next_probe: Option<Instant>,
    /// A client that asked for the work follows it until then.
    followed_until: Option<Instant>,
    /// Idle hibernation is enabled and needs every agent's count.
    hibernation_follows: bool,
    /// Each followed terminal's newest count, with its session.
    counts: HashMap<TerminalId, StoredBackgroundWork>,
}

impl BackgroundWorkRefresher {
    fn interested(&self, now: Instant) -> bool {
        self.hibernation_follows
            || crate::api::background_work_subscribed()
            || self.followed_until.is_some_and(|until| now < until)
    }

    /// Whether `terminal_id` holds a count at all; cheap, before resolving
    /// the session [`Self::count_for`] needs.
    pub(crate) fn has_count(&self, terminal_id: &TerminalId) -> bool {
        self.counts.contains_key(terminal_id)
    }

    /// The count stored for `terminal_id`, only while it reports `current`,
    /// the session the terminal runs now (whatever the worker is doing).
    pub(crate) fn count_for(
        &self,
        terminal_id: &TerminalId,
        current: &BackgroundWorkSession,
    ) -> Option<AgentBackgroundWork> {
        self.count_and_unknown(terminal_id, current)
            .map(|(work, _)| work)
    }

    /// [`Self::count_for`], and the checks of unknown status in it.
    pub(crate) fn count_and_unknown(
        &self,
        terminal_id: &TerminalId,
        current: &BackgroundWorkSession,
    ) -> Option<(AgentBackgroundWork, Option<UnknownWork>)> {
        self.counts
            .get(terminal_id)
            .filter(|stored| stored.counts_for(current))
            .map(|stored| (stored.work, stored.unknown))
    }

    /// Whether the worker answered a probe of `terminal_id` under `current`
    /// and stored no count since: herdr cannot count that agent's work.
    pub(crate) fn answered_without_count(
        &self,
        terminal_id: &TerminalId,
        current: &BackgroundWorkSession,
    ) -> bool {
        !self.in_flight()
            && !self.counts.contains_key(terminal_id)
            && self
                .tracked
                .get(terminal_id)
                .is_some_and(|(_, session)| session == current)
    }

    /// An agent's status changed: probe soon, recounting that agent.
    pub(crate) fn note_status_changed(&mut self) {
        self.status_changed = true;
    }

    /// A batch is out: its worker took it, has not answered, and still runs.
    pub(super) fn in_flight(&self) -> bool {
        self.worker
            .as_ref()
            .is_some_and(|worker| worker.counting && !worker.is_gone())
    }

    /// When the main loop should next call [`App::sync_background_work`].
    /// While a batch is out, only to look whether its worker still runs.
    pub(crate) fn deadline(&self, now: Instant) -> Option<Instant> {
        if !self.interested(now) {
            return None;
        }
        if self.status_changed && !self.in_flight() {
            return Some(now);
        }
        Some(self.next_probe.unwrap_or(now))
    }

    /// Hands `items` to the worker, starting another when there is none, or
    /// it is gone.
    fn send(&mut self, event_tx: &AppEventSender, items: Vec<ProbeItem>) {
        let items = match self.worker.as_mut() {
            Some(worker) if !worker.is_gone() => match worker.batches.send(items) {
                Ok(()) => {
                    worker.counting = true;
                    return;
                }
                // It is stopping; start another below.
                Err(mpsc::SendError(items)) => items,
            },
            Some(worker) if worker.counting => {
                warn!("background work thread stopped before answering its batch; restarting it");
                items
            }
            _ => items,
        };
        self.worker = None;
        match BackgroundWorker::spawn(event_tx.clone(), count_item) {
            Ok((mut worker, _thread)) => {
                worker.counting = worker.batches.send(items).is_ok();
                self.worker = Some(worker);
            }
            Err(err) => {
                warn!(err = %err, "failed to spawn background work thread; retrying later");
            }
        }
    }
}

/// The agent whose background work `terminal` reports: a live omp or agy.
pub(crate) fn background_work_agent(terminal: &TerminalState) -> Option<Agent> {
    terminal
        .effective_agent_label()
        .and_then(crate::detect::parse_agent_label)
        .filter(|agent| matches!(agent, Agent::Omp | Agent::Antigravity))
}

impl App {
    /// The session whose background work the terminal shown at
    /// (`ws_idx`, `pane_id`) reports now: its omp session, or its agy
    /// agent's. `None` when it runs no omp/agy agent or herdr cannot tell
    /// the session. The one rule `agent.list`, retraction and completion
    /// share: a count is reported only for the session this returns.
    ///
    /// An agy agent's conversation is the database its process holds open,
    /// found on the worker from the process alone. agy can switch
    /// conversations in the same process without telling herdr, so no
    /// session id herdr knows (reported by a hook, discovered, restored or
    /// transferred) picks it; the accepted one only marks a change.
    pub(crate) fn background_work_session(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
        terminal: &TerminalState,
    ) -> Option<BackgroundWorkSession> {
        let agent = background_work_agent(terminal)?;
        let current = terminal.current_session();
        let session_agent =
            current.and_then(|(_, agent, _)| crate::detect::parse_agent_label(agent));
        if session_agent == Some(Agent::Omp) {
            let (source, agent, session_ref) = current?;
            let path = super::api::transcript::reported_session_path(
                terminal,
                source,
                agent,
                session_ref,
            )?;
            return Some(BackgroundWorkSession {
                target: BackgroundWorkTarget::Omp { path },
                accepted: None,
            });
        }
        if agent != Agent::Antigravity && session_agent != Some(Agent::Antigravity) {
            return None;
        }
        let shell_pid = self
            .lookup_runtime(ws_idx, pane_id)
            .and_then(|(runtime, _)| runtime.child_pid());
        let accepted = current
            .filter(|_| session_agent == Some(Agent::Antigravity))
            .and_then(|(source, agent, session_ref)| {
                let id = (session_ref.kind == crate::agent_resume::AgentSessionRefKind::Id)
                    .then_some(session_ref.value.as_str());
                let path = super::api::transcript::reported_session_path(
                    terminal,
                    source,
                    agent,
                    session_ref,
                );
                crate::agent_transcript::agy::reported_conversation_id(id, path.as_deref())
            });
        Some(BackgroundWorkSession {
            target: BackgroundWorkTarget::Agy { shell_pid },
            accepted,
        })
    }

    /// `agent.list` was answered: its client follows background work for a while.
    pub(crate) fn note_background_work_listed(&mut self, now: Instant) {
        self.follow_background_work_for(Duration::ZERO, now);
    }

    /// Keeps the counts, and the holds measured from them, for `wait` and as
    /// long after it as an `agent.list` does.
    pub(crate) fn follow_background_work_for(&mut self, wait: Duration, now: Instant) {
        let refresher = &mut self.background_work;
        if !refresher.interested(now) {
            refresher.next_probe = None;
        }
        refresher.followed_until = refresher
            .followed_until
            .max(Some(now + wait + AGENT_LIST_INTEREST));
    }

    /// Idle hibernation was enabled or disabled: while enabled it follows
    /// every agent's background work, so a count is known before the idle
    /// window passes.
    pub(crate) fn set_hibernation_follows_background_work(&mut self, on: bool, now: Instant) {
        let refresher = &mut self.background_work;
        if on && !refresher.interested(now) {
            refresher.next_probe = None;
        }
        refresher.hibernation_follows = on;
    }

    /// Probes the followed agents when due; forgets every count once nobody
    /// follows them. Every call first retracts the counts `agent.list` no
    /// longer reports, so `agent.background_work_changed` follows it at once,
    /// even while the worker counts or before the next probe is due.
    pub(crate) fn sync_background_work(&mut self, now: Instant) {
        if !self.background_work.interested(now) {
            let refresher = &mut self.background_work;
            refresher.status_changed = false;
            refresher.next_probe = None;
            refresher.tracked.clear();
            refresher.counts.clear();
            return;
        }
        self.retract_unprojected_background_work();
        let refresher = &mut self.background_work;
        let due = refresher.next_probe.is_none_or(|at| now >= at);
        if refresher.in_flight() {
            if due {
                // Still counting: look again in a while.
                refresher.next_probe = Some(now + PROBE_INTERVAL);
            }
            return;
        }
        if !(refresher.status_changed || due) {
            return;
        }

        let mut tracked = HashMap::new();
        let mut items = Vec::new();
        for (ws_idx, ws) in self.state.workspaces.iter().enumerate() {
            for tab in &ws.tabs {
                for (pane_id, pane) in &tab.panes {
                    let terminal_id = &pane.attached_terminal_id;
                    let Some(terminal) = self.state.terminals.get(terminal_id) else {
                        continue;
                    };
                    let Some(session) = self.background_work_session(ws_idx, *pane_id, terminal)
                    else {
                        continue;
                    };
                    // Retraction already forgot the count of a session the
                    // agent left; here a switch only forces the recount.
                    let force = self.background_work.tracked.get(terminal_id).is_none_or(
                        |(state, tracked_session)| {
                            *tracked_session != session || *state != terminal.state
                        },
                    );
                    tracked.insert(terminal_id.clone(), (terminal.state, session.clone()));
                    items.push(ProbeItem {
                        terminal_id: terminal_id.clone(),
                        session,
                        force,
                    });
                }
            }
        }

        // Agents no longer followed (exited, now another kind) know no work.
        let dropped: Vec<TerminalId> = self
            .background_work
            .tracked
            .keys()
            .filter(|terminal_id| !tracked.contains_key(*terminal_id))
            .cloned()
            .collect();
        for terminal_id in dropped {
            self.store_background_work(&terminal_id, None);
        }

        let refresher = &mut self.background_work;
        refresher.tracked = tracked;
        refresher.status_changed = false;
        refresher.next_probe = Some(now + PROBE_INTERVAL);
        if items.is_empty() {
            return;
        }
        let event_tx = self.event_tx.clone();
        self.background_work.send(&event_tx, items);
    }

    /// The worker answered a batch. A count no longer [`counted_for`] the
    /// session its terminal runs (it switched, or a session change was
    /// accepted since the probe) is dropped; that terminal forgets its count
    /// and is recounted at the next probe.
    pub(crate) fn handle_agent_background_work_refreshed(
        &mut self,
        results: Vec<BackgroundWorkResult>,
    ) {
        if let Some(worker) = self.background_work.worker.as_mut() {
            worker.counting = false;
        }
        let mut pending: HashMap<TerminalId, BackgroundWorkResult> = results
            .into_iter()
            .map(|result| (result.terminal_id.clone(), result))
            .collect();
        // (terminal, where it shows, its count; `None` when it switched)
        let mut accepted = Vec::new();
        'panes: for (ws_idx, ws) in self.state.workspaces.iter().enumerate() {
            for tab in &ws.tabs {
                for (pane_id, pane) in &tab.panes {
                    let terminal_id = &pane.attached_terminal_id;
                    let Some(result) = pending.remove(terminal_id) else {
                        continue;
                    };
                    let current = self.state.terminals.get(terminal_id).and_then(|terminal| {
                        self.background_work_session(ws_idx, *pane_id, terminal)
                    });
                    match current {
                        Some(session)
                            if counted_for(
                                &result.session,
                                result.counted.conversation.as_deref(),
                                &session,
                            ) =>
                        {
                            let conversation = result.counted.conversation;
                            let previous = self
                                .background_work
                                .counts
                                .get(terminal_id)
                                .filter(|stored| {
                                    stored.conversation == conversation
                                        && stored.counts_for(&session)
                                })
                                .map(|stored| (stored.work, stored.unknown));
                            let stored = result.counted.work.map(|work| StoredBackgroundWork {
                                session,
                                conversation,
                                work,
                                unknown: UnknownWork::after(
                                    previous,
                                    work,
                                    result.counted.unresolved,
                                    Instant::now(),
                                ),
                            });
                            accepted.push((result.terminal_id, ws_idx, *pane_id, stored));
                        }
                        Some(_) => {
                            accepted.push((result.terminal_id, ws_idx, *pane_id, None));
                            self.background_work.status_changed = true;
                        }
                        // No longer an omp/agy agent: the next probe forgets it.
                        None => {}
                    }
                    if pending.is_empty() {
                        break 'panes;
                    }
                }
            }
        }
        for (terminal_id, ws_idx, pane_id, work) in accepted {
            self.store_background_work_at(&terminal_id, Some((ws_idx, pane_id)), work);
        }
    }

    /// Forgets, and announces as unknown, each shown count whose terminal no
    /// longer runs the session it was counted from (or no omp/agy agent at
    /// all): the counts `agent.list` stopped reporting. Recounts them soon.
    fn retract_unprojected_background_work(&mut self) {
        let mut unchecked = self.background_work.counts.len();
        if unchecked == 0 {
            return;
        }
        let mut stale = Vec::new();
        'panes: for (ws_idx, ws) in self.state.workspaces.iter().enumerate() {
            for tab in &ws.tabs {
                for (pane_id, pane) in &tab.panes {
                    let terminal_id = &pane.attached_terminal_id;
                    let Some(stored) = self.background_work.counts.get(terminal_id) else {
                        continue;
                    };
                    let current = self.state.terminals.get(terminal_id).and_then(|terminal| {
                        self.background_work_session(ws_idx, *pane_id, terminal)
                    });
                    if !current
                        .as_ref()
                        .is_some_and(|current| stored.counts_for(current))
                    {
                        stale.push((terminal_id.clone(), ws_idx, *pane_id));
                    }
                    unchecked -= 1;
                    if unchecked == 0 {
                        break 'panes;
                    }
                }
            }
        }
        if stale.is_empty() {
            return;
        }
        self.background_work.status_changed = true;
        for (terminal_id, ws_idx, pane_id) in stale {
            self.store_background_work_at(&terminal_id, Some((ws_idx, pane_id)), None);
        }
    }

    /// Stores `work` for the terminal and announces it when it changed.
    fn store_background_work(
        &mut self,
        terminal_id: &TerminalId,
        work: Option<StoredBackgroundWork>,
    ) {
        let location = self.state.pane_location_for_terminal(terminal_id);
        self.store_background_work_at(terminal_id, location, work);
    }

    /// [`Self::store_background_work`] for the terminal shown at `location`.
    fn store_background_work_at(
        &mut self,
        terminal_id: &TerminalId,
        location: Option<(usize, crate::layout::PaneId)>,
        stored: Option<StoredBackgroundWork>,
    ) {
        let counts = &mut self.background_work.counts;
        let previous = match stored {
            Some(stored) => {
                if !self.state.terminals.contains_key(terminal_id) {
                    return;
                }
                counts.insert(terminal_id.clone(), stored)
            }
            None => counts.remove(terminal_id),
        };
        let work = counts.get(terminal_id).map(|stored| stored.work);
        if previous.map(|previous| previous.work) == work {
            return;
        }
        let Some(pane_id) =
            location.and_then(|(ws_idx, pane_id)| self.public_pane_id(ws_idx, pane_id))
        else {
            return;
        };
        self.emit_event(EventEnvelope {
            event: EventKind::AgentBackgroundWorkChanged,
            data: EventData::AgentBackgroundWorkChanged {
                pane_id,
                background_work: work,
            },
        });
    }
}

/// The session file whose work `target` reports now, `None` when herdr
/// cannot find it. An agy agent's conversation is looked up again on every
/// probe, from descriptor evidence only: the one conversation database agy
/// holds open now ([`crate::agent_transcript::agy::resolve_live_db_path`]).
/// This scans the agy process's open files, so it runs here, on the worker.
fn session_source(target: &BackgroundWorkTarget) -> Option<SessionSource> {
    match target {
        BackgroundWorkTarget::Omp { path } => Some(SessionSource::Omp(
            crate::agent_transcript::omp_path::resolve_omp_session_path_or_original(path),
        )),
        BackgroundWorkTarget::Agy { shell_pid } => {
            crate::agent_transcript::agy::resolve_live_db_path(*shell_pid).map(SessionSource::Agy)
        }
    }
}

/// Counts one agent's background work with its probe, which remembers its
/// last count: unknown when herdr cannot tell which session it runs. A
/// session other than the one last counted is recounted from scratch.
pub(super) fn count_item(probe: &mut BackgroundWorkProbe, item: &ProbeItem) -> Counted {
    let Some(source) = session_source(&item.session.target) else {
        return Counted::default();
    };
    let conversation = match &source {
        SessionSource::Agy(path) => {
            crate::agent_transcript::agy::conversation_id_from_db_path(path)
        }
        SessionSource::Omp(_) => None,
    };
    let counted = probe.refresh(&source, item.force);
    Counted {
        conversation,
        work: counted.map(|count| count.work),
        unresolved: counted.map_or_else(Default::default, |count| count.unresolved),
    }
}

/// Counts each batch's agents with `count`, one batch at a time, until the
/// app goes away. A batch it stops on (`count` panicked) goes unanswered:
/// the app sees the worker gone instead ([`BackgroundWorker::is_gone`]).
fn run_worker(
    batches: mpsc::Receiver<Vec<ProbeItem>>,
    event_tx: AppEventSender,
    mut count: impl FnMut(&mut BackgroundWorkProbe, &ProbeItem) -> Counted,
) {
    let mut probes: HashMap<TerminalId, BackgroundWorkProbe> = HashMap::new();
    while let Ok(items) = batches.recv() {
        probes.retain(|terminal_id, _| items.iter().any(|item| item.terminal_id == *terminal_id));
        let results = items
            .into_iter()
            .map(|item| {
                let counted = count(probes.entry(item.terminal_id.clone()).or_default(), &item);
                BackgroundWorkResult {
                    terminal_id: item.terminal_id,
                    session: item.session,
                    counted,
                }
            })
            .collect();
        if event_tx
            .blocking_send(AppEvent::AgentBackgroundWorkRefreshed { results })
            .is_err()
        {
            return;
        }
    }
}
