//! Keeps omp and agy agents' background work (`AgentInfo.background_work`)
//! current while a client follows it: subscribed to
//! `agent.background_work_changed`, or listed agents within
//! [`AGENT_LIST_INTEREST`].
//!
//! The main thread only walks the panes every [`PROBE_INTERVAL`] (sooner after
//! an agent status change) and hands the omp/agy agents to one long-lived
//! worker thread. The worker stats each session and recounts only when it grew,
//! when forced, or every `RUNNING_RECOUNT` while work runs; one
//! `AppEvent::AgentBackgroundWorkRefreshed` per batch brings the counts back.
//! `agent.list` copies the stored counts and reads no file.
//!
//! A stored count carries the session it was counted from
//! ([`StoredBackgroundWork`]), and is reported only while its terminal still
//! runs that session: a count herdr cannot tie to the current session is
//! unknown (`null`), never a stale number.

use std::collections::HashMap;
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use tracing::warn;

use crate::agent_transcript::background_work::{BackgroundWorkProbe, SessionSource};
use crate::api::schema::{AgentBackgroundWork, EventData, EventEnvelope, EventKind};
use crate::detect::{Agent, AgentState};
use crate::events::{AppEvent, AppEventSender};
use crate::terminal::{TerminalId, TerminalState};

use super::api::transcript::TranscriptKind;
use super::App;

/// How often the followed agents are probed.
const PROBE_INTERVAL: Duration = Duration::from_secs(5);
/// A client that listed agents this recently still follows their work.
const AGENT_LIST_INTEREST: Duration = Duration::from_secs(60);

/// One agent the worker counts.
pub(super) struct ProbeItem {
    pub(super) terminal_id: TerminalId,
    pub(super) kind: TranscriptKind,
    /// Its status changed (or it is new): count it now.
    pub(super) force: bool,
}

/// One agent's count, and the session it was taken from: a count of a
/// session the terminal no longer runs is dropped.
#[derive(Debug)]
pub(crate) struct BackgroundWorkResult {
    pub(super) terminal_id: TerminalId,
    pub(super) kind: TranscriptKind,
    pub(super) work: Option<AgentBackgroundWork>,
}

/// The worker's answer to one batch.
#[derive(Debug)]
pub(crate) enum BackgroundWorkBatch {
    /// Every agent of the batch, counted for the session it read.
    Counted(Vec<BackgroundWorkResult>),
    /// The worker died (panicked) before it counted the batch.
    WorkerDied,
}

/// One terminal's count, and the session it was counted from.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredBackgroundWork {
    kind: TranscriptKind,
    work: AgentBackgroundWork,
}

/// The main thread's side of the background work refresh.
#[derive(Default)]
pub(crate) struct BackgroundWorkRefresher {
    pub(super) worker: Option<mpsc::Sender<Vec<ProbeItem>>>,
    /// Followed omp/agy agents, with the status and session each had at the
    /// last probe.
    tracked: HashMap<TerminalId, (AgentState, TranscriptKind)>,
    in_flight: bool,
    /// An agent's status changed since the last probe.
    status_changed: bool,
    next_probe: Option<Instant>,
    last_agent_list: Option<Instant>,
    /// Each followed terminal's newest count, with its session.
    counts: HashMap<TerminalId, StoredBackgroundWork>,
}

impl BackgroundWorkRefresher {
    fn interested(&self, now: Instant) -> bool {
        crate::api::background_work_subscribed()
            || self
                .last_agent_list
                .is_some_and(|at| now.saturating_duration_since(at) < AGENT_LIST_INTEREST)
    }

    /// Whether `terminal_id` holds a count at all; cheap, before resolving
    /// the session [`Self::count_for`] needs.
    pub(crate) fn has_count(&self, terminal_id: &TerminalId) -> bool {
        self.counts.contains_key(terminal_id)
    }

    /// The count stored for `terminal_id`, only when it was counted from
    /// `current`, the session the terminal runs now (whatever the worker is
    /// doing).
    pub(crate) fn count_for(
        &self,
        terminal_id: &TerminalId,
        current: &TranscriptKind,
    ) -> Option<AgentBackgroundWork> {
        self.counts
            .get(terminal_id)
            .filter(|stored| stored.kind == *current)
            .map(|stored| stored.work)
    }

    /// An agent's status changed: probe soon, recounting that agent.
    pub(crate) fn note_status_changed(&mut self) {
        self.status_changed = true;
    }

    /// When the main loop should next call [`App::sync_background_work`].
    pub(crate) fn deadline(&self, now: Instant) -> Option<Instant> {
        if self.in_flight || !self.interested(now) {
            return None;
        }
        if self.status_changed {
            return Some(now);
        }
        Some(self.next_probe.unwrap_or(now))
    }

    /// Hands `items` to the worker, starting it the first time.
    fn send(&mut self, event_tx: &AppEventSender, items: Vec<ProbeItem>) -> bool {
        let items = match self.worker.as_ref() {
            Some(worker) => match worker.send(items) {
                Ok(()) => return true,
                // The worker died; start another below.
                Err(mpsc::SendError(items)) => items,
            },
            None => items,
        };
        let (tx, rx) = mpsc::channel();
        let event_tx = event_tx.clone();
        let spawned = crate::thread_spawn::spawn_named("herdr-background-work", move || {
            // The app data directory comes from the environment herdr
            // started with, which does not change while it runs.
            let agy_app_data_dir = crate::agent_transcript::agy::antigravity_app_data_dir();
            run_worker(rx, event_tx, |probe, item| {
                count_item(probe, item, agy_app_data_dir.as_deref())
            });
        });
        if let Err(err) = spawned {
            warn!(err = %err, "failed to spawn background work thread; retrying later");
            self.worker = None;
            return false;
        }
        let sent = tx.send(items).is_ok();
        self.worker = Some(tx);
        sent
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
    /// An agy agent's conversation comes from live evidence only: the
    /// session its agent reported in this process (its hook's session
    /// report, or the hook authority's session), else the database agy has
    /// open, found on the worker. A session herdr only remembers (its own
    /// discovery, a restored or transferred session) is dropped here: agy can
    /// switch conversations in the same process without telling herdr, so it
    /// may name one agy left.
    pub(crate) fn background_work_session(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
        terminal: &TerminalState,
    ) -> Option<TranscriptKind> {
        let agent = background_work_agent(terminal)?;
        let mut kind = self
            .transcript_kind(
                ws_idx,
                pane_id,
                terminal,
                Some(crate::detect::agent_label(agent)),
            )
            .ok()?;
        if let TranscriptKind::Agy {
            reported_session_id,
            reported_session_path,
            ..
        } = &mut kind
        {
            if !terminal.current_session_reported_live() {
                *reported_session_id = None;
                *reported_session_path = None;
            }
        }
        Some(kind)
    }

    /// `agent.list` was answered: its client follows background work for a while.
    pub(crate) fn note_background_work_listed(&mut self, now: Instant) {
        let refresher = &mut self.background_work;
        if !refresher.interested(now) {
            refresher.next_probe = None;
        }
        refresher.last_agent_list = Some(now);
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
        let refresher = &self.background_work;
        if refresher.in_flight
            || !(refresher.status_changed || refresher.next_probe.is_none_or(|at| now >= at))
        {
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
                    let Some(kind) = self.background_work_session(ws_idx, *pane_id, terminal)
                    else {
                        continue;
                    };
                    // Retraction already forgot the count of a session the
                    // agent left; here a switch only forces the recount.
                    let force = self.background_work.tracked.get(terminal_id).is_none_or(
                        |(state, tracked_kind)| *tracked_kind != kind || *state != terminal.state,
                    );
                    tracked.insert(terminal_id.clone(), (terminal.state, kind.clone()));
                    items.push(ProbeItem {
                        terminal_id: terminal_id.clone(),
                        kind,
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
        let refresher = &mut self.background_work;
        refresher.in_flight = refresher.send(&event_tx, items);
    }

    /// The worker answered a batch. A count of a session its terminal no
    /// longer runs is dropped; that terminal forgets its count and is
    /// recounted at the next probe.
    pub(crate) fn handle_agent_background_work_refreshed(&mut self, batch: BackgroundWorkBatch) {
        let refresher = &mut self.background_work;
        refresher.in_flight = false;
        let results = match batch {
            BackgroundWorkBatch::Counted(results) => results,
            BackgroundWorkBatch::WorkerDied => {
                // The dying worker may not have dropped its queue yet, so
                // forget it here: the next batch starts another worker
                // instead of queueing to the dying one.
                refresher.worker = None;
                return;
            }
        };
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
                        Some(kind) if kind == result.kind => {
                            let stored =
                                result.work.map(|work| StoredBackgroundWork { kind, work });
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
                    if current.as_ref() != Some(&stored.kind) {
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

/// The session file whose work `kind` reports now, `None` when herdr cannot
/// find it. An agy agent's conversation is looked up again on every probe,
/// from live evidence only: the session its agent reported, else the
/// database agy has open now, whichever conversation that is (agy can
/// switch conversations in the same process without telling herdr). A
/// reported conversation agy has no descriptor open for is looked up under
/// `agy_app_data_dir`. This scans the agy process's open files, so it runs
/// here, on the worker.
fn session_source(kind: &TranscriptKind, agy_app_data_dir: Option<&Path>) -> Option<SessionSource> {
    match kind {
        TranscriptKind::Omp { path } => Some(SessionSource::Omp(path.clone())),
        TranscriptKind::Agy {
            shell_pid,
            reported_session_id,
            reported_session_path,
            #[cfg(test)]
            direct_path,
        } => {
            #[cfg(test)]
            if let Some(path) = direct_path {
                return Some(SessionSource::Agy(path.clone()));
            }
            crate::agent_transcript::agy::resolve_live_db_path(
                *shell_pid,
                reported_session_id.as_deref(),
                reported_session_path.as_deref(),
                agy_app_data_dir,
            )
            .map(SessionSource::Agy)
        }
    }
}

/// Counts one agent's background work with its probe, which remembers its
/// last count: unknown when herdr cannot tell which session it runs. A
/// session other than the one last counted is recounted from scratch.
/// `agy_app_data_dir` is the Antigravity app data directory.
pub(super) fn count_item(
    probe: &mut BackgroundWorkProbe,
    item: &ProbeItem,
    agy_app_data_dir: Option<&Path>,
) -> Option<AgentBackgroundWork> {
    let source = session_source(&item.kind, agy_app_data_dir)?;
    probe.refresh(&source, item.force)
}

/// Clears the main thread's in-flight batch if the worker stops before
/// answering it (it panicked), so the next probe starts another worker.
struct BatchGuard<'a> {
    event_tx: &'a AppEventSender,
    answered: bool,
}

impl Drop for BatchGuard<'_> {
    fn drop(&mut self) {
        // Waits for room rather than dropping the answer when the queue is
        // full: an unanswered batch would keep the probes stopped for good.
        // Fails only once the app is gone.
        if !self.answered {
            let _ = self
                .event_tx
                .blocking_send(AppEvent::AgentBackgroundWorkRefreshed {
                    batch: BackgroundWorkBatch::WorkerDied,
                });
        }
    }
}

/// Counts each batch's agents with `count`, one batch at a time, until the
/// app goes away.
fn run_worker(
    batches: mpsc::Receiver<Vec<ProbeItem>>,
    event_tx: AppEventSender,
    mut count: impl FnMut(&mut BackgroundWorkProbe, &ProbeItem) -> Option<AgentBackgroundWork>,
) {
    let mut probes: HashMap<TerminalId, BackgroundWorkProbe> = HashMap::new();
    while let Ok(items) = batches.recv() {
        let mut guard = BatchGuard {
            event_tx: &event_tx,
            answered: false,
        };
        probes.retain(|terminal_id, _| items.iter().any(|item| item.terminal_id == *terminal_id));
        let results = items
            .into_iter()
            .map(|item| {
                let work = count(probes.entry(item.terminal_id.clone()).or_default(), &item);
                BackgroundWorkResult {
                    terminal_id: item.terminal_id,
                    kind: item.kind,
                    work,
                }
            })
            .collect();
        guard.answered = true;
        if event_tx
            .blocking_send(AppEvent::AgentBackgroundWorkRefreshed {
                batch: BackgroundWorkBatch::Counted(results),
            })
            .is_err()
        {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn omp(path: &str) -> TranscriptKind {
        TranscriptKind::Omp { path: path.into() }
    }

    #[test]
    fn a_worker_that_dies_mid_batch_still_answers_the_batch() {
        let (event_tx, mut event_rx) = crate::events::app_event_channel(4);
        let (batches, rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            run_worker(rx, event_tx, |_, _| panic!("counting failed"));
        });
        batches
            .send(vec![ProbeItem {
                terminal_id: TerminalId::alloc(),
                kind: omp("/tmp/herdr-bgwork-dies.jsonl"),
                force: true,
            }])
            .expect("worker accepts the batch");
        assert!(worker.join().is_err(), "the worker died");
        match event_rx.try_recv() {
            Ok(AppEvent::AgentBackgroundWorkRefreshed {
                batch: BackgroundWorkBatch::WorkerDied,
            }) => {}
            other => panic!("expected the dead worker's answer, got {other:?}"),
        }
        assert!(
            batches.send(Vec::new()).is_err(),
            "the next batch finds the worker gone and starts another"
        );
    }

    #[test]
    fn a_worker_that_dies_with_the_queue_full_still_answers_the_batch() {
        let (event_tx, mut event_rx) = crate::events::app_event_channel(1);
        let filler = TerminalId::alloc();
        event_tx
            .try_send(AppEvent::AgentBackgroundWorkRefreshed {
                batch: BackgroundWorkBatch::Counted(vec![BackgroundWorkResult {
                    terminal_id: filler.clone(),
                    kind: omp("/tmp/herdr-bgwork-filler.jsonl"),
                    work: None,
                }]),
            })
            .expect("the queue takes the filler");
        let (batches, rx) = mpsc::channel();
        let (dying_tx, dying) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            run_worker(rx, event_tx, move |_, _| {
                let _ = dying_tx.send(());
                panic!("counting failed")
            });
        });
        batches
            .send(vec![ProbeItem {
                terminal_id: TerminalId::alloc(),
                kind: omp("/tmp/herdr-bgwork-full.jsonl"),
                force: true,
            }])
            .expect("worker accepts the batch");
        dying.recv().expect("the worker starts counting");
        // No clock: wait until the dying worker either waits for room in the
        // full queue (its answer is a pending send) or gave up on it (its
        // counting closure, dropped after the batch guard, hangs up).
        loop {
            if event_rx.min_pending_send_seq().is_some()
                || matches!(dying.try_recv(), Err(mpsc::TryRecvError::Disconnected))
            {
                break;
            }
            std::thread::yield_now();
        }
        match event_rx.try_recv() {
            Ok(AppEvent::AgentBackgroundWorkRefreshed {
                batch: BackgroundWorkBatch::Counted(results),
            }) => {
                assert_eq!(results.len(), 1);
                assert_eq!(results[0].terminal_id, filler);
            }
            other => panic!("expected the filler, got {other:?}"),
        }
        assert!(worker.join().is_err(), "the worker died");
        match event_rx.try_recv() {
            Ok(AppEvent::AgentBackgroundWorkRefreshed {
                batch: BackgroundWorkBatch::WorkerDied,
            }) => {}
            other => panic!("expected the dead worker's answer, got {other:?}"),
        }
    }
}
