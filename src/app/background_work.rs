//! Keeps omp and agy agents' background work (`AgentInfo.background_work`)
//! current while a client follows it: subscribed to
//! `agent.background_work_changed`, or listed agents within
//! [`AGENT_LIST_INTEREST`].
//!
//! The main thread only walks the panes every [`PROBE_INTERVAL`] (sooner after
//! an agent status change) and hands the omp/agy agents to one long-lived
//! worker thread. The worker stats each session and recounts only when it grew,
//! when forced, or every `RUNNING_RECOUNT` while work runs; one
//! `AppEvent::AgentBackgroundWorkRefreshed` per batch brings the counts back to
//! the terminals. `agent.list` copies the stored counts and reads no file.

use std::collections::HashMap;
use std::path::PathBuf;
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
/// How long the worker trusts an agy agent's resolved conversation database.
const AGY_DB_RESOLVE_INTERVAL: Duration = Duration::from_secs(30);

/// One agent the worker counts.
struct ProbeItem {
    terminal_id: TerminalId,
    kind: TranscriptKind,
    /// Its status changed (or it is new): count it now.
    force: bool,
}

/// The main thread's side of the background work refresh.
#[derive(Default)]
pub(crate) struct BackgroundWorkRefresher {
    worker: Option<mpsc::Sender<Vec<ProbeItem>>>,
    /// Followed omp/agy agents and the status each had at the last probe.
    tracked: HashMap<TerminalId, AgentState>,
    in_flight: bool,
    /// An agent's status changed since the last probe.
    status_changed: bool,
    next_probe: Option<Instant>,
    last_agent_list: Option<Instant>,
    /// Some terminal may hold counts, to forget once nobody follows them.
    stored_any: bool,
}

impl BackgroundWorkRefresher {
    fn interested(&self, now: Instant) -> bool {
        crate::api::background_work_subscribed()
            || self
                .last_agent_list
                .is_some_and(|at| now.saturating_duration_since(at) < AGENT_LIST_INTEREST)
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
            run_worker(rx, event_tx);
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
    /// `agent.list` was answered: its client follows background work for a while.
    pub(crate) fn note_background_work_listed(&mut self, now: Instant) {
        let refresher = &mut self.background_work;
        if !refresher.interested(now) {
            refresher.next_probe = None;
        }
        refresher.last_agent_list = Some(now);
    }

    /// Probes the followed agents when due; forgets every count once nobody
    /// follows them.
    pub(crate) fn sync_background_work(&mut self, now: Instant) {
        if !self.background_work.interested(now) {
            let refresher = &mut self.background_work;
            refresher.status_changed = false;
            refresher.next_probe = None;
            refresher.tracked.clear();
            if std::mem::take(&mut refresher.stored_any) {
                for terminal in self.state.terminals.values_mut() {
                    terminal.background_work = None;
                }
            }
            return;
        }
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
                    let Some(agent) = background_work_agent(terminal) else {
                        continue;
                    };
                    let Ok(kind) = self.transcript_kind(
                        ws_idx,
                        *pane_id,
                        terminal,
                        Some(crate::detect::agent_label(agent)),
                    ) else {
                        continue;
                    };
                    let force =
                        self.background_work.tracked.get(terminal_id) != Some(&terminal.state);
                    tracked.insert(terminal_id.clone(), terminal.state);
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

    /// The worker counted these agents' background work.
    pub(crate) fn handle_agent_background_work_refreshed(
        &mut self,
        results: Vec<(TerminalId, Option<AgentBackgroundWork>)>,
    ) {
        self.background_work.in_flight = false;
        for (terminal_id, work) in results {
            let still_counted = self
                .state
                .terminals
                .get(&terminal_id)
                .is_some_and(|terminal| background_work_agent(terminal).is_some());
            if still_counted {
                self.store_background_work(&terminal_id, work);
            }
        }
    }

    /// Stores `work` on the terminal and announces it when it changed.
    fn store_background_work(
        &mut self,
        terminal_id: &TerminalId,
        work: Option<AgentBackgroundWork>,
    ) {
        let Some(terminal) = self.state.terminals.get_mut(terminal_id) else {
            return;
        };
        if terminal.background_work == work {
            return;
        }
        terminal.background_work = work;
        self.background_work.stored_any |= work.is_some();
        let Some(pane_id) = self
            .state
            .pane_location_for_terminal(terminal_id)
            .and_then(|(ws_idx, pane_id)| self.public_pane_id(ws_idx, pane_id))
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

/// What the worker remembers of one agent between batches.
#[derive(Default)]
struct WorkerMemory {
    probe: BackgroundWorkProbe,
    /// The agy conversation database resolved for the agent, and when.
    agy_db: Option<(Option<PathBuf>, Instant)>,
}

impl WorkerMemory {
    fn source(&mut self, kind: &TranscriptKind, force: bool) -> Option<SessionSource> {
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
                let now = Instant::now();
                let fresh = self.agy_db.as_ref().is_some_and(|(_, at)| {
                    now.saturating_duration_since(*at) < AGY_DB_RESOLVE_INTERVAL
                });
                if force || !fresh {
                    // Scans the agy process's open files: kept off every probe.
                    let path = crate::agent_transcript::agy::resolve_db_path(
                        *shell_pid,
                        reported_session_id.as_deref(),
                        reported_session_path.as_deref(),
                    );
                    self.agy_db = Some((path, now));
                }
                self.agy_db
                    .as_ref()
                    .and_then(|(path, _)| path.clone())
                    .map(SessionSource::Agy)
            }
        }
    }
}

/// Counts each batch's agents, one batch at a time, until the app goes away.
fn run_worker(batches: mpsc::Receiver<Vec<ProbeItem>>, event_tx: AppEventSender) {
    let mut memory: HashMap<TerminalId, WorkerMemory> = HashMap::new();
    while let Ok(items) = batches.recv() {
        memory.retain(|terminal_id, _| items.iter().any(|item| item.terminal_id == *terminal_id));
        let results = items
            .into_iter()
            .map(|item| {
                let agent = memory.entry(item.terminal_id.clone()).or_default();
                let work = match agent.source(&item.kind, item.force) {
                    Some(source) => agent.probe.refresh(&source, item.force),
                    // An agy agent with no conversation open yet runs nothing.
                    None => Some(AgentBackgroundWork::default()),
                };
                (item.terminal_id, work)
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
