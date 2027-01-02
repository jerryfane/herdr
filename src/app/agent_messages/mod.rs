//! Messages between agents: the herdr side of gitmoot's mailboxes.
//!
//! gitmoot keeps the messages; herdr gets it ready and tells it which agents
//! exist ([`mailboxes`]). Everything that runs a program or may wait happens on
//! one worker thread ([`worker`]), and what it finds out is what `ping` and
//! `herdr status` show ([`status`]).

mod late_omps;
mod mailboxes;
mod worker;

#[cfg(all(test, target_os = "linux"))]
mod late_omp_tests;
#[cfg(all(test, unix))]
mod mailbox_tests;
#[cfg(all(test, unix))]
mod tests;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::api::schema::{AgentMessagesState, AgentMessagesStatus};
use crate::app::App;
use crate::detect::AgentState;
use crate::events::{AppEvent, AppEventSender};
use late_omps::LateOmps;
use mailboxes::{Mailbox, SeenAgents};
use worker::{Order, Pace, Server, Worker};

/// Changes this close together become one list.
const COLLAPSE: Duration = Duration::from_millis(500);

static STATUS: Mutex<Option<AgentMessagesStatus>> = Mutex::new(None);

/// Whether messages between agents work here; `None` until the server loop ran.
pub(crate) fn status() -> Option<AgentMessagesStatus> {
    STATUS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

fn set_status(status: AgentMessagesStatus) {
    *STATUS.lock().unwrap_or_else(PoisonError::into_inner) = Some(status);
}

/// Whether an agent that starts now can write to others soon.
pub(crate) fn work_soon() -> bool {
    use AgentMessagesState::{On, Starting};
    status().is_some_and(|now| matches!(now.status, On | Starting))
}

/// Before the agents of the last run come back, which is before gitmoot was
/// asked: messages that worked then are expected to work again.
#[cfg(not(test))]
pub(crate) fn expect(config: &crate::config::AgentMessagesConfig) {
    if config.enabled && !cfg!(windows) && status().is_none() && worked_file().exists() {
        set_status(AgentMessagesStatus {
            status: AgentMessagesState::Starting,
            reason: None,
        });
    }
}

fn worked_file() -> PathBuf {
    crate::session::data_dir().join("agent-messages-worked")
}

/// What the worker found out. Only it calls this, so the file is no work for
/// the server loop.
fn worker_status(status: AgentMessagesStatus) {
    remember(status.status, &worked_file());
    set_status(status);
}

/// Keeps `file` while messages work, also through a failure that may pass.
fn remember(status: AgentMessagesState, file: &Path) {
    use AgentMessagesState::{Failing, Missing, Off, On, Starting, TooOld};
    let noted = match status {
        On if !file.exists() => std::fs::write(file, ""),
        Off | Missing | TooOld if file.exists() => std::fs::remove_file(file),
        On | Off | Missing | TooOld | Starting | Failing => Ok(()),
    };
    if let Err(error) = noted {
        tracing::warn!(%error, file = %file.display(), "could not note whether agent messages work");
    }
}

/// The agents, by mailbox id, that have a message waiting for them.
#[derive(Debug, Clone, Default)]
pub(crate) struct Waiting(Arc<Mutex<HashSet<String>>>);

impl Waiting {
    pub(crate) fn note(&self, id: &str, waiting: bool) {
        let mut ids = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if waiting {
            ids.insert(id.to_owned());
        } else {
            ids.remove(id);
        }
    }

    fn has(&self, id: &str) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(id)
    }
}

#[derive(Default)]
pub(crate) struct AgentMessages {
    enabled: bool,
    manage_gitmoot: bool,
    /// The worker, once it was needed.
    orders: Option<Sender<Order>>,
    /// The setting still has to reach the worker.
    unsaid: bool,
    /// When the agents are listed again, after something about them changed.
    due: Option<Instant>,
    /// The list the worker got last.
    listed: Option<Vec<Mailbox>>,
    seen: SeenAgents,
    pub(crate) waiting: Waiting,
    late_omps: LateOmps,
}

impl AgentMessages {
    pub(crate) fn new(config: &crate::config::AgentMessagesConfig) -> Self {
        let mut messages = Self::default();
        messages.configure(config);
        messages
    }

    /// Takes the setting over on the next pass of the server loop. A reload
    /// also makes the worker look at gitmoot again.
    pub(crate) fn configure(&mut self, config: &crate::config::AgentMessagesConfig) {
        // gitmoot has no daemon on Windows yet.
        self.enabled = config.enabled && !cfg!(windows);
        self.manage_gitmoot = config.manage_gitmoot;
        self.unsaid = true;
    }

    /// Something that may change the list of agents happened.
    pub(crate) fn agents_changed(&mut self) {
        if self.enabled && self.orders.is_some() {
            self.due.get_or_insert_with(|| Instant::now() + COLLAPSE);
        }
    }

    /// The agent can take a message again: gitmoot hears of it at once when one
    /// waits, and not at all otherwise.
    fn agent_became_idle(&mut self, id: &str) {
        if self.enabled && self.orders.is_some() && self.waiting.has(id) {
            self.listed = None;
            self.due = Some(Instant::now());
        }
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.due.into_iter().chain(self.late_omp_due()).min()
    }

    /// The late omps wait while messages are off, and are not forgotten.
    fn late_omp_due(&self) -> Option<Instant> {
        self.late_omps.deadline().filter(|_| self.enabled)
    }

    fn tell_worker(&mut self, events: &AppEventSender) {
        if !std::mem::take(&mut self.unsaid) {
            return;
        }
        if self.orders.is_none() && self.enabled {
            let (orders, inbox) = std::sync::mpsc::channel();
            let server = Server::this();
            self.seen = server.load_seen();
            let events = events.clone();
            let worker = Worker::new(
                worker::find_program,
                worker::has_omp,
                worker_status,
                move || {
                    if events.blocking_send(AppEvent::OmpAddOnInstalled).is_err() {
                        tracing::debug!("app event channel closed before omp got its add-on");
                    }
                },
                Pace::default(),
                server,
                self.waiting.clone(),
            );
            match crate::thread_spawn::spawn_named("herdr-agent-messages", move || {
                worker.run(inbox)
            }) {
                Ok(_) => self.orders = Some(orders),
                Err(error) => {
                    return set_status(AgentMessagesStatus {
                        status: AgentMessagesState::Failing,
                        reason: Some(format!("could not start a thread: {error}")),
                    });
                }
            }
        }
        match &self.orders {
            Some(orders) => {
                let _ = orders.send(Order::Configure {
                    enabled: self.enabled,
                    manage: self.manage_gitmoot,
                });
            }
            None => set_status(AgentMessagesStatus {
                status: AgentMessagesState::Off,
                reason: None,
            }),
        }
        self.due = None;
        self.agents_changed();
    }

    fn take_due(&mut self, now: Instant) -> bool {
        let due = self.due.is_some_and(|due| now >= due);
        if due {
            self.due = None;
        }
        due
    }

    /// Hands the worker what changed since the last time.
    fn hand_over(&mut self, agents: Vec<Mailbox>, seen: SeenAgents) {
        let Some(orders) = &self.orders else { return };
        if self.seen != seen {
            let _ = orders.send(Order::Seen(seen.clone()));
            self.seen = seen;
        }
        if self.listed.as_ref() != Some(&agents) {
            let _ = orders.send(Order::Agents(agents.clone()));
            self.listed = Some(agents);
        }
    }
}

impl App {
    /// Run on every pass of the server loop.
    pub(crate) fn sync_agent_messages(&mut self, now: Instant) {
        self.agent_messages.tell_worker(&self.event_tx);
        if self.agent_messages.take_due(now) {
            let (agents, seen) = self.mailboxes();
            self.agent_messages.hand_over(agents, seen);
        }
        self.reload_late_omps(now);
    }

    /// Looks at one state change of an agent; cheap, as most are none of ours.
    pub(crate) fn note_agent_update(&mut self, update: &crate::app::actions::PaneStateUpdate) {
        let appeared = update.previous_agent_label != update.agent_label;
        if appeared {
            self.agent_messages.agents_changed();
        }
        let idle = update.state == AgentState::Idle && !update.input_pending;
        let was_idle = update.previous_state == AgentState::Idle && !update.previous_input_pending;
        let became_idle = idle && !was_idle;
        if !appeared && !became_idle {
            return;
        }
        let terminal_id = self
            .state
            .workspaces
            .get(update.ws_idx)
            .and_then(|workspace| workspace.terminal_id(update.pane_id));
        let Some(terminal_id) = terminal_id else {
            return;
        };
        let now = Instant::now();
        if appeared {
            if let Some(terminal) = self.state.terminals.get(terminal_id) {
                self.agent_messages.late_omps.appeared(terminal, now);
            }
        }
        if became_idle {
            self.agent_messages.agent_became_idle(terminal_id.as_str());
            self.agent_messages
                .late_omps
                .became_idle(terminal_id.as_str(), now);
        }
    }
}
