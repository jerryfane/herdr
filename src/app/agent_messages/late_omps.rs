//! omp reads its add-ons when it starts, so one that was running when gitmoot's
//! add-on was first installed gets no messages. omp can read them again with
//! its own `/reload keep` (19.8.15 or later), which keeps the conversation and
//! the prompt cache. herdr types that once into each such omp, one after the
//! other, and only while it waits for a prompt with an empty input line.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::api::schema::AgentInfo;
use crate::app::App;
use crate::detect::{Agent, AgentState};
use crate::events::AppEvent;
use crate::terminal::TerminalState;

const RELOAD: &str = "/reload keep";
/// An omp seen this soon after the add-on came may have started before it.
const START_TIME: Duration = Duration::from_secs(15);
/// After an idle omp could not take the command; doubles with every further
/// time.
const FIRST_PAUSE: Duration = Duration::from_secs(2);
const LONGEST_PAUSE: Duration = Duration::from_secs(60);

struct LateOmp {
    /// The run that lacks the add-on: a later one has it.
    run: Option<String>,
    not_before: Instant,
    pause: Duration,
    /// It was told. An omp before 19.8.15 still lacks the add-on then.
    done: bool,
}

#[derive(Default)]
pub(super) struct LateOmps {
    /// By terminal id.
    agents: HashMap<String, LateOmp>,
    /// Until when an omp that appears counts as late.
    appear_until: Option<Instant>,
    /// When the idle ones are looked at next.
    due: Option<Instant>,
    /// One of them is being reloaded.
    reloading: bool,
}

impl LateOmps {
    pub(super) fn deadline(&self) -> Option<Instant> {
        self.due.filter(|_| !self.reloading)
    }

    fn add(&mut self, terminal: &TerminalState, now: Instant) {
        let run = terminal.agent_incarnation_token();
        let id = terminal.id.to_string();
        if self.agents.get(&id).is_some_and(|known| known.run == run) {
            return;
        }
        let late = LateOmp {
            run,
            not_before: now,
            pause: FIRST_PAUSE,
            done: false,
        };
        self.agents.insert(id, late);
        self.due = Some(now);
    }

    pub(super) fn appeared(&mut self, terminal: &TerminalState, now: Instant) {
        if self.appear_until.is_some_and(|until| now < until) && runs_omp(terminal) {
            self.add(terminal, now);
        }
    }

    #[cfg(test)]
    pub(super) fn end_start_time(&mut self) {
        self.appear_until = None;
    }

    pub(super) fn became_idle(&mut self, id: &str, now: Instant) {
        if self.agents.get(id).is_some_and(|omp| !omp.done) {
            self.due = Some(now);
        }
    }
}

fn runs_omp(terminal: &TerminalState) -> bool {
    terminal.hibernation.is_none() && terminal.effective_known_agent() == Some(Agent::Omp)
}

/// Messages between agents are off on Windows, and herdr cannot run an agent's
/// own commands there.
#[cfg(not(unix))]
impl App {
    fn run_omp_command(
        &mut self,
        _pane_id: String,
        _command: &'static str,
        _ended: impl FnOnce(bool) + Send + 'static,
    ) -> bool {
        false
    }
}

impl App {
    /// `ids` lack gitmoot's add-on; `None` when it was just installed for the
    /// first time, so that every omp that runs does.
    pub(crate) fn omps_lack_add_on(&mut self, ids: Option<Vec<String>>, now: Instant) {
        let late = &mut self.agent_messages.late_omps;
        if ids.is_none() {
            late.appear_until = Some(now + START_TIME);
        }
        for terminal in self.state.terminals.values().filter(|it| runs_omp(it)) {
            let id = terminal.id.as_str();
            if ids.as_ref().is_none_or(|ids| ids.iter().any(|it| it == id)) {
                late.add(terminal, now);
            }
        }
    }

    pub(super) fn reload_late_omps(&mut self, now: Instant) {
        let due = self.agent_messages.late_omps.deadline();
        if due.is_none_or(|due| now < due) {
            return;
        }
        let Some(agent) = self.next_late_omp(now) else {
            return;
        };
        let events = self.event_tx.clone();
        let terminal_id = agent.terminal_id.clone();
        let started = self.run_omp_command(agent.pane_id, RELOAD, move |try_again| {
            let ended = AppEvent::OmpReloadEnded {
                terminal_id,
                try_again,
            };
            if events.blocking_send(ended).is_err() {
                tracing::debug!("app event channel closed before an omp reloaded");
            }
        });
        if !started {
            self.omp_reload_ended(&agent.terminal_id, true, now);
        }
    }

    /// The late omp to reload now, if one can take it. Otherwise `due` says
    /// when to look again; a busy one is looked at once it is idle.
    pub(super) fn next_late_omp(&mut self, now: Instant) -> Option<AgentInfo> {
        let mut late = std::mem::take(&mut self.agent_messages.late_omps);
        if !self.agent_messages.enabled {
            return None;
        }
        late.due = None;
        let starting = late.appear_until.is_some_and(|until| now < until);
        late.agents.retain(|id, omp| {
            let terminal = self.state.terminals.get(id.as_str());
            let Some(terminal) = terminal.filter(|it| runs_omp(it)) else {
                return false;
            };
            let run = terminal.agent_incarnation_token();
            // herdr may count an omp that starts twice: once as it sees the
            // program, once as omp reports.
            if starting {
                omp.run = run;
                return true;
            }
            omp.run == run
        });
        let mut next = None;
        for agent in self.collect_agent_infos() {
            let omp = late.agents.get_mut(&agent.terminal_id);
            let Some(omp) = omp.filter(|omp| !omp.done) else {
                continue;
            };
            let terminal = self.state.terminals.get(agent.terminal_id.as_str());
            if !terminal.is_some_and(|it| it.state == AgentState::Idle && !it.input_pending) {
                continue;
            }
            if now >= omp.not_before {
                omp.not_before = now + omp.pause;
                omp.pause = (omp.pause * 2).min(LONGEST_PAUSE);
                if self.mailbox_ready(&agent) {
                    late.reloading = true;
                    next = Some(agent);
                    break;
                }
            }
            late.due = Some(
                late.due
                    .map_or(omp.not_before, |due| due.min(omp.not_before)),
            );
        }
        self.agent_messages.late_omps = late;
        next
    }

    pub(crate) fn omp_reload_ended(&mut self, terminal_id: &str, try_again: bool, now: Instant) {
        let late = &mut self.agent_messages.late_omps;
        late.reloading = false;
        late.due = Some(now);
        if !try_again {
            if let Some(omp) = late.agents.get_mut(terminal_id) {
                omp.done = true;
            }
        }
    }
}
