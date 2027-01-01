//! Messages between agents: the herdr side of gitmoot's mailboxes.
//!
//! gitmoot keeps the messages; herdr only gets it ready. Everything that runs a
//! program or may wait happens on one worker thread ([`worker`]), and what it
//! finds out is what `ping` and `herdr status` show ([`status`]).

mod worker;

#[cfg(all(test, unix))]
mod tests;

use std::sync::mpsc::Sender;
use std::sync::{Mutex, PoisonError};

use crate::api::schema::{AgentMessagesState, AgentMessagesStatus};
use crate::app::App;
use worker::{Order, Pace, Worker};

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

#[derive(Default)]
pub(crate) struct AgentMessages {
    enabled: bool,
    /// The worker, once it was needed.
    orders: Option<Sender<Order>>,
    /// The setting still has to reach the worker.
    unsaid: bool,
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
        self.unsaid = true;
    }

    fn tell_worker(&mut self) {
        if !std::mem::take(&mut self.unsaid) {
            return;
        }
        if self.orders.is_none() && self.enabled {
            let (orders, inbox) = std::sync::mpsc::channel();
            let worker = Worker::new(worker::find_program, set_status, Pace::default());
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
                let _ = orders.send(Order::Enabled(self.enabled));
            }
            None => set_status(AgentMessagesStatus {
                status: AgentMessagesState::Off,
                reason: None,
            }),
        }
    }
}

impl App {
    /// Run on every pass of the server loop.
    pub(crate) fn sync_agent_messages(&mut self) {
        self.agent_messages.tell_worker();
    }
}
