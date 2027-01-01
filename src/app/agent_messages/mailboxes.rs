//! Which agents have a mailbox: the list gitmoot gets, and the two strings that
//! name an agent in it and in the JSON API.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::api::schema::{AgentInfo, AgentMailbox, PromptLogAuthor};
use crate::app::creation::terminal_agent_session_info;
use crate::app::App;
use crate::detect::{Agent, AgentState};
use crate::terminal::TerminalState;

/// One agent of this computer, as gitmoot reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Mailbox {
    pub(super) id: String,
    pub(super) session: String,
    pub(super) name: String,
    pub(super) kind: String,
    pub(super) pane: String,
    pub(super) state: Presence,
    /// When the owner last wrote to the agent; 0 = never.
    pub(super) owner_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Presence {
    Live,
    Asleep,
    Closed,
}

pub(super) type SeenAgents = BTreeMap<String, Seen>;

/// What is remembered of the agent in one place, also across server restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Seen {
    /// Counts the programs and conversations that took this place.
    session: u64,
    kind: String,
    /// The agent's own name for its conversation, once it told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    conversation: Option<String>,
    /// Tells two runs apart while the conversation is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    run: Option<String>,
    /// The folder it was seen running in. An agent without a name is addressed
    /// by it, also when it sleeps or is closed: what herdr knows of its folder
    /// then can be another one. Empty for `/`, which gives no address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    folder: Option<String>,
    #[serde(default)]
    owner_ms: u64,
}

impl Seen {
    fn now(before: Option<&Self>, terminal: &TerminalState) -> Self {
        let live = terminal.effective_agent_label();
        if let (Some(before), None) = (before, live) {
            return before.clone();
        }
        let told = terminal_agent_session_info(terminal)
            .filter(|told| live.is_none_or(|live| live == told.agent));
        let kind = live
            .or(told.as_ref().map(|told| told.agent.as_str()))
            .unwrap_or_default()
            .to_owned();
        let conversation = told.map(|told| conversation_name(&told.value));
        let run = terminal.agent_incarnation_token();
        let Some(before) = before else {
            return Self {
                session: 1,
                kind,
                conversation,
                run,
                folder: None,
                owner_ms: 0,
            };
        };
        let same = before.kind.is_empty()
            || before.kind == kind
                && match (&before.conversation, &conversation) {
                    (Some(before), Some(now)) => before == now,
                    (Some(_), None) if terminal.resumes_last_session() => true,
                    _ => before.run == run,
                };
        Self {
            session: before.session + u64::from(!same),
            kind,
            conversation: conversation.or_else(|| before.conversation.clone().filter(|_| same)),
            run,
            folder: before.folder.clone().filter(|_| same),
            owner_ms: before.owner_ms,
        }
    }

    fn archived(before: Option<&Self>, record: &crate::persist::ArchivedAgentSnapshot) -> Self {
        before.cloned().unwrap_or_else(|| Self {
            session: 1,
            kind: record.kind.clone(),
            conversation: Some(conversation_name(&record.agent_session.value)),
            run: None,
            folder: None,
            owner_ms: 0,
        })
    }
}

/// A conversation named by its file stays the same when the file is moved.
fn conversation_name(value: &str) -> String {
    value.rsplit(['/', '\\']).next().unwrap_or(value).to_owned()
}

impl App {
    /// The `(id, session)` that name the agent of `terminal_id` to gitmoot, in
    /// the list it gets and in the API.
    /// `id` stays for the agent's life; `session` changes when another program
    /// or a new conversation takes its place. Neither contains a slash.
    pub(crate) fn mailbox_identity(&self, terminal_id: &str) -> (String, String) {
        let session = self
            .seen_agent(terminal_id)
            .map_or(1, |seen| seen.session)
            .to_string();
        (terminal_id.to_owned(), session)
    }

    fn seen_agent(&self, terminal_id: &str) -> Option<Seen> {
        let before = self.agent_messages.seen.get(terminal_id);
        if let Some(terminal) = self.state.terminals.get(terminal_id) {
            return Some(Seen::now(before, terminal));
        }
        self.state
            .archived_agents
            .iter()
            .find(|record| record.terminal_id == terminal_id)
            .map(|record| Seen::archived(before, record))
    }

    /// The `mailbox` of one local agent in `agent.get` and `agent.list`.
    pub(crate) fn agent_mailbox(&self, agent: &AgentInfo) -> Option<AgentMailbox> {
        if !self.agent_messages.enabled {
            return None;
        }
        let (id, session) = self.mailbox_identity(&agent.terminal_id);
        Some(AgentMailbox {
            id,
            session,
            ready: None,
        })
    }

    /// `mailbox.ready`, for one agent at a time: whether what is typed now
    /// reaches omp's input line. The screen is read last, so only for an omp
    /// that reports itself idle.
    pub(crate) fn mailbox_ready(&self, agent: &AgentInfo) -> bool {
        let Some(terminal) = self.state.terminals.get(agent.terminal_id.as_str()) else {
            return false;
        };
        // An agent that waits for its first setup (`setup_required`) is refused
        // here, once agent info has that field.
        terminal.effective_known_agent() == Some(Agent::Omp)
            && terminal.full_lifecycle_hook_authority_active()
            && terminal
                .hook_authority
                .as_ref()
                .is_some_and(|reported| reported.state == AgentState::Idle)
            && terminal.state == AgentState::Idle
            && !terminal.input_pending
            && self
                .terminal_runtimes
                .get(&terminal.id)
                .is_some_and(|runtime| ends_in_omp_input_line(&runtime.detection_text()))
    }

    /// Every local agent, and what to remember of them.
    pub(super) fn mailboxes(&self) -> (Vec<Mailbox>, SeenAgents) {
        let mut wrote: HashMap<&str, u64> = HashMap::new();
        for entry in self.state.prompt_log.entries() {
            if entry.author == PromptLogAuthor::Owner {
                let last = wrote.entry(&entry.terminal_id).or_default();
                *last = entry.created_unix_ms.max(*last);
            }
        }
        // An agent that closed leaves its place, where it can come back.
        let mut seen = self.agent_messages.seen.clone();
        seen.retain(|id, _| {
            self.state.terminals.contains_key(id.as_str())
                || self
                    .state
                    .archived_agents
                    .iter()
                    .any(|record| record.terminal_id == *id)
        });
        let mut mailboxes = Vec::new();
        for agent in self.collect_agent_infos() {
            let Some(mut now) = self.seen_agent(&agent.terminal_id) else {
                continue;
            };
            let kind = agent.agent.clone().unwrap_or_else(|| now.kind.clone());
            if kind.is_empty() {
                // It is only starting. Gitmoot refuses the whole list for it.
                continue;
            }
            let wrote = wrote.get(agent.terminal_id.as_str()).copied();
            now.owner_ms = now.owner_ms.max(wrote.unwrap_or(0));
            if now.folder.is_none() && self.runs_now(&agent.terminal_id) {
                now.folder = Some(folder_name(&agent).unwrap_or_default().to_owned());
            }
            mailboxes.push(Mailbox {
                id: agent.terminal_id.clone(),
                session: now.session.to_string(),
                state: self.presence(&agent),
                name: address_name(&agent, now.folder.as_deref()),
                kind,
                pane: agent.pane_id,
                owner_ms: now.owner_ms,
            });
            seen.insert(agent.terminal_id, now);
        }
        (mailboxes, seen)
    }

    /// Whether the agent itself is seen in its pane, so that the pane's folder
    /// is the one it runs in. Before that, a shell may still change it.
    fn runs_now(&self, terminal_id: &str) -> bool {
        self.state
            .terminals
            .get(terminal_id)
            .is_some_and(|terminal| {
                terminal.hibernation.is_none() && terminal.effective_agent_label().is_some()
            })
    }

    fn presence(&self, agent: &AgentInfo) -> Presence {
        match self.state.terminals.get(agent.terminal_id.as_str()) {
            Some(terminal) if terminal.hibernation.is_some() => Presence::Asleep,
            Some(terminal)
                if terminal.effective_agent_label().is_some()
                    || terminal.pending_agent_resume_plan.is_some()
                    || terminal.managed_agent_launch_pending() =>
            {
                Presence::Live
            }
            _ => Presence::Closed,
        }
    }
}

/// The address gitmoot is asked for: the agent's own name, else its folder,
/// else its pane, else its id, as a closed agent has no pane. Never its title,
/// which changes while it works: the address it leaves goes to another agent.
/// Gitmoot refuses the whole list for one name that is empty or has a control
/// character, a space at an end or an `@` in front.
fn address_name(agent: &AgentInfo, folder: Option<&str>) -> String {
    [
        agent.name.as_deref(),
        folder.or_else(|| folder_name(agent)),
        Some(&agent.pane_id),
    ]
    .into_iter()
    .flatten()
    .map(|name| {
        let name: String = name.chars().filter(|c| !c.is_control()).collect();
        name.trim_start_matches(|c: char| c == '@' || c.is_whitespace())
            .trim_end()
            .to_owned()
    })
    .find(|name| !name.is_empty())
    .unwrap_or_else(|| agent.terminal_id.clone())
}

fn folder_name(agent: &AgentInfo) -> Option<&str> {
    agent
        .cwd
        .as_deref()?
        .rsplit(['/', '\\'])
        .find(|part| !part.is_empty())
}

/// omp's normal input line: its status line, then the rounded corner the draft
/// starts at. A menu, window or picker draws something below or over them, and
/// another shape chosen in omp's settings is not recognised.
fn ends_in_omp_input_line(screen: &str) -> bool {
    let mut from_end = screen
        .lines()
        .rev()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    let (Some(input), Some(status)) = (from_end.next(), from_end.next()) else {
        return false;
    };
    input.starts_with("╰─") && !input.ends_with('╯') && status.starts_with("π >")
}
