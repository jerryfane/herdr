use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

use serde_json::json;

use super::mailboxes::{Mailbox, Presence};
use super::worker::{Order, Server};
use super::COLLAPSE;
use crate::app::{App, Mode};
use crate::detect::{Agent, AgentState};
use crate::terminal::{TerminalId, TerminalRuntime, TerminalState};
use crate::workspace::Workspace;

/// What omp 19.8 shows while it waits for a prompt.
pub(super) const OMP_INPUT: &str = " done\n\n π > opus > ~/work ─────────╮\n ╰─ ";

/// A server whose worker is the test.
pub(super) struct Herdr {
    pub(super) app: App,
    orders: Receiver<Order>,
}

impl Herdr {
    pub(super) fn with_agents(count: usize) -> Self {
        let (_api, requests) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &crate::config::Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            requests,
            crate::api::EventHub::default(),
        );
        app.state.workspaces = (0..count)
            .map(|index| Workspace::test_new(&format!("agent{index}")))
            .collect();
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;
        app.state.mode = Mode::Terminal;
        for index in 0..count {
            let pane = app.state.workspaces[index].tabs[0].root_pane;
            let (runtime, _written) = TerminalRuntime::test_with_channel(80, 24);
            app.state.insert_test_runtime(pane, runtime);
        }
        let (send, orders) = channel();
        app.agent_messages.enabled = true;
        app.agent_messages.unsaid = false;
        app.agent_messages.orders = Some(send);
        let mut herdr = Self { app, orders };
        for index in 0..count {
            let id = herdr.id(index);
            herdr.converse(index, "sess-1");
            herdr.terminal(&id).set_agent_name(format!("agent{index}"));
        }
        herdr
    }

    pub(super) fn id(&self, index: usize) -> String {
        let workspace = &self.app.state.workspaces[index];
        workspace
            .terminal_id(workspace.tabs[0].root_pane)
            .unwrap()
            .to_string()
    }

    fn terminal(&mut self, id: &str) -> &mut TerminalState {
        self.app.state.terminals.get_mut(id).unwrap()
    }

    fn converse(&mut self, index: usize, conversation: &str) {
        let id = self.id(index);
        let terminal = self.terminal(&id);
        terminal.set_detected_state(Some(Agent::Claude), AgentState::Idle);
        terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
            source: "herdr:claude".into(),
            agent: "claude".into(),
            session_ref: crate::agent_resume::AgentSessionRef::id(conversation).unwrap(),
        });
    }

    fn api(&mut self, method: &str, params: serde_json::Value) -> serde_json::Value {
        let request =
            serde_json::from_value(json!({"id": "1", "method": method, "params": params})).unwrap();
        let answer: serde_json::Value =
            serde_json::from_str(&self.app.handle_api_request(request)).unwrap();
        assert!(answer.get("error").is_none(), "{method}: {answer}");
        answer["result"].clone()
    }

    /// The lists the worker gets once the collapse time is over.
    fn lists(&mut self) -> Vec<Vec<Mailbox>> {
        self.app.sync_session_save_schedule();
        self.app.sync_agent_messages(Instant::now() + COLLAPSE * 2);
        self.orders
            .try_iter()
            .filter_map(|order| match order {
                Order::Agents(agents) => Some(agents),
                _ => None,
            })
            .collect()
    }

    /// The one agent in the one new list; the API names it with the same words.
    fn listed(&mut self) -> Mailbox {
        let mut lists = self.lists();
        assert_eq!(lists.len(), 1, "{lists:?}");
        let mut list = lists.remove(0);
        assert_eq!(list.len(), 1, "{list:?}");
        let agent = list.remove(0);
        let all = self.api("agent.list", json!({}));
        let pane = &all["agents"][0]["pane_id"];
        let named = &all["agents"][0]["mailbox"];
        assert_eq!(named["id"], agent.id.as_str());
        assert_eq!(named["session"], agent.session.as_str());
        if agent.state != Presence::Closed {
            // `agent.get` adds `ready`, which the list leaves out.
            let got = self.api("agent.get", json!({"target": pane}));
            let got = &got["agent"]["mailbox"];
            assert_eq!(
                (&got["id"], &got["session"]),
                (&named["id"], &named["session"])
            );
        }
        agent
    }

    fn changed(&mut self) {
        self.app.agent_messages.agents_changed();
    }

    fn becomes(&mut self, index: usize, state: AgentState) {
        self.detects(index, Agent::Claude, state);
    }

    fn detects(&mut self, index: usize, agent: Agent, state: AgentState) {
        let pane_id = self.app.state.workspaces[index].tabs[0].root_pane;
        let updates = self
            .app
            .state
            .handle_app_event(crate::events::AppEvent::StateChanged {
                pane_id,
                runtime_epoch: None,
                agent: Some(agent),
                state,
                visible_blocker: false,
                visible_working: state == AgentState::Working,
                process_exited: false,
                observed_at: Instant::now(),
            });
        for update in &updates {
            self.app.emit_pane_state_update(update);
        }
    }

    /// Puts an idle omp that shows `screen` in the place of an agent.
    pub(super) fn runs_omp(&mut self, index: usize, screen: &str) {
        let id = self.id(index);
        let screen = screen.replace('\n', "\r\n");
        self.app.terminal_runtimes.insert(
            TerminalId::from_persisted(id.clone()),
            TerminalRuntime::test_with_screen_bytes(80, 24, screen.as_bytes()),
        );
        let terminal = self.terminal(&id);
        terminal.set_detected_state(Some(Agent::Omp), AgentState::Idle);
        // omp's state counts only once omp has named its session.
        terminal.persisted_agent_session = Some(crate::agent_resume::PersistedAgentSession {
            source: "herdr:omp".into(),
            agent: "omp".into(),
            session_ref: crate::agent_resume::AgentSessionRef::id("sess-omp").unwrap(),
        });
        omp_reports(AgentState::Idle, 1)(terminal);
    }

    fn omp_says(&mut self, index: usize, state: AgentState, seq: u64) {
        let pane_id = self.app.state.workspaces[index].tabs[0].root_pane;
        self.app
            .handle_internal_event(crate::events::AppEvent::HookStateReported {
                pane_id,
                source: "herdr:omp".into(),
                agent_label: "omp".into(),
                state,
                message: None,
                seq: Some(seq),
                session_ref: crate::agent_resume::AgentSessionRef::id("sess-omp"),
                session_cursor: None,
                process_pid: None,
                background_jobs: None,
                compacting: None,
                stop_reason: None,
                provider_wait: None,
                setup_required: None,
                heartbeat: false,
            });
    }

    /// The omp that is told to read its add-ons again at `now`.
    fn reloads(&mut self, now: Instant) -> Option<String> {
        let due = self.app.agent_messages.deadline();
        due.filter(|due| now >= *due)?;
        Some(self.app.next_late_omp(now)?.terminal_id)
    }
}

#[tokio::test]
async fn an_agent_keeps_its_mailbox_through_rename_sleep_close_restart_and_reopen() {
    let mut herdr = Herdr::with_agents(1);
    herdr.changed();
    let first = herdr.listed();
    assert_eq!(
        (first.name.as_str(), first.kind.as_str(), first.state),
        ("agent0", "claude", Presence::Live)
    );
    let same = |agent: &Mailbox| {
        assert_eq!((&agent.id, &agent.session), (&first.id, &first.session));
    };

    herdr.api(
        "agent.rename",
        json!({"target": "agent0", "name": "designer"}),
    );
    let renamed = herdr.listed();
    same(&renamed);
    assert_eq!(renamed.name, "designer");

    herdr.terminal(&first.id).hibernation = Some(crate::terminal::Hibernation::new(
        1,
        None,
        crate::agent_resume::AgentResumePlan {
            agent: "claude".into(),
            argv: vec!["claude".into()],
            dedupe_key: "test".into(),
        },
        crate::terminal::HibernationPhase::Hibernated,
    ));
    herdr.changed();
    let asleep = herdr.listed();
    same(&asleep);
    assert_eq!(asleep.state, Presence::Asleep);
    herdr.terminal(&first.id).hibernation = None;

    herdr.api("agent.archive", json!({"target": "designer"}));
    let closed = herdr.listed();
    same(&closed);
    assert_eq!(closed.state, Presence::Closed);

    // A restart: another process that knows what the last one saved.
    let folder = std::env::temp_dir().join(format!("herdr-mailboxes-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let server = Server {
        host: String::new(),
        socket: String::new(),
        seen_file: folder.join("seen.json"),
    };
    server.save_seen(&herdr.app.agent_messages.seen);
    herdr.app.agent_messages.seen = server.load_seen();
    herdr.app.agent_messages.listed = None;
    std::fs::remove_dir_all(&folder).unwrap();

    herdr.api("agent.unarchive", json!({"target": "designer"}));
    same(&herdr.listed());
}

#[tokio::test]
async fn a_new_conversation_or_program_is_another_session_but_a_resumed_one_is_not() {
    let mut herdr = Herdr::with_agents(1);
    herdr.changed();
    let first = herdr.listed();

    herdr.converse(0, "sess-2");
    herdr.changed();
    let second = herdr.listed();
    assert_eq!(second.id, first.id);
    assert_ne!(second.session, first.session);

    // The same conversation in a new process, as after a restart.
    herdr.terminal(&first.id).agent_incarnation += 1;
    herdr.changed();
    assert!(herdr.lists().is_empty());

    herdr
        .terminal(&first.id)
        .set_detected_state(Some(Agent::Codex), AgentState::Idle);
    herdr.changed();
    let other = herdr.listed();
    assert_eq!(other.kind, "codex");
    assert_ne!(other.session, second.session);
    assert_ne!(other.session, first.session);
}

/// `agent.restart` of an omp seat, in the order a real one runs: the new omp is
/// seen seconds before it tells which conversation it resumed, and its first
/// status makes the detector start over and find the same process once more.
#[cfg(unix)]
#[tokio::test]
async fn a_restarted_omp_keeps_its_seat_while_it_has_not_told_its_conversation() {
    use crate::events::AppEvent;

    let mut herdr = Herdr::with_agents(1);
    // The relaunch starts this instead of a shell, so no real omp runs.
    herdr.app.state.default_shell = "/usr/bin/true".into();
    let id = herdr.id(0);
    let pane_id = herdr.app.state.workspaces[0].tabs[0].root_pane;
    let pane = herdr.app.public_pane_id(0, pane_id).unwrap();
    let conversation = std::env::temp_dir().join("2026_mac-studio.jsonl");
    let terminal = herdr.terminal(&id);
    terminal.cwd = std::env::temp_dir();
    terminal.set_detected_state(Some(Agent::Omp), AgentState::Idle);
    terminal.restore_managed_agent("mac-studio".into(), Agent::Omp);
    terminal.hibernate_pin = true;

    let omp_tells = |herdr: &mut Herdr, seq: u64| {
        let told = json!({
            "pane_id": pane, "source": "herdr:omp", "agent": "omp", "seq": seq,
            "agent_session_path": conversation, "session_start_source": "startup",
        });
        herdr.api("pane.report_agent_session", told.clone());
        let mut status = told;
        status["seq"] = json!(seq + 1);
        status["state"] = json!("idle");
        status
            .as_object_mut()
            .unwrap()
            .remove("session_start_source");
        herdr.api("pane.report_agent", status);
    };
    let detected = |herdr: &mut Herdr, agent: Option<Agent>, process_exited: bool| {
        if let (Some(agent), false) = (agent, process_exited) {
            herdr
                .app
                .handle_internal_event(AppEvent::AgentProcessDetected {
                    pane_id,
                    runtime_epoch: None,
                    agent,
                    observed_at: Instant::now(),
                });
        }
        herdr.app.handle_internal_event(AppEvent::StateChanged {
            pane_id,
            runtime_epoch: None,
            agent,
            state: AgentState::Unknown,
            visible_blocker: false,
            visible_working: false,
            process_exited,
            observed_at: Instant::now(),
        });
    };
    let seat = |herdr: &mut Herdr| {
        herdr.changed();
        herdr.lists();
        let agent = herdr.api("agent.list", json!({}))["agents"][0].clone();
        let terminal = herdr.terminal(&id);
        (
            agent["name"].clone(),
            agent["mailbox"].clone(),
            terminal.managed_agent_kind(),
            terminal.hibernate_pin,
        )
    };
    let ready = |herdr: &mut Herdr| {
        herdr.api("agent.get", json!({"target": pane}))["agent"]["interactive_ready"].clone()
    };

    omp_tells(&mut herdr, 1);
    let before = seat(&mut herdr);
    assert_eq!(before.0, "mac-studio");
    assert_eq!(ready(&mut herdr), true);

    herdr.api("agent.restart", json!({"target": pane}));
    herdr.app.handle_internal_event(AppEvent::PaneDied {
        pane_id,
        runtime_epoch: None,
        exit_reason: crate::platform::ChildExitReason::Exited,
    });
    assert!(herdr.terminal(&id).pending_agent_resume_plan.is_none());
    // Its end is not the seat's: what follows is a shell that stays.
    let (shell, _written) = TerminalRuntime::test_with_channel(80, 24);
    herdr
        .app
        .terminal_runtimes
        .insert(TerminalId::from_persisted(id.clone()), shell)
        .expect("relaunched")
        .shutdown();
    assert_eq!(seat(&mut herdr), before, "relaunched");
    detected(&mut herdr, None, false);
    assert_eq!(seat(&mut herdr), before, "the new shell");
    detected(&mut herdr, Some(Agent::Omp), false);
    assert_eq!(seat(&mut herdr), before, "omp runs, told nothing");
    omp_tells(&mut herdr, 11);
    assert_eq!(seat(&mut herdr), before, "omp told");
    detected(&mut herdr, Some(Agent::Omp), false);
    assert_eq!(seat(&mut herdr), before, "omp found once more");
    assert_eq!(ready(&mut herdr), true);

    // Only the restart carries the seat over: an omp started by hand later is
    // another one, also before it tells its conversation.
    detected(&mut herdr, Some(Agent::Omp), true);
    detected(&mut herdr, None, false);
    detected(&mut herdr, Some(Agent::Omp), false);
    let after = seat(&mut herdr);
    assert!(after.0.is_null(), "{after:?}");
    assert_ne!(after.1["session"], before.1["session"]);
}

#[tokio::test]
async fn an_agent_without_a_name_is_addressed_by_its_folder_whatever_its_title_says() {
    let mut herdr = Herdr::with_agents(1);
    let id = herdr.id(0);
    let mut addressed = |title: &str, cwd: &str| {
        let terminal = herdr.terminal(&id);
        terminal.clear_agent_name();
        terminal.cwd = cwd.into();
        terminal.set_terminal_title(Some(title.to_owned()));
        herdr.changed();
        let list = herdr.app.mailboxes().0;
        (list[0].name.clone(), list[0].pane.clone())
    };

    for title in ["π > proj", "π ⠸ proj", "π ⢰ proj", "@mention", "✳ Fix it"] {
        assert_eq!(addressed(title, "/work/proj").0, "proj", "{title}");
    }
    // Gitmoot refuses the whole list for a name like these.
    assert_eq!(addressed("", "/work/@team").0, "team");
    assert_eq!(addressed("", "/work/ two words ").0, "two words");
    assert_eq!(addressed("", "/work/a\nb").0, "ab");
    for nameless in ["/", "/work/@"] {
        let (name, pane) = addressed("π > proj", nameless);
        assert_eq!(name, pane, "{nameless}");
    }
}

/// Without a report from the shell, herdr knows only the folder the pane began
/// in once the agent is gone; the folder it ran in stays its address.
#[tokio::test]
async fn an_agent_without_a_name_keeps_its_address_when_it_sleeps_or_closes() {
    for (ran_in, began_in) in [("/work/proj", "/work"), ("/", "/"), ("/", "/work")] {
        let mut herdr = Herdr::with_agents(1);
        let id = herdr.id(0);
        let terminal = herdr.terminal(&id);
        terminal.clear_agent_name();
        terminal.cwd = ran_in.into();
        herdr.changed();
        let running = herdr.listed();
        let address = if ran_in == "/" { &running.pane } else { "proj" };
        assert_eq!(running.name, address);

        let terminal = herdr.terminal(&id);
        terminal.cwd = began_in.into();
        terminal.hibernation = Some(crate::terminal::Hibernation::new(
            1,
            None,
            crate::agent_resume::AgentResumePlan {
                agent: "claude".into(),
                argv: vec!["claude".into()],
                dedupe_key: "test".into(),
            },
            crate::terminal::HibernationPhase::Hibernated,
        ));
        herdr.changed();
        assert_eq!(herdr.listed().name, address, "asleep");
        herdr.terminal(&id).hibernation = None;

        herdr.api("agent.archive", json!({"target": running.pane}));
        let closed = herdr.listed();
        assert_eq!(closed.state, Presence::Closed);
        let address = if ran_in == "/" { &id } else { "proj" };
        assert_eq!(closed.name, address, "closed");
    }
}

/// Gitmoot refuses the whole list for one agent without a kind.
#[tokio::test]
async fn an_agent_that_only_starts_is_listed_once_its_kind_is_known() {
    let mut herdr = Herdr::with_agents(2);
    let id = herdr.id(1);
    let terminal = herdr.terminal(&id);
    terminal.persisted_agent_session = None;
    terminal.set_detected_state(None, AgentState::Idle);
    terminal.begin_managed_agent(
        "agent1".into(),
        Agent::Omp,
        Instant::now(),
        std::time::Duration::ZERO,
        std::time::Duration::from_secs(60),
    );
    let names = |herdr: &mut Herdr| -> Vec<String> {
        let list = herdr.lists().pop().unwrap_or_default();
        assert!(list.iter().all(|agent| !agent.kind.is_empty()), "{list:?}");
        list.into_iter().map(|agent| agent.name).collect()
    };
    herdr.changed();
    assert_eq!(names(&mut herdr), ["agent0"]);

    herdr
        .terminal(&id)
        .set_detected_state(Some(Agent::Omp), AgentState::Idle);
    herdr.changed();
    assert_eq!(names(&mut herdr), ["agent0", "agent1"]);
}

#[tokio::test]
async fn another_conversation_is_addressed_by_the_folder_it_runs_in() {
    let mut herdr = Herdr::with_agents(1);
    let id = herdr.id(0);
    herdr.terminal(&id).clear_agent_name();
    herdr.terminal(&id).cwd = "/work/proj".into();
    herdr.changed();
    assert_eq!(herdr.listed().name, "proj");

    herdr.converse(0, "sess-2");
    herdr.terminal(&id).cwd = "/work/other".into();
    herdr.changed();
    assert_eq!(herdr.listed().name, "other");
}

#[tokio::test]
async fn many_changes_at_once_become_one_list_and_no_change_none() {
    let mut herdr = Herdr::with_agents(15);
    herdr.changed();
    assert_eq!(herdr.lists()[0].len(), 15);

    for index in 0..15 {
        herdr.api(
            "agent.rename",
            json!({"target": format!("agent{index}"), "name": format!("new{index}")}),
        );
        herdr.app.sync_session_save_schedule();
        herdr.app.sync_agent_messages(Instant::now());
    }
    let lists = herdr.lists();
    assert_eq!(lists.len(), 1);
    assert!(lists[0].iter().all(|agent| agent.name.starts_with("new")));

    assert!(herdr.lists().is_empty());
    assert_eq!(herdr.app.agent_messages.deadline(), None);
    herdr.changed();
    assert!(herdr.lists().is_empty(), "the same list again");
}

#[tokio::test]
async fn an_agent_that_becomes_idle_is_told_at_once_only_when_a_message_waits() {
    let mut herdr = Herdr::with_agents(2);
    for index in 0..2 {
        herdr.becomes(index, AgentState::Working);
    }
    herdr.changed();
    herdr.lists();
    let waits = herdr.id(0);
    herdr.app.agent_messages.waiting.note(&waits, true);

    herdr.becomes(1, AgentState::Idle);
    herdr.app.sync_agent_messages(Instant::now());
    assert_eq!(herdr.orders.try_iter().count(), 0);

    herdr.becomes(0, AgentState::Idle);
    herdr.app.sync_agent_messages(Instant::now());
    assert_eq!(herdr.orders.try_iter().count(), 1);
}

#[tokio::test]
async fn what_the_owner_wrote_last_is_told_and_kept() {
    use crate::api::schema::PromptLogAuthor;
    let mut herdr = Herdr::with_agents(1);
    let id = herdr.id(0);
    let write = |herdr: &mut Herdr, at: u64, author: PromptLogAuthor| {
        herdr.app.state.prompt_log.record_chat_prompt(
            at,
            "w1:p1".into(),
            id.clone(),
            None,
            None,
            author,
            None,
            "hello",
            false,
        );
        herdr.changed();
    };
    write(&mut herdr, 50, PromptLogAuthor::Owner);
    assert_eq!(herdr.listed().owner_ms, 50);
    write(&mut herdr, 90, PromptLogAuthor::Guest);
    assert!(herdr.lists().is_empty());

    // The log forgets old prompts; the agent's mailbox does not.
    herdr.app.state.prompt_log = Default::default();
    herdr.changed();
    assert!(herdr.lists().is_empty());
}

fn ready(screen: &str, change: impl FnOnce(&mut TerminalState)) -> bool {
    let mut herdr = Herdr::with_agents(1);
    herdr.runs_omp(0, screen);
    let id = herdr.id(0);
    change(herdr.terminal(&id));
    let pane = herdr.app.state.workspaces[0].tabs[0].root_pane;
    let target = herdr.app.public_pane_id(0, pane);
    let agent = herdr.api("agent.get", json!({"target": target}))["agent"].clone();
    agent["mailbox"]["ready"].as_bool().unwrap()
}

fn omp_reports(state: AgentState, seq: u64) -> impl FnOnce(&mut TerminalState) {
    move |terminal| {
        terminal.set_hook_authority_with_session_ref(
            "herdr:omp".into(),
            "omp".into(),
            state,
            None,
            crate::agent_resume::AgentSessionRef::id("sess-omp"),
            Some(seq),
        );
    }
}

#[tokio::test]
async fn an_agent_is_ready_only_as_an_idle_omp_at_its_normal_input_line() {
    assert!(ready(OMP_INPUT, |_| {}));

    let working = omp_reports(AgentState::Working, 2);
    assert!(!ready(OMP_INPUT, working), "working");
    let approval = omp_reports(AgentState::Blocked, 2);
    assert!(!ready(OMP_INPUT, approval), "approval");
    let question = |terminal: &mut TerminalState| terminal.input_pending = true;
    assert!(!ready(OMP_INPUT, question), "question");
    let no_add_on = |terminal: &mut TerminalState| terminal.hook_authority = None;
    assert!(!ready(OMP_INPUT, no_add_on), "no add-on");
    let claude = |terminal: &mut TerminalState| {
        terminal.hook_authority = None;
        terminal.set_detected_state(Some(Agent::Claude), AgentState::Idle);
    };
    assert!(!ready(OMP_INPUT, claude), "another program");

    for (what, screen) in [
        ("empty", ""),
        ("menu", " π > opus ──╮\n ╰─ /mo\n  /model  Pick a model"),
        ("window", " │  π > opus  esc close │\n ╰──────────╯"),
        ("shell mode", " 💻 > ~/work ──╮\n ╰─ ! ls"),
        ("another shape", " π > opus\n > "),
    ] {
        assert!(!ready(screen, |_| {}), "{what}");
    }
}

#[tokio::test]
async fn without_agent_messages_the_api_names_no_mailbox() {
    let mut herdr = Herdr::with_agents(1);
    herdr.app.agent_messages.enabled = false;
    let all = herdr.api("agent.list", json!({}));
    assert!(all["agents"][0].get("mailbox").is_none());
    herdr.changed();
    assert!(herdr.lists().is_empty());
}

#[tokio::test]
async fn an_omp_that_started_before_the_add_on_reads_it_once_while_it_waits() {
    use crate::events::AppEvent::{OmpAddOnInstalled, OmpReloadEnded};
    let mut herdr = Herdr::with_agents(6);
    let ended = |herdr: &mut Herdr, terminal_id: String, try_again: bool| {
        herdr.app.handle_internal_event(OmpReloadEnded {
            terminal_id,
            try_again,
        });
    };
    for index in 0..4 {
        herdr.runs_omp(index, OMP_INPUT);
    }
    herdr.runs_omp(3, " a question\n > yes");
    herdr.omp_says(1, AgentState::Working, 2);
    let ids: Vec<String> = (0..6).map(|index| herdr.id(index)).collect();
    let soon = || Instant::now() + Duration::from_secs(1);
    assert_eq!(herdr.reloads(soon()), None, "the add-on was there before");

    // One at a time. The one that works, the one that asks and the one that is
    // no omp are left alone.
    herdr.app.handle_internal_event(OmpAddOnInstalled);
    assert_eq!(herdr.reloads(soon()).as_ref(), Some(&ids[0]));
    assert_eq!(herdr.reloads(soon()), None);
    ended(&mut herdr, ids[0].clone(), false);
    assert_eq!(herdr.reloads(soon()).as_ref(), Some(&ids[2]));
    ended(&mut herdr, ids[2].clone(), true);
    assert_eq!(herdr.reloads(Instant::now()), None);

    // One that could not take it, as it holds a draft, gets it later.
    let later = Instant::now() + Duration::from_secs(10);
    assert_eq!(herdr.reloads(later).as_ref(), Some(&ids[2]));
    ended(&mut herdr, ids[2].clone(), false);

    // The busy one gets it once it is done.
    herdr.omp_says(1, AgentState::Idle, 3);
    assert_eq!(herdr.reloads(soon()).as_ref(), Some(&ids[1]));
    ended(&mut herdr, ids[1].clone(), false);

    // One that was just starting has no add-on either.
    herdr.detects(4, Agent::Omp, AgentState::Idle);
    herdr.runs_omp(4, OMP_INPUT);
    herdr.terminal(&ids[4]).agent_incarnation += 1;
    assert_eq!(herdr.reloads(soon()).as_ref(), Some(&ids[4]));
    ended(&mut herdr, ids[4].clone(), false);

    // Another run has read the add-on when it started.
    herdr.app.agent_messages.late_omps.end_start_time();
    herdr.runs_omp(3, OMP_INPUT);
    herdr.terminal(&ids[3]).agent_incarnation += 1;
    assert_eq!(
        herdr.reloads(Instant::now() + Duration::from_secs(600)),
        None
    );
    assert_eq!(herdr.app.agent_messages.late_omps.deadline(), None);
}

#[tokio::test]
async fn a_late_omp_is_remembered_while_messages_are_off() {
    let mut herdr = Herdr::with_agents(1);
    herdr.runs_omp(0, OMP_INPUT);
    herdr.omp_says(0, AgentState::Working, 2);
    herdr
        .app
        .handle_internal_event(crate::events::AppEvent::OmpAddOnInstalled);

    herdr.app.agent_messages.enabled = false;
    herdr.omp_says(0, AgentState::Idle, 3);
    let soon = || Instant::now() + Duration::from_secs(1);
    assert_eq!(herdr.reloads(soon()), None);
    assert_eq!(herdr.app.agent_messages.deadline(), None);

    herdr.app.agent_messages.enabled = true;
    assert_eq!(herdr.reloads(soon()), Some(herdr.id(0)));
}

#[tokio::test]
async fn both_settings_reach_the_worker_in_one_order() {
    let mut herdr = Herdr::with_agents(1);
    let config = crate::config::AgentMessagesConfig {
        enabled: false,
        manage_gitmoot: false,
    };
    herdr.app.agent_messages.configure(&config);
    herdr.app.sync_agent_messages(Instant::now());
    let orders: Vec<Order> = herdr.orders.try_iter().collect();
    assert!(
        matches!(
            orders[..],
            [Order::Configure {
                enabled: false,
                manage: false
            }]
        ),
        "{} orders",
        orders.len()
    );
}
