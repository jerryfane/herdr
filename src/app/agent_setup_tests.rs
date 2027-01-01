//! omp's first-run setup and sign-in screens (#1320), captured from omp
//! 19.8.14 without an account: the agent is blocked while one shows, and a chat
//! message writes nothing into it.

use super::{App, Mode};
use crate::api::schema::{AgentSetupRequired, AgentStatus, EventData};
use crate::detect::manifest::{detect_input_with_osc, explain, DetectionInput};
use crate::detect::{Agent, AgentState, InputPrompt, SetupReason};
use crate::events::AppEvent;
use crate::terminal::TerminalId;

macro_rules! screen {
    ($name:literal) => {
        (
            $name,
            include_str!(concat!("../../tests/fixtures/omp-setup/", $name, ".txt")),
        )
    };
}

const SIGN_IN: &[(&str, &str)] = &[
    screen!("step1-providers"),
    screen!("w30"),
    screen!("ascii-step1"),
    screen!("login-picker"),
    screen!("chat-p1"),
    screen!("w30-chat-picker"),
    screen!("ascii-chat-picker"),
    screen!("chat-openai-browser"),
    screen!("chat-openai-device"),
    screen!("chat-anthropic"),
    screen!("chat-gemini-key"),
    screen!("w30-chat-login"),
    screen!("cli-pick"),
    screen!("cli-anthropic"),
    screen!("cli-codex-device"),
];

const SETUP: &[(&str, &str)] = &[
    screen!("narrow-splash"),
    screen!("step2"),
    screen!("step3"),
    screen!("step4"),
    screen!("step5"),
    screen!("step6"),
    screen!("w30tiny"),
];

/// Chats: after the setup, after a cancelled sign-in, and ones whose transcript
/// or unsent draft quotes the screens above, in several input line shapes.
const CHAT: &[(&str, &str)] = &[
    screen!("after-setup"),
    screen!("outro-1"),
    screen!("chat-back0"),
    screen!("neg-picker"),
    screen!("neg-login"),
    screen!("neg-cli"),
    screen!("neg-setup"),
    screen!("neg-splash"),
    screen!("neg-draft"),
    screen!("neg-shape-box"),
    screen!("neg-shape-claude"),
    screen!("neg-shape-borderless"),
    screen!("neg-shape-rail"),
];

fn prompt_on(screen: &str) -> Option<InputPrompt> {
    detect_input_with_osc(
        Agent::Omp,
        DetectionInput {
            screen,
            osc_title: "",
            osc_progress: "",
        },
    )
}

#[test]
fn omp_setup_and_sign_in_screens_block_and_name_the_step() {
    for (screens, reason) in [(SIGN_IN, SetupReason::SignIn), (SETUP, SetupReason::Setup)] {
        for (name, screen) in screens {
            let prompt = prompt_on(screen);
            assert_eq!(
                prompt.and_then(|prompt| prompt.setup_required),
                Some(reason),
                "{name}"
            );
            assert_eq!(
                explain(Agent::Omp, screen).state,
                AgentState::Blocked,
                "{name}"
            );
        }
    }
}

#[test]
fn omp_chats_that_quote_a_sign_in_screen_stay_idle() {
    for (name, screen) in CHAT {
        assert_eq!(prompt_on(screen), None, "{name}");
        assert_eq!(
            explain(Agent::Omp, screen).state,
            AgentState::Idle,
            "{name}"
        );
    }
}

/// An app whose only pane runs an idle omp; with `integration` its state comes
/// from omp's own reports.
fn app_with_omp(integration: bool) -> (App, TerminalId, tokio::sync::mpsc::Receiver<bytes::Bytes>) {
    let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut app = App::new(
        &crate::config::Config::default(),
        crate::app::AppPolicy::TEST,
        None,
        api_rx,
        crate::api::EventHub::default(),
    );
    app.state.workspaces = vec![crate::workspace::Workspace::test_new("agent")];
    app.state.ensure_test_terminals();
    app.state.active = Some(0);
    app.state.mode = Mode::Terminal;
    let pane_id = app.state.workspaces[0].tabs[0].root_pane;
    let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
        .attached_terminal_id
        .clone();
    let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
    terminal.set_agent_name("helper".into());
    terminal.set_detected_state(Some(Agent::Omp), AgentState::Idle);
    if integration {
        // omp's state counts only once omp has named its session.
        let session_ref = crate::agent_resume::AgentSessionRef::id("sess-omp").unwrap();
        terminal.persisted_agent_session = Some(crate::agent_resume::PersistedAgentSession {
            source: "herdr:omp".into(),
            agent: "omp".into(),
            session_ref: session_ref.clone(),
        });
        terminal.report_hook_state(
            "herdr:omp".into(),
            "omp".into(),
            AgentState::Idle,
            None,
            None,
            None,
            None,
            None,
            Some(session_ref),
            Some(1),
            std::time::Instant::now(),
        );
        assert!(terminal.full_lifecycle_hook_authority_active());
    }
    let (runtime, rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
    app.state.insert_test_runtime(pane_id, runtime);
    (app, terminal_id, rx)
}

fn show(app: &mut App, screen: &str) {
    let pane_id = app.state.workspaces[0].tabs[0].root_pane;
    app.handle_internal_event(AppEvent::InputStateChanged {
        pane_id,
        runtime_epoch: None,
        prompt: prompt_on(screen),
    });
}

fn send_message(app: &mut App) -> serde_json::Value {
    let (respond_to, response) = std::sync::mpsc::channel();
    let request = serde_json::from_value(serde_json::json!({
        "id": "req",
        "method": "agent.prompt",
        "params": {"target": "helper", "text": "hello"},
    }))
    .unwrap();
    assert!(app.handle_deferred_agent_api_request(request, respond_to));
    let response = response
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    serde_json::from_str(&response).unwrap()
}

fn report(app: &mut App, seq: u64, state: &str, setup: Option<&str>) {
    let pane = app
        .public_pane_id(0, app.state.workspaces[0].tabs[0].root_pane)
        .unwrap();
    let mut params = serde_json::json!({
        "pane_id": pane, "source": "herdr:omp", "agent": "omp", "state": state, "seq": seq,
        "agent_session_id": "sess-omp",
    });
    if let Some(reason) = setup {
        params["setup_required"] = serde_json::json!({"reason": reason});
    }
    let request = serde_json::from_value(
        serde_json::json!({"id": "req", "method": "pane.report_agent", "params": params}),
    )
    .unwrap();
    let response = app.handle_api_request(request);
    assert!(!response.contains("error"), "{response}");
}

/// A login can go at any time, with omp's normal chat on the screen: then only
/// its integration knows.
#[tokio::test]
async fn a_login_lost_later_holds_messages_until_it_is_back() {
    let (mut app, terminal_id, mut rx) = app_with_omp(true);
    let pane_id = app.state.workspaces[0].tabs[0].root_pane;
    show(&mut app, CHAT[0].1);

    report(&mut app, 2, "blocked", Some("sign_in"));
    let agent = app.agent_info(0, pane_id).unwrap();
    assert_eq!(agent.agent_status, AgentStatus::Blocked);
    assert_eq!(
        agent.setup_required,
        Some(AgentSetupRequired {
            reason: SetupReason::SignIn
        })
    );
    assert_eq!(send_message(&mut app)["error"]["code"], "agent_blocked");
    assert!(rx.try_recv().is_err());

    report(&mut app, 3, "idle", None);
    let agent = app.agent_info(0, pane_id).unwrap();
    assert_eq!(
        (agent.agent_status, agent.setup_required),
        (AgentStatus::Idle, None)
    );
    assert_eq!(app.state.terminals[&terminal_id].turn, 0);
    assert!(send_message(&mut app).get("error").is_none());
    assert_eq!(rx.try_recv().unwrap(), bytes::Bytes::from_static(b"hello"));
}

/// omp's report and its sign-in screen can overlap in any order; the screen
/// counts for as long as it shows.
#[tokio::test]
async fn a_sign_in_screen_outlasts_the_report_it_came_under() {
    let (mut app, _terminal_id, mut rx) = app_with_omp(true);
    let pane_id = app.state.workspaces[0].tabs[0].root_pane;
    let sign_in = Some(AgentSetupRequired {
        reason: SetupReason::SignIn,
    });
    report(&mut app, 2, "blocked", Some("sign_in"));
    let before = app.event_hub.current_sequence();
    show(&mut app, screen!("login-picker").1);
    assert!(
        app.event_hub.events_after(before).iter().any(|(_, event)| {
            matches!(
                event.data,
                EventData::PaneAgentStatusChanged {
                    input_pending: true,
                    ..
                }
            )
        }),
        "the input the screen waits for is announced"
    );

    report(&mut app, 3, "idle", None);
    let agent = app.agent_info(0, pane_id).unwrap();
    assert_eq!(
        (agent.agent_status, agent.setup_required),
        (AgentStatus::Blocked, sign_in)
    );
    assert_eq!(send_message(&mut app)["error"]["code"], "agent_blocked");
    assert!(rx.try_recv().is_err());

    show(&mut app, CHAT[0].1);
    let agent = app.agent_info(0, pane_id).unwrap();
    assert_eq!(
        (agent.agent_status, agent.setup_required),
        (AgentStatus::Idle, None)
    );
}

#[tokio::test]
async fn a_run_that_ends_under_a_sign_in_screen_is_a_finished_turn() {
    let picker = screen!("login-picker").1;
    let (mut app, terminal_id, _rx) = app_with_omp(true);

    report(&mut app, 2, "working", None);
    show(&mut app, picker);
    report(&mut app, 3, "idle", None);
    show(&mut app, CHAT[0].1);
    assert_eq!(app.state.terminals[&terminal_id].turn, 1);

    // A run can also start under the screen.
    show(&mut app, picker);
    report(&mut app, 4, "working", None);
    report(&mut app, 5, "idle", None);
    show(&mut app, CHAT[0].1);
    assert_eq!(app.state.terminals[&terminal_id].turn, 2);

    show(&mut app, picker);
    show(&mut app, CHAT[0].1);
    assert_eq!(app.state.terminals[&terminal_id].turn, 2);
}

/// Without the integration the detector first reports the screen's prompt, then
/// its state.
#[tokio::test]
async fn a_detected_sign_in_screen_ends_only_the_turn_it_covered() {
    let (mut app, terminal_id, _rx) = app_with_omp(false);
    let pane_id = app.state.workspaces[0].tabs[0].root_pane;
    let detect = |app: &mut App, state| {
        app.handle_internal_event(AppEvent::StateChanged {
            pane_id,
            runtime_epoch: None,
            agent: Some(Agent::Omp),
            state,
            visible_blocker: state == AgentState::Blocked,
            visible_working: state == AgentState::Working,
            process_exited: false,
            observed_at: std::time::Instant::now(),
        });
    };
    for (run, turns) in [(false, 0), (true, 1)] {
        if run {
            detect(&mut app, AgentState::Working);
        }
        show(&mut app, screen!("login-picker").1);
        detect(&mut app, AgentState::Blocked);
        show(&mut app, CHAT[0].1);
        detect(&mut app, AgentState::Idle);
        assert_eq!(app.state.terminals[&terminal_id].turn, turns, "run: {run}");
    }
}

#[tokio::test]
async fn a_message_is_refused_unwritten_until_the_sign_in_is_gone() {
    for integration in [false, true] {
        let (mut app, terminal_id, mut rx) = app_with_omp(integration);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let before = app.event_hub.current_sequence();

        show(&mut app, SIGN_IN[0].1);
        let agent = app.agent_info(0, pane_id).unwrap();
        assert_eq!(agent.agent_status, AgentStatus::Blocked);
        assert_eq!(
            serde_json::to_value(&agent).unwrap()["setup_required"],
            serde_json::json!({"reason": "sign_in"})
        );
        let refused = send_message(&mut app);
        assert_eq!(refused["error"]["code"], "agent_blocked");
        assert!(rx.try_recv().is_err(), "nothing reaches the setup screen");

        // The next step of the setup keeps the status but names another reason.
        show(&mut app, SETUP[1].1);
        show(&mut app, CHAT[0].1);
        let reasons: Vec<_> = app
            .event_hub
            .events_after(before)
            .into_iter()
            .filter_map(|(_, event)| match event.data {
                EventData::PaneAgentStatusChanged {
                    agent_status,
                    setup_required,
                    ..
                } => Some((agent_status, setup_required)),
                _ => None,
            })
            .collect();
        let needs = |reason| Some(AgentSetupRequired { reason });
        assert_eq!(
            reasons,
            [
                (AgentStatus::Blocked, needs(SetupReason::SignIn)),
                (AgentStatus::Blocked, needs(SetupReason::Setup)),
                (AgentStatus::Idle, None),
            ],
            "the end of the setup is not a finished turn"
        );
        assert_eq!(app.state.terminals[&terminal_id].turn, 0);
        let agent = serde_json::to_value(app.agent_info(0, pane_id).unwrap()).unwrap();
        assert!(agent.get("setup_required").is_none());

        let sent = send_message(&mut app);
        assert!(sent.get("error").is_none(), "{sent}");
        assert_eq!(rx.try_recv().unwrap(), bytes::Bytes::from_static(b"hello"));
    }
}
