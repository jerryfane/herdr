//! An omp agent's background work as `agent.list` and
//! `agent.background_work_changed` report it.

use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::background_work::{
    count_item, BackgroundWorkResult, BackgroundWorkSession, BackgroundWorkTarget,
    BackgroundWorker, Counted, ProbeItem, UnknownWork,
};
use crate::agent_transcript::background_work::BackgroundWorkProbe;
use crate::agent_transcript::tests::{call, spawn_details, text, Fixture};
use crate::api::schema::{
    AgentBackgroundWork, AgentListParams, EventData, EventKind, Method, PaneTarget, Request,
};
use crate::app::{App, Mode};
use crate::config::Config;
use crate::detect::{Agent, AgentState};
use crate::events::AppEvent;
use crate::terminal::TerminalId;
use crate::workspace::Workspace;

/// The worker's count of `work` for `terminal_id`'s omp session at `path`.
fn refreshed(
    terminal_id: &TerminalId,
    path: &std::path::Path,
    work: Option<AgentBackgroundWork>,
) -> AppEvent {
    AppEvent::AgentBackgroundWorkRefreshed {
        results: vec![BackgroundWorkResult {
            terminal_id: terminal_id.clone(),
            session: BackgroundWorkSession {
                target: BackgroundWorkTarget::Omp {
                    path: path.to_path_buf(),
                },
                accepted: None,
            },
            counted: Counted {
                conversation: None,
                work,
                unresolved: AgentBackgroundWork::default(),
            },
        }],
    }
}

/// `terminal_id`'s agent now runs the omp session at `path`.
fn switch_session(app: &mut App, terminal_id: &TerminalId, path: &std::path::Path) {
    app.state
        .terminals
        .get_mut(terminal_id)
        .expect("terminal")
        .set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
            source: "herdr:omp".into(),
            agent: "omp".into(),
            session_ref: crate::agent_resume::AgentSessionRef::path(path.display().to_string())
                .expect("absolute session path"),
        });
}

const ONE_SUBAGENT: AgentBackgroundWork = AgentBackgroundWork {
    subagents: 1,
    reviews: 0,
    ci_checks: 0,
};

/// An app whose only pane runs an omp agent on `session`.
fn app_with_omp_agent(session: &std::path::Path) -> (App, TerminalId) {
    app_with_omp_agent_configured(session, &Config::default())
}

/// [`app_with_omp_agent`] started with `config`.
fn app_with_omp_agent_configured(session: &std::path::Path, config: &Config) -> (App, TerminalId) {
    let (mut app, terminal_id) = app_with_agent_configured(Agent::Omp, config);
    app.state
        .terminals
        .get_mut(&terminal_id)
        .expect("test terminal")
        .set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
            source: "herdr:omp".into(),
            agent: "omp".into(),
            session_ref: crate::agent_resume::AgentSessionRef::path(session.display().to_string())
                .expect("absolute session path"),
        });
    (app, terminal_id)
}

/// An app whose only pane runs an idle `agent` that reported no session.
fn app_with_agent(agent: Agent) -> (App, TerminalId) {
    app_with_agent_configured(agent, &Config::default())
}

/// [`app_with_agent`] started with `config`.
fn app_with_agent_configured(agent: Agent, config: &Config) -> (App, TerminalId) {
    let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut app = App::new(
        config,
        crate::app::AppPolicy::TEST,
        None,
        api_rx,
        crate::api::EventHub::default(),
    );
    app.state.workspaces = vec![Workspace::test_new("agent")];
    app.state.ensure_test_terminals();
    app.state.active = Some(0);
    app.state.selected = 0;
    app.state.mode = Mode::Terminal;
    let pane_id = app.state.workspaces[0].tabs[0].root_pane;
    let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
        .attached_terminal_id
        .clone();
    let terminal = app
        .state
        .terminals
        .get_mut(&terminal_id)
        .expect("test terminal");
    terminal.set_agent_name("worker".into());
    terminal.set_detected_state(Some(agent), AgentState::Idle);
    (app, terminal_id)
}

/// A session whose agent idles while a background subagent still runs.
fn session_with_a_running_subagent(tag: &str) -> Fixture {
    let mut session = Fixture::new(tag);
    session.user("Review the head");
    session.assistant(
        vec![call(
            "t1",
            "task",
            None,
            json!({"tasks": [{"name": "AppReview", "agent": "reviewer", "task": "Review"}]}),
        )],
        "toolUse",
    );
    session.result(
        "t1",
        "task",
        false,
        spawn_details(&[("AppReview", "Review", None)]),
    );
    session.assistant(vec![text("The review is running.")], "stop");
    session
}

fn listed_agent(app: &mut App) -> Value {
    let list: Value = serde_json::from_str(&app.handle_api_request(Request {
        id: "list".into(),
        method: Method::AgentList(AgentListParams { local_only: true }),
    }))
    .expect("agent.list response");
    list["result"]["agents"][0].clone()
}

fn background_work_events(app: &App) -> Vec<Value> {
    app.event_hub
        .events_after(0)
        .into_iter()
        .filter(|(_, envelope)| envelope.event == EventKind::AgentBackgroundWorkChanged)
        .map(|(_, envelope)| {
            assert!(matches!(
                envelope.data,
                EventData::AgentBackgroundWorkChanged { .. }
            ));
            serde_json::to_value(&envelope.data).expect("event data")
        })
        .collect()
}

#[test]
fn agent_list_reports_the_stored_background_work_without_counting_the_session() {
    let session = session_with_a_running_subagent("bgwork-list");
    let (mut app, terminal_id) = app_with_omp_agent(&session.path);

    // Nothing stored yet: the field is absent although the session runs a
    // subagent, because listing never reads the session.
    let agent = listed_agent(&mut app);
    assert_eq!(agent["agent"], "omp");
    assert!(
        agent.get("background_work").is_none(),
        "unknown background work is omitted: {agent}"
    );

    let stored = AgentBackgroundWork {
        subagents: 0,
        reviews: 2,
        ci_checks: 1,
    };
    app.handle_internal_event(refreshed(&terminal_id, &session.path, Some(stored)));
    assert_eq!(
        listed_agent(&mut app)["background_work"],
        json!({"subagents": 0, "reviews": 2, "ci_checks": 1})
    );
}

#[test]
fn an_agent_with_background_work_running_refuses_to_hibernate() {
    let session = session_with_a_running_subagent("bgwork-hibernate");
    let (mut app, terminal_id) = app_with_omp_agent(&session.path);
    let pane_id = listed_agent(&mut app)["pane_id"]
        .as_str()
        .expect("pane id")
        .to_string();
    app.handle_internal_event(refreshed(
        &terminal_id,
        &session.path,
        Some(AgentBackgroundWork {
            subagents: 1,
            reviews: 2,
            ci_checks: 0,
        }),
    ));

    let response: Value = serde_json::from_str(&app.handle_api_request(Request {
        id: "hibernate".into(),
        method: Method::PaneHibernate(PaneTarget { pane_id }),
    }))
    .expect("pane.hibernate response");

    assert_eq!(response["error"]["code"], "hibernate_refused", "{response}");
    let message = response["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("background work running (1 subagents, 2 reviews, 0 CI checks)"),
        "{message}"
    );
    assert!(app.state.terminals[&terminal_id].hibernation.is_none());
}

#[test]
fn an_agent_running_background_jobs_refuses_to_hibernate() {
    let session = session_with_a_running_subagent("bgjobs-hibernate");
    let (mut app, terminal_id) = app_with_omp_agent(&session.path);
    let pane_id = listed_agent(&mut app)["pane_id"]
        .as_str()
        .expect("pane id")
        .to_string();
    // Its transcript-derived work is counted clear: only the jobs remain.
    app.handle_internal_event(refreshed(
        &terminal_id,
        &session.path,
        Some(AgentBackgroundWork::default()),
    ));
    let report_idle = |app: &mut App, seq: u64, background_jobs: Option<u32>| {
        let response: Value = serde_json::from_str(&app.handle_api_request(Request {
            id: "report".into(),
            method: Method::PaneReportAgent(crate::api::schema::PaneReportAgentParams {
                pane_id: pane_id.clone(),
                source: "herdr:omp".into(),
                agent: "omp".into(),
                state: crate::api::schema::PaneAgentState::Idle,
                message: None,
                seq: Some(seq),
                agent_session_id: None,
                agent_session_path: Some(session.path.display().to_string()),
                agent_session_cursor: None,
                agent_process_pid: None,
                resume_argv: None,
                background_jobs,
                compacting: None,
                stop_reason: None,
                provider_wait: None,
                setup_required: None,
                provider_reset_unix_ms: None,
                heartbeat: false,
            }),
        }))
        .expect("pane.report_agent response");
        assert!(response.get("error").is_none(), "{response}");
    };
    let hibernate = |app: &mut App| -> Value {
        serde_json::from_str(&app.handle_api_request(Request {
            id: "hibernate".into(),
            method: Method::PaneHibernate(PaneTarget {
                pane_id: pane_id.clone(),
            }),
        }))
        .expect("pane.hibernate response")
    };

    report_idle(&mut app, 10, Some(1));
    let response = hibernate(&mut app);
    assert_eq!(response["error"]["code"], "hibernate_refused", "{response}");
    let message = response["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("running 1 background job(s)"), "{message}");
    assert!(app.state.terminals[&terminal_id].hibernation.is_none());

    // An agent that does not count its jobs is the operator's call.
    report_idle(&mut app, 11, None);
    let response = hibernate(&mut app);
    let message = response["error"]["message"].as_str().unwrap_or_default();
    assert!(!message.contains("background job"), "{response}");
}

#[test]
fn hibernating_an_agent_nobody_followed_waits_for_its_count() {
    let session = session_with_a_running_subagent("bgwork-hibernate-unfollowed");
    let (mut app, terminal_id) = app_with_omp_agent(&session.path);
    // A real worker could answer before or after the counts given here.
    let (worker, _queue, _alive) = BackgroundWorker::by_hand();
    app.background_work.worker = Some(worker);
    let pane_id = listed_agent(&mut app)["pane_id"]
        .as_str()
        .expect("pane id")
        .to_string();
    // Default config, and the client stopped following: no count is kept.
    app.sync_background_work(Instant::now() + Duration::from_secs(3600));
    assert!(!app.background_work.has_count(&terminal_id));
    let hibernate = |app: &mut App| -> Value {
        serde_json::from_str(&app.handle_api_request(Request {
            id: "hibernate".into(),
            method: Method::PaneHibernate(PaneTarget {
                pane_id: pane_id.clone(),
            }),
        }))
        .expect("pane.hibernate response")
    };

    let unknown = hibernate(&mut app);
    assert_eq!(unknown["error"]["code"], "hibernate_refused", "{unknown}");
    assert!(
        unknown["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("being counted"),
        "{unknown}"
    );
    assert!(app.state.terminals[&terminal_id].hibernation.is_none());

    // The refusal started a count; while it runs the answer is the same.
    app.sync_background_work(Instant::now());
    assert!(hibernate(&mut app)["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .contains("being counted"));

    app.handle_internal_event(refreshed(&terminal_id, &session.path, Some(ONE_SUBAGENT)));
    let running = hibernate(&mut app);
    assert!(
        running["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("background work running (1 subagents"),
        "{running}"
    );
    assert!(app.state.terminals[&terminal_id].hibernation.is_none());
}

#[tokio::test]
async fn the_idle_sweep_hibernates_an_agent_only_once_its_work_is_counted_clear() {
    let session = session_with_a_running_subagent("bgwork-sweep-hibernate");
    let mut config = Config::default();
    config.hibernate.idle_minutes = 30;
    let (mut app, terminal_id) = app_with_omp_agent_configured(&session.path, &config);
    // The agent itself runs no in-process jobs.
    app.state
        .terminals
        .get_mut(&terminal_id)
        .expect("test terminal")
        .reported_background_jobs = Some(0);
    let (runtime, _input) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
    app.terminal_runtimes.insert(terminal_id.clone(), runtime);
    // Idle and untouched long past `idle_minutes`; the first sweep starts the
    // input-quiet window.
    let start = Instant::now();
    let quiet = start + Duration::from_secs(31 * 60);
    let now_unix_ms = crate::app::actions::current_unix_ms() + 2 * 60 * 60 * 1000;
    assert!(app
        .hibernate_sweep_candidates(start, now_unix_ms)
        .is_empty());
    assert!(!app.background_work.has_count(&terminal_id));

    assert!(
        app.hibernate_sweep_candidates(quiet, now_unix_ms)
            .is_empty(),
        "an agent whose background work is not counted yet must not be hibernated"
    );

    app.handle_internal_event(refreshed(
        &terminal_id,
        &session.path,
        Some(AgentBackgroundWork::default()),
    ));
    assert_eq!(
        app.hibernate_sweep_candidates(quiet + Duration::from_secs(60), now_unix_ms),
        vec![terminal_id.clone()],
        "an agent counted with no background work is hibernated"
    );
    crate::app::api::test_support::shutdown_test_runtimes(&mut app);
}

#[test]
fn an_agent_whose_work_cannot_be_counted_may_still_hibernate() {
    let session = session_with_a_running_subagent("bgwork-hibernate-uncountable");
    let (mut app, terminal_id) = app_with_omp_agent(&session.path);
    // A real worker counts the subagent, and could answer after the count given here.
    let (worker, _queue, _alive) = BackgroundWorker::by_hand();
    app.background_work.worker = Some(worker);
    let pane_id = listed_agent(&mut app)["pane_id"]
        .as_str()
        .expect("pane id")
        .to_string();
    app.sync_background_work(Instant::now());
    app.handle_internal_event(refreshed(&terminal_id, &session.path, None));

    let response: Value = serde_json::from_str(&app.handle_api_request(Request {
        id: "hibernate".into(),
        method: Method::PaneHibernate(PaneTarget { pane_id }),
    }))
    .expect("pane.hibernate response");

    let message = response["error"]["message"].as_str().unwrap_or_default();
    assert!(
        !message.contains("being counted") && !message.contains("background work"),
        "a probe that found nothing to count does not block: {response}"
    );
}

#[test]
fn enabled_hibernation_keeps_every_agents_count_without_a_client() {
    let session = session_with_a_running_subagent("bgwork-hibernate-follow");
    let mut config = Config::default();
    config.hibernate.idle_minutes = 30;
    let (mut app, terminal_id) = app_with_omp_agent_configured(&session.path, &config);
    let now = Instant::now();
    app.sync_background_work(now);
    // The worker's own answer is never delivered here: this stands in for it.
    app.handle_internal_event(refreshed(&terminal_id, &session.path, Some(ONE_SUBAGENT)));
    app.sync_background_work(now + Duration::from_secs(10));
    assert!(
        app.background_work.has_count(&terminal_id),
        "no client listed or subscribed, yet hibernation needs the count"
    );

    config.hibernate.idle_minutes = 0;
    app.set_hibernation_follows_background_work(config.hibernate.enabled(), now);
    app.sync_background_work(now + Duration::from_secs(20));
    assert!(!app.background_work.has_count(&terminal_id));
}

#[test]
fn a_refresh_announces_background_work_only_when_it_changes() {
    let session = session_with_a_running_subagent("bgwork-event");
    let (mut app, terminal_id) = app_with_omp_agent(&session.path);
    let pane_id = listed_agent(&mut app)["pane_id"].clone();
    let refreshed = |work| refreshed(&terminal_id, &session.path, work);
    let one = ONE_SUBAGENT;

    app.handle_internal_event(refreshed(Some(one)));
    app.handle_internal_event(refreshed(Some(one)));
    assert_eq!(
        background_work_events(&app),
        vec![json!({
            "type": "agent_background_work_changed",
            "pane_id": pane_id,
            "background_work": {"subagents": 1, "reviews": 0, "ci_checks": 0},
        })],
        "an unchanged refresh is not announced"
    );
    assert_eq!(
        listed_agent(&mut app)["background_work"],
        json!({"subagents": 1, "reviews": 0, "ci_checks": 0})
    );

    app.handle_internal_event(refreshed(Some(AgentBackgroundWork::default())));
    app.handle_internal_event(refreshed(None));
    app.handle_internal_event(refreshed(None));
    let events = background_work_events(&app);
    assert_eq!(events.len(), 3, "{events:?}");
    assert_eq!(
        events[1]["background_work"],
        json!({"subagents": 0, "reviews": 0, "ci_checks": 0})
    );
    assert_eq!(events[2]["background_work"], Value::Null);
    assert!(listed_agent(&mut app).get("background_work").is_none());
}

#[test]
fn a_session_switch_forgets_the_old_sessions_count() {
    let old = session_with_a_running_subagent("bgwork-switch-old");
    let new = session_with_a_running_subagent("bgwork-switch-new");
    let (mut app, terminal_id) = app_with_omp_agent(&old.path);
    let _ = listed_agent(&mut app);
    let now = Instant::now();
    app.sync_background_work(now);
    // The worker's own answer is never delivered here: this stands in for it.
    app.handle_internal_event(refreshed(&terminal_id, &old.path, Some(ONE_SUBAGENT)));
    assert_eq!(background_work_events(&app).len(), 1);

    switch_session(&mut app, &terminal_id, &new.path);
    app.sync_background_work(now + Duration::from_secs(10));

    let events = background_work_events(&app);
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[1]["background_work"], Value::Null);
    assert!(listed_agent(&mut app).get("background_work").is_none());
}

#[test]
fn a_count_of_a_session_the_agent_left_is_dropped() {
    let old = session_with_a_running_subagent("bgwork-stale-old");
    let new = session_with_a_running_subagent("bgwork-stale-new");
    let (mut app, terminal_id) = app_with_omp_agent(&new.path);

    app.handle_internal_event(refreshed(&terminal_id, &old.path, Some(ONE_SUBAGENT)));

    assert!(background_work_events(&app).is_empty());
    assert!(listed_agent(&mut app).get("background_work").is_none());

    app.handle_internal_event(refreshed(&terminal_id, &new.path, Some(ONE_SUBAGENT)));
    assert_eq!(
        listed_agent(&mut app)["background_work"],
        json!({"subagents": 1, "reviews": 0, "ci_checks": 0})
    );
}

#[test]
fn a_count_is_unknown_as_soon_as_the_agent_runs_another_session() {
    let old = session_with_a_running_subagent("bgwork-switch-old");
    let new = Fixture::new("bgwork-switch-new");
    let (mut app, terminal_id) = app_with_omp_agent(&old.path);
    app.handle_internal_event(refreshed(&terminal_id, &old.path, Some(ONE_SUBAGENT)));
    assert_eq!(
        listed_agent(&mut app)["background_work"],
        json!({"subagents": 1, "reviews": 0, "ci_checks": 0})
    );

    // No probe runs (the worker may still be counting the old session): the
    // old count is not reported for the new session.
    switch_session(&mut app, &terminal_id, &new.path);
    assert!(listed_agent(&mut app).get("background_work").is_none());
}

#[test]
fn a_session_switch_is_announced_while_the_worker_still_counts() {
    let old = session_with_a_running_subagent("bgwork-inflight-old");
    let new = Fixture::new("bgwork-inflight-new");
    let (mut app, terminal_id) = app_with_omp_agent(&old.path);
    let _ = listed_agent(&mut app);
    let now = Instant::now();
    app.sync_background_work(now);
    app.handle_internal_event(refreshed(&terminal_id, &old.path, Some(ONE_SUBAGENT)));
    // The next probe hands the old session to the worker again; its answer
    // never arrives here.
    app.sync_background_work(now + Duration::from_secs(10));
    assert_eq!(background_work_events(&app).len(), 1);

    switch_session(&mut app, &terminal_id, &new.path);
    app.sync_background_work(now + Duration::from_secs(11));

    let events = background_work_events(&app);
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[1]["background_work"], Value::Null);
    assert!(listed_agent(&mut app).get("background_work").is_none());
}

/// A fresh directory holding agy's `conversations/`.
fn agy_data_dir(tag: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!(
        "herdr-bgwork-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(root.join("conversations")).expect("conversations dir");
    root
}

/// What the bundled agy PreInvocation hook (herdr-agent-state.sh) sends: a
/// session report without hook authority.
fn report_agy_session(
    app: &mut App,
    public_pane: &str,
    seq: u64,
    conversation: &str,
    path: Option<&std::path::Path>,
) {
    let report: Value = serde_json::from_str(&app.handle_api_request(Request {
        id: format!("herdr:antigravity_cli:{seq}"),
        method: Method::PaneReportAgentSession(crate::api::schema::PaneReportAgentSessionParams {
            pane_id: public_pane.into(),
            source: "herdr:antigravity_cli".into(),
            agent: "agy".into(),
            seq: Some(seq),
            agent_session_id: Some(conversation.into()),
            agent_session_path: path.map(|path| path.display().to_string()),
            agent_session_cursor: None,
            agent_process_pid: None,
            session_start_source: None,
            resume_argv: None,
        }),
    }))
    .expect("pane.report_agent_session response");
    assert!(report.get("error").is_none(), "{report}");
}

/// One probe of the agy agent in workspace `ws_idx`'s root pane as the
/// worker runs it, the real resolver included, its answer delivered as the
/// worker delivers it.
fn probe_agy(
    app: &mut App,
    probe: &mut BackgroundWorkProbe,
    ws_idx: usize,
    terminal_id: &TerminalId,
) {
    let pane_id = app.state.workspaces[ws_idx].tabs[0].root_pane;
    let terminal = app.state.terminals.get(terminal_id).expect("terminal");
    let session = app
        .background_work_session(ws_idx, pane_id, terminal)
        .expect("an agy agent");
    let item = ProbeItem {
        terminal_id: terminal_id.clone(),
        session,
        force: false,
    };
    let counted = count_item(probe, &item);
    app.handle_internal_event(AppEvent::AgentBackgroundWorkRefreshed {
        results: vec![BackgroundWorkResult {
            terminal_id: item.terminal_id,
            session: item.session,
            counted,
        }],
    });
}

/// The agy session of the root pane of `app`'s first workspace as a count
/// sees it now.
fn agy_session(app: &App, terminal_id: &TerminalId) -> BackgroundWorkSession {
    let pane_id = app.state.workspaces[0].tabs[0].root_pane;
    let terminal = app.state.terminals.get(terminal_id).expect("terminal");
    app.background_work_session(0, pane_id, terminal)
        .expect("an agy agent")
}

/// The worker's count of `work`, asked for `session` and taken from the agy
/// conversation `conversation`.
fn agy_refreshed(
    terminal_id: &TerminalId,
    session: &BackgroundWorkSession,
    conversation: &str,
    work: AgentBackgroundWork,
) -> AppEvent {
    AppEvent::AgentBackgroundWorkRefreshed {
        results: vec![BackgroundWorkResult {
            terminal_id: terminal_id.clone(),
            session: session.clone(),
            counted: Counted {
                conversation: Some(conversation.into()),
                work: Some(work),
                unresolved: AgentBackgroundWork::default(),
            },
        }],
    }
}

/// agy switches A -> B in the same process and its hook reports B: A's count
/// is unknown at once, before any probe, and a count of A asked for before
/// the switch cannot bring it back. A count already taken from B stays.
#[test]
fn an_accepted_agy_session_change_invalidates_the_other_conversations_count() {
    let conv_a = "aaaaaaaa-0000-0000-0000-00000000000a";
    let conv_b = "bbbbbbbb-0000-0000-0000-00000000000b";
    let (mut app, terminal_id) = app_with_agent(Agent::Antigravity);
    let pane_id = app.state.workspaces[0].tabs[0].root_pane;
    let public_pane = app.public_pane_id(0, pane_id).expect("public pane id");
    let _ = listed_agent(&mut app);

    report_agy_session(&mut app, &public_pane, 1, conv_a, None);
    let on_a = agy_session(&app, &terminal_id);
    app.handle_internal_event(agy_refreshed(&terminal_id, &on_a, conv_a, ONE_SUBAGENT));
    assert_eq!(
        listed_agent(&mut app)["background_work"],
        json!({"subagents": 1, "reviews": 0, "ci_checks": 0})
    );

    report_agy_session(&mut app, &public_pane, 2, conv_b, None);
    assert!(
        listed_agent(&mut app).get("background_work").is_none(),
        "A's count is not reported once B is accepted"
    );

    // A count of A asked for before the switch answers late.
    app.handle_internal_event(agy_refreshed(&terminal_id, &on_a, conv_a, ONE_SUBAGENT));
    assert!(
        listed_agent(&mut app).get("background_work").is_none(),
        "an older count of A cannot restore it"
    );

    // One asked for before the switch that already found B open counts.
    let two = AgentBackgroundWork {
        subagents: 2,
        reviews: 0,
        ci_checks: 0,
    };
    app.handle_internal_event(agy_refreshed(&terminal_id, &on_a, conv_b, two));
    assert_eq!(
        listed_agent(&mut app)["background_work"],
        json!({"subagents": 2, "reviews": 0, "ci_checks": 0})
    );
}

/// agy switched to B without telling herdr, and its B count is shown; the
/// hook then reports B: the count already is B's, so it stays.
#[test]
fn an_accepted_agy_session_change_keeps_a_count_of_that_conversation() {
    let conv_a = "aaaaaaaa-0000-0000-0000-0000000000a1";
    let conv_b = "bbbbbbbb-0000-0000-0000-0000000000b1";
    let (mut app, terminal_id) = app_with_agent(Agent::Antigravity);
    let pane_id = app.state.workspaces[0].tabs[0].root_pane;
    let public_pane = app.public_pane_id(0, pane_id).expect("public pane id");
    let _ = listed_agent(&mut app);

    report_agy_session(&mut app, &public_pane, 1, conv_a, None);
    let on_a = agy_session(&app, &terminal_id);
    app.handle_internal_event(agy_refreshed(&terminal_id, &on_a, conv_b, ONE_SUBAGENT));
    report_agy_session(&mut app, &public_pane, 2, conv_b, None);

    assert_eq!(
        listed_agent(&mut app)["background_work"],
        json!({"subagents": 1, "reviews": 0, "ci_checks": 0})
    );
}

/// agy switches conversations in the same process: the count follows the
/// one database it has open, never the conversation its hook last reported
/// or herdr remembers, and is unknown while it has two open or none.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_agy_count_follows_only_the_conversation_agy_has_open() {
    let root = agy_data_dir("agy-live");
    let conversations = root.join("conversations");
    let conv_a = "aaaaaaaa-0000-0000-0000-000000000001";
    let conv_b = "bbbbbbbb-0000-0000-0000-000000000002";
    let db_a = conversations.join(format!("{conv_a}.db"));
    let db_b = conversations.join(format!("{conv_b}.db"));
    crate::agent_transcript::agy::write_test_conversation_db(
        &db_a,
        conv_a,
        Some("cccccccc-0000-0000-0000-000000000003"),
    );
    crate::agent_transcript::agy::write_test_conversation_db(&db_b, conv_b, None);

    // The pane runs a real shell standing in for agy: whatever descriptors
    // it holds are what the worker finds.
    let mut config = Config::default();
    config.terminal.default_shell = "/bin/sh".to_string();
    let mut app = App::new(
        &config,
        crate::app::AppPolicy::TEST,
        None,
        tokio::sync::mpsc::unbounded_channel().1,
        crate::api::EventHub::default(),
    );
    let ws_idx = app
        .create_workspace_with_options(root.clone(), true)
        .expect("workspace");
    let pane_id = app.state.workspaces[ws_idx].tabs[0].root_pane;
    let terminal_id = app.state.workspaces[ws_idx]
        .terminal_id(pane_id)
        .expect("pane terminal")
        .clone();
    app.state
        .terminals
        .get_mut(&terminal_id)
        .expect("terminal")
        .set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
    let public_pane = app.public_pane_id(ws_idx, pane_id).expect("public pane id");

    // Runs `command` in the pane's shell and waits until it ran.
    let run = |app: &App, command: &str, step: &str| {
        let marker = root.join(step);
        app.terminal_runtimes
            .get(&terminal_id)
            .expect("pane runtime")
            .try_send_bytes(bytes::Bytes::from(format!(
                "{command} && : > '{}'\n",
                marker.display()
            )))
            .expect("shell input");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !marker.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(marker.exists(), "the shell ran {command}");
    };
    let listed = |app: &mut App| -> Value {
        let list: Value = serde_json::from_str(&app.handle_api_request(Request {
            id: "list".into(),
            method: Method::AgentList(AgentListParams { local_only: true }),
        }))
        .expect("agent.list response");
        list["result"]["agents"]
            .as_array()
            .and_then(|agents| {
                agents
                    .iter()
                    .find(|agent| agent["pane_id"].as_str() == Some(public_pane.as_str()))
            })
            .cloned()
            .expect("the agy pane is listed")
    };
    let mut probe = BackgroundWorkProbe::default();

    // agy opens A and its hook reports A.
    run(&app, &format!("exec 3< '{}'", db_a.display()), "opened-a");
    report_agy_session(&mut app, &public_pane, 1, conv_a, None);
    probe_agy(&mut app, &mut probe, ws_idx, &terminal_id);
    let on_a = listed(&mut app);
    // The same process switches to B; no prompt ran there, so the hook and
    // herdr still name A.
    run(&app, &format!("exec 3< '{}'", db_b.display()), "opened-b");
    probe_agy(&mut app, &mut probe, ws_idx, &terminal_id);
    let on_b = listed(&mut app);
    // A and B both open: herdr cannot tell which one agy shows.
    run(&app, &format!("exec 4< '{}'", db_a.display()), "both");
    probe_agy(&mut app, &mut probe, ws_idx, &terminal_id);
    let both = listed(&mut app);
    // It closes both: only the reported and remembered A is left.
    run(&app, "exec 3<&- 4<&-", "closed");
    probe_agy(&mut app, &mut probe, ws_idx, &terminal_id);
    let closed = listed(&mut app);

    app.shutdown_terminal_runtime(terminal_id.clone());
    let _ = std::fs::remove_dir_all(&root);

    assert_eq!(
        on_a["background_work"],
        json!({"subagents": 1, "reviews": 0, "ci_checks": 0}),
        "{on_a}"
    );
    assert_eq!(on_b["agent_session"]["value"], json!(conv_a), "{on_b}");
    assert_eq!(
        on_b["background_work"],
        json!({"subagents": 0, "reviews": 0, "ci_checks": 0}),
        "B's work, not the reported A's: {on_b}"
    );
    assert!(
        both.get("background_work").is_none(),
        "two open conversations: unknown, not the reported one's: {both}"
    );
    assert!(
        closed.get("background_work").is_none(),
        "no open conversation: unknown, not the reported one's: {closed}"
    );
}

/// Without a descriptor agy holds open, neither a restored session nor the
/// one its hook reported picks the conversation, even with its database
/// readable on disk next to the reported path: the count is unknown.
#[test]
fn an_agy_count_is_unknown_without_an_open_conversation() {
    let root = agy_data_dir("agy-no-fd");
    let conv = "dddddddd-0000-0000-0000-000000000004";
    crate::agent_transcript::agy::write_test_conversation_db(
        &root.join("conversations").join(format!("{conv}.db")),
        conv,
        Some("eeeeeeee-0000-0000-0000-000000000005"),
    );
    let brain_path = root.join("brain").join(conv).join("task.md");

    // No PTY: herdr has no agy process whose open files it could scan.
    let (mut app, terminal_id) = app_with_agent(Agent::Antigravity);
    let pane_id = app.state.workspaces[0].tabs[0].root_pane;
    let public_pane = app.public_pane_id(0, pane_id).expect("public pane id");
    let mut probe = BackgroundWorkProbe::default();

    app.state
        .terminals
        .get_mut(&terminal_id)
        .expect("terminal")
        .set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
            source: "herdr:antigravity_cli".into(),
            agent: "agy".into(),
            session_ref: crate::agent_resume::AgentSessionRef::id(conv).expect("session id"),
        });
    probe_agy(&mut app, &mut probe, 0, &terminal_id);
    let restored = listed_agent(&mut app);
    report_agy_session(&mut app, &public_pane, 1, conv, Some(&brain_path));
    probe_agy(&mut app, &mut probe, 0, &terminal_id);
    let reported = listed_agent(&mut app);

    let _ = std::fs::remove_dir_all(&root);

    assert_eq!(
        restored["agent_session"]["value"],
        json!(conv),
        "{restored}"
    );
    assert!(
        restored.get("background_work").is_none(),
        "a restored conversation is not live evidence: {restored}"
    );
    assert!(
        reported.get("background_work").is_none(),
        "a reported conversation is not live evidence: {reported}"
    );
}

/// The probe interval, past which the next probe is due.
const NEXT_PROBE: Duration = Duration::from_secs(5);

/// Delivers the app's next background work answer as the main loop does,
/// returning `agent.list`'s count after it. Waits on the worker thread;
/// the timeout only turns a lost answer into a failure instead of a hang.
async fn deliver_next_refresh(app: &mut App) -> Value {
    loop {
        let event = tokio::time::timeout(Duration::from_secs(30), app.event_rx.recv())
            .await
            .expect("the fresh worker answers its batch")
            .expect("the app queue is open");
        if matches!(event, AppEvent::AgentBackgroundWorkRefreshed { .. }) {
            app.handle_internal_event(event);
            return listed_agent(app)["background_work"].clone();
        }
    }
}

#[tokio::test]
async fn a_worker_gone_after_taking_a_batch_is_replaced_at_the_next_probe() {
    let session = session_with_a_running_subagent("bgwork-worker-gone");
    let (mut app, _) = app_with_omp_agent(&session.path);
    let _ = listed_agent(&mut app);
    let (worker, queue, alive) = BackgroundWorker::by_hand();
    app.background_work.worker = Some(worker);
    let now = Instant::now();
    app.sync_background_work(now);
    assert_eq!(
        queue.try_recv().expect("the worker takes the batch").len(),
        1
    );

    // It stops without answering.
    drop((queue, alive));
    assert!(
        !app.background_work.in_flight(),
        "a gone worker holds no batch"
    );
    assert_eq!(
        app.background_work.deadline(now + NEXT_PROBE),
        Some(now + NEXT_PROBE),
        "the next probe is scheduled"
    );
    app.sync_background_work(now + NEXT_PROBE);
    assert!(
        app.background_work.in_flight(),
        "a fresh worker took the next probe's batch"
    );
    assert_eq!(
        deliver_next_refresh(&mut app).await,
        json!({"subagents": 1, "reviews": 0, "ci_checks": 0})
    );
}

#[tokio::test]
async fn a_worker_that_panics_with_the_app_queue_full_is_replaced() {
    let session = session_with_a_running_subagent("bgwork-worker-panics");
    let (mut app, terminal_id) = app_with_omp_agent(&session.path);
    let _ = listed_agent(&mut app);
    let (full_tx, _full_rx) = crate::events::app_event_channel(1);
    full_tx
        .try_send(refreshed(&terminal_id, &session.path, None))
        .expect("room for the filler");
    let (worker, thread) =
        BackgroundWorker::spawn(full_tx.clone(), |_, _| panic!("counting failed"))
            .expect("spawn the worker");
    app.background_work.worker = Some(worker);
    let now = Instant::now();
    app.sync_background_work(now);
    assert!(thread.join().is_err(), "the worker panicked counting");
    assert!(
        matches!(
            full_tx.try_send(refreshed(&terminal_id, &session.path, None)),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_))
        ),
        "the app queue stayed full: no answer could reach it"
    );

    assert!(
        !app.background_work.in_flight(),
        "the panicked worker's batch is out no more"
    );
    app.sync_background_work(now + NEXT_PROBE);
    assert!(
        app.background_work.in_flight(),
        "a fresh worker took the next probe's batch"
    );
    assert_eq!(
        deliver_next_refresh(&mut app).await,
        json!({"subagents": 1, "reviews": 0, "ci_checks": 0})
    );
}

#[tokio::test]
async fn a_probe_due_while_a_worker_dies_goes_to_a_fresh_worker() {
    let session = session_with_a_running_subagent("bgwork-worker-dying");
    let (mut app, _) = app_with_omp_agent(&session.path);
    let _ = listed_agent(&mut app);
    let (worker, queue, alive) = BackgroundWorker::by_hand();
    app.background_work.worker = Some(worker);
    let now = Instant::now();
    app.sync_background_work(now);
    assert_eq!(
        queue.try_recv().expect("the worker takes the batch").len(),
        1
    );

    // It panicked counting and unwinds, its queue not dropped yet, while a
    // probe is due.
    app.background_work.note_status_changed();
    app.sync_background_work(now + NEXT_PROBE);
    assert!(
        queue.try_recv().is_err(),
        "the dying worker is handed no batch it would drop"
    );

    drop((queue, alive));
    app.sync_background_work(now + NEXT_PROBE * 2);
    assert!(
        app.background_work.in_flight(),
        "a fresh worker took the due batch"
    );
    assert_eq!(
        deliver_next_refresh(&mut app).await,
        json!({"subagents": 1, "reviews": 0, "ci_checks": 0})
    );
}

#[tokio::test]
async fn unresolved_background_work_holds_hibernation_back_for_a_while() {
    let session = session_with_a_running_subagent("bgwork-unresolved-hibernate");
    let mut config = Config::default();
    config.hibernate.idle_minutes = 1;
    let (mut app, terminal_id) = app_with_omp_agent_configured(&session.path, &config);
    app.state
        .terminals
        .get_mut(&terminal_id)
        .expect("test terminal")
        .reported_background_jobs = Some(0);
    let (runtime, _input) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
    app.terminal_runtimes.insert(terminal_id.clone(), runtime);
    let pane_id = app.state.workspaces[0].tabs[0].root_pane;
    let public_pane = app.public_pane_id(0, pane_id).expect("public pane id");

    let start = Instant::now();
    let quiet = start + Duration::from_secs(2 * 60);
    let now_unix_ms = crate::app::actions::current_unix_ms() + 2 * 60 * 60 * 1000;
    assert!(app
        .hibernate_sweep_candidates(start, now_unix_ms)
        .is_empty());

    // A count of 0 running with one unresolved item (e.g. a CI check whose
    // status is Unknown) does not read as Clear at first.
    let unresolved = || AppEvent::AgentBackgroundWorkRefreshed {
        results: vec![BackgroundWorkResult {
            terminal_id: terminal_id.clone(),
            session: BackgroundWorkSession {
                target: BackgroundWorkTarget::Omp {
                    path: session.path.clone(),
                },
                accepted: None,
            },
            counted: Counted {
                conversation: None,
                work: Some(AgentBackgroundWork::default()),
                unresolved: AgentBackgroundWork {
                    ci_checks: 1,
                    ..Default::default()
                },
            },
        }],
    };
    app.handle_internal_event(unresolved());
    assert!(
        app.hibernate_sweep_candidates(quiet, now_unix_ms)
            .is_empty(),
        "unresolved background work must block idle hibernation even when count is 0"
    );
    let response = app.handle_api_request(Request {
        id: "hibernate-unresolved".into(),
        method: Method::PaneHibernate(PaneTarget {
            pane_id: public_pane.clone(),
        }),
    });
    let response: serde_json::Value = serde_json::from_str(&response).unwrap();
    assert_eq!(
        response["error"]["code"], "hibernate_refused",
        "explicit pane.hibernate must refuse while background work is unresolved: {response}"
    );
    assert!(
        response["error"]["message"].as_str().is_some_and(
            |m| m.contains("does not know yet") && m.contains("in 5 min at the latest")
        ),
        "expected counting/unknown message, got: {response}"
    );
    // Nobody else follows the agents: the count the wait is measured from is kept for it.
    let refused = Instant::now();
    app.set_hibernation_follows_background_work(false, refused);
    app.sync_background_work(refused + Duration::from_secs(5 * 60));
    assert!(app.background_work.has_count(&terminal_id));
    app.sync_background_work(refused + Duration::from_secs(7 * 60));
    assert!(!app.background_work.has_count(&terminal_id));
    app.set_hibernation_follows_background_work(true, refused);

    // Once the check resolves with 0 running (none unresolved), idle
    // hibernation may proceed.
    app.handle_internal_event(refreshed(
        &terminal_id,
        &session.path,
        Some(AgentBackgroundWork::default()),
    ));
    assert_eq!(
        app.hibernate_sweep_candidates(quiet + Duration::from_secs(60), now_unix_ms),
        vec![terminal_id.clone()],
        "resolved 0-running background work allows hibernation"
    );

    // A check that never resolves must not keep the agent awake for good, and
    // counting it again must not start its time over.
    app.handle_internal_event(unresolved());
    assert!(app
        .hibernate_sweep_candidates(quiet + Duration::from_secs(120), now_unix_ms)
        .is_empty());
    let held_until = Instant::now() + Duration::from_secs(5 * 60);
    std::thread::sleep(Duration::from_millis(5));
    app.handle_internal_event(unresolved());
    assert_eq!(
        app.hibernate_sweep_candidates(held_until, now_unix_ms),
        vec![terminal_id.clone()],
        "an unresolvable check holds hibernation back only for a while"
    );
    crate::app::api::test_support::shutdown_test_runtimes(&mut app);
}

#[test]
fn only_work_that_ran_and_became_unknown_itself_gets_the_long_hold() {
    let start = Instant::now();
    let after = |minutes: u64| start + Duration::from_secs(60 * minutes);
    let count = |subagents, reviews, ci_checks| AgentBackgroundWork {
        subagents,
        reviews,
        ci_checks,
    };
    let nothing = count(0, 0, 0);
    // One count a minute, each (running, unknown); the long hold counts from the last.
    let lost = |counts: &[(AgentBackgroundWork, AgentBackgroundWork)]| {
        let mut last = None;
        for (minute, &(work, unknown)) in (0..).zip(counts) {
            last = Some((work, UnknownWork::after(last, work, unknown, after(minute))));
        }
        let unknown = last.unwrap().1.expect("something is unknown");
        let long = unknown.hold_left(after(30)).is_some();
        assert_eq!(long, unknown.lost());
        long
    };
    // #996: a subagent finishes in the count that first sees a new, unanswered check.
    assert!(!lost(&[
        (count(1, 0, 0), nothing),
        (nothing, count(0, 0, 1))
    ]));
    // #997: a subagent starts in the count that loses the check, so the total stays the same.
    assert!(lost(&[
        (count(0, 0, 1), nothing),
        (count(1, 0, 0), count(0, 0, 1)),
        (nothing, count(0, 0, 1)),
    ]));
    // #997: beside the lost check a review that was never answered gets its answer.
    assert!(lost(&[
        (count(0, 0, 1), count(0, 1, 0)),
        (nothing, count(0, 1, 1)),
        (nothing, count(0, 0, 1)),
    ]));
}

#[test]
fn unknown_work_holds_hibernation_back_by_what_was_seen_of_it() {
    let start = Instant::now();
    let after = |minutes: u64| start + Duration::from_secs(60 * minutes);
    // Counts of one session: (minute, running checks, unknown checks).
    let holds = |counts: &[(u64, u32, u32)], at: u64| {
        let mut last = None;
        for &(minute, ci_checks, unknown) in counts {
            let work = AgentBackgroundWork {
                ci_checks,
                ..Default::default()
            };
            let unknown = AgentBackgroundWork {
                ci_checks: unknown,
                ..Default::default()
            };
            last = Some((work, UnknownWork::after(last, work, unknown, after(minute))));
        }
        last.unwrap()
            .1
            .is_some_and(|unknown| unknown.hold_left(after(at)).is_some())
    };

    // Never answered: five minutes from the first count, however often counted.
    assert!(holds(&[(0, 0, 1), (4, 0, 1)], 4));
    assert!(!holds(&[(0, 0, 1), (4, 0, 1)], 5));
    // The check beside it only finished: the five minutes start when nothing runs any more.
    assert!(holds(&[(0, 1, 1), (10, 0, 1)], 14));
    assert!(!holds(&[(0, 1, 1), (10, 0, 1)], 15));
    // A running check became unknown, alone or beside one that was never answered.
    for never_answered in [0, 1] {
        let lost = [
            (0, 1, never_answered),
            (10, 0, never_answered + 1),
            (20, 0, never_answered + 1),
        ];
        assert!(holds(&lost, 99));
        assert!(!holds(&lost, 100));
    }
    // Another check still runs when one is lost, and finishes later.
    assert!(holds(&[(0, 2, 0), (10, 1, 1), (20, 0, 1)], 100));
    // The lost one is answered; the other one never was.
    let answered = [(0, 1, 1), (10, 0, 2), (30, 0, 1)];
    assert!(holds(&answered, 34));
    assert!(!holds(&answered, 35));
    assert!(!holds(&[(0, 0, 1), (1, 0, 0)], 1));
}
