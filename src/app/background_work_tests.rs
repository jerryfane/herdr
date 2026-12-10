//! An omp agent's background work as `agent.list` and
//! `agent.background_work_changed` report it.

use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::api::transcript::TranscriptKind;
use super::background_work::BackgroundWorkResult;
#[cfg(target_os = "linux")]
use super::background_work::{count_item, ProbeItem};
use super::BackgroundWorkBatch;
#[cfg(target_os = "linux")]
use crate::agent_transcript::background_work::BackgroundWorkProbe;
use crate::agent_transcript::tests::{call, spawn_details, text, Fixture};
use crate::api::schema::{
    AgentBackgroundWork, AgentListParams, EventData, EventKind, Method, Request,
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
        batch: BackgroundWorkBatch::Counted(vec![BackgroundWorkResult {
            terminal_id: terminal_id.clone(),
            kind: TranscriptKind::Omp {
                path: path.to_path_buf(),
            },
            work,
        }]),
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
    let (mut app, terminal_id) = app_with_agent(Agent::Omp);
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
    let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut app = App::new(
        &Config::default(),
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

/// agy without its session hook switches conversations in the same process:
/// the count follows the database it has open, never the conversation herdr
/// remembered, and is unknown once it has none open.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_agy_count_follows_only_the_conversation_agy_has_open() {
    let root = std::env::temp_dir().join(format!(
        "herdr-bgwork-agy-live-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let conversations = root.join("conversations");
    std::fs::create_dir_all(&conversations).expect("conversations dir");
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
    // A's database also sits where a remembered id resolves to (the app data
    // directory the worker is given), so a count that fell back to the
    // remembered conversation would read A's work.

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
    // One probe of the agent as the worker runs it, the real resolver
    // included, its answer delivered as the worker delivers it.
    let mut probe = BackgroundWorkProbe::default();
    let mut count = |app: &mut App| {
        let terminal = app.state.terminals.get(&terminal_id).expect("terminal");
        let kind = app
            .background_work_session(ws_idx, pane_id, terminal)
            .expect("an agy agent");
        let item = ProbeItem {
            terminal_id: terminal_id.clone(),
            kind,
            force: false,
        };
        let work = count_item(&mut probe, &item, Some(&root));
        app.handle_internal_event(AppEvent::AgentBackgroundWorkRefreshed {
            batch: BackgroundWorkBatch::Counted(vec![BackgroundWorkResult {
                terminal_id: item.terminal_id,
                kind: item.kind,
                work,
            }]),
        });
    };

    // agy opens A; listing caches A as the pane's agent session.
    run(&app, &format!("exec 3< '{}'", db_a.display()), "opened-a");
    let cached = listed(&mut app)["agent_session"]["value"].clone();
    count(&mut app);
    let on_a = listed(&mut app);
    // The same process leaves A for B: herdr still remembers A.
    run(&app, &format!("exec 3< '{}'", db_b.display()), "opened-b");
    count(&mut app);
    let on_b = listed(&mut app);
    // It closes B too: only the remembered id is left.
    run(&app, "exec 3<&-", "closed");
    count(&mut app);
    let closed = listed(&mut app);

    app.shutdown_terminal_runtime(terminal_id.clone());
    let _ = std::fs::remove_dir_all(&root);

    assert_eq!(cached, json!(conv_a), "{on_a}");
    assert_eq!(
        on_a["background_work"],
        json!({"subagents": 1, "reviews": 0, "ci_checks": 0}),
        "{on_a}"
    );
    assert_eq!(on_b["agent_session"]["value"], json!(conv_a), "{on_b}");
    assert_eq!(
        on_b["background_work"],
        json!({"subagents": 0, "reviews": 0, "ci_checks": 0}),
        "B's work, not A's: {on_b}"
    );
    assert!(
        closed.get("background_work").is_none(),
        "no open conversation: unknown, not the remembered one's: {closed}"
    );
}

/// agy with its bundled session hook: the conversation the hook reported is
/// live evidence even when herdr finds no descriptor agy holds open, while
/// the same conversation herdr only restored from disk is not.
#[cfg(target_os = "linux")]
#[test]
fn an_agy_count_follows_the_conversation_its_session_hook_reported() {
    let root = std::env::temp_dir().join(format!(
        "herdr-bgwork-agy-hook-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let conversations = root.join("conversations");
    std::fs::create_dir_all(&conversations).expect("conversations dir");
    let conv = "dddddddd-0000-0000-0000-000000000004";
    crate::agent_transcript::agy::write_test_conversation_db(
        &conversations.join(format!("{conv}.db")),
        conv,
        Some("eeeeeeee-0000-0000-0000-000000000005"),
    );

    // No PTY: herdr has no agy process whose open files it could scan.
    let (mut app, terminal_id) = app_with_agent(Agent::Antigravity);
    let pane_id = app.state.workspaces[0].tabs[0].root_pane;
    let public_pane = app.public_pane_id(0, pane_id).expect("public pane id");
    // One probe of the agent as the worker runs it, its answer delivered as
    // the worker delivers it.
    let mut probe = BackgroundWorkProbe::default();
    let mut count = |app: &mut App| {
        let terminal = app.state.terminals.get(&terminal_id).expect("terminal");
        let kind = app
            .background_work_session(0, pane_id, terminal)
            .expect("an agy agent");
        let item = ProbeItem {
            terminal_id: terminal_id.clone(),
            kind,
            force: false,
        };
        let work = count_item(&mut probe, &item, Some(&root));
        app.handle_internal_event(AppEvent::AgentBackgroundWorkRefreshed {
            batch: BackgroundWorkBatch::Counted(vec![BackgroundWorkResult {
                terminal_id: item.terminal_id,
                kind: item.kind,
                work,
            }]),
        });
    };

    // Restored from disk: herdr only remembers the conversation.
    app.state
        .terminals
        .get_mut(&terminal_id)
        .expect("terminal")
        .set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
            source: "herdr:antigravity_cli".into(),
            agent: "agy".into(),
            session_ref: crate::agent_resume::AgentSessionRef::id(conv).expect("session id"),
        });
    count(&mut app);
    let restored = listed_agent(&mut app);
    // The bundled PreInvocation hook reports it, as herdr-agent-state.sh does.
    let report: Value = serde_json::from_str(&app.handle_api_request(Request {
        id: "herdr:antigravity_cli:1".into(),
        method: Method::PaneReportAgentSession(crate::api::schema::PaneReportAgentSessionParams {
            pane_id: public_pane,
            source: "herdr:antigravity_cli".into(),
            agent: "agy".into(),
            seq: Some(1),
            agent_session_id: Some(conv.into()),
            agent_session_path: None,
            agent_session_cursor: None,
            agent_process_pid: None,
            session_start_source: None,
            resume_argv: None,
        }),
    }))
    .expect("pane.report_agent_session response");
    count(&mut app);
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
    assert!(report.get("error").is_none(), "{report}");
    assert!(
        app.state.terminals[&terminal_id].hook_authority.is_none(),
        "the bundled agy hook reports the session only"
    );
    assert_eq!(
        reported["background_work"],
        json!({"subagents": 1, "reviews": 0, "ci_checks": 0}),
        "{reported}"
    );
}

#[test]
fn a_batch_after_a_worker_died_goes_to_a_new_worker() {
    let session = session_with_a_running_subagent("bgwork-dead-worker");
    let (mut app, _) = app_with_omp_agent(&session.path);
    let _ = listed_agent(&mut app);
    // A worker that died counting its batch has answered it, but has not
    // dropped its queue yet when the next probe is due.
    let (dying, queue) = std::sync::mpsc::channel();
    app.background_work.worker = Some(dying);
    app.handle_internal_event(AppEvent::AgentBackgroundWorkRefreshed {
        batch: BackgroundWorkBatch::WorkerDied,
    });
    app.sync_background_work(Instant::now());
    assert!(
        queue.try_recv().is_err(),
        "the dying worker is handed no batch it would drop"
    );
    assert!(
        app.background_work.worker.is_some(),
        "another worker counts it"
    );
}
