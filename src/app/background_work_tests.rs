//! An omp agent's background work as `agent.list` and
//! `agent.background_work_changed` report it.

use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::api::transcript::TranscriptKind;
use super::background_work::{count_item, ProbeItem, WorkerMemory};
use super::BackgroundWorkResult;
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
        results: vec![BackgroundWorkResult {
            terminal_id: terminal_id.clone(),
            kind: TranscriptKind::Omp {
                path: path.to_path_buf(),
            },
            work,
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

#[test]
fn an_agy_count_follows_the_conversation_agy_has_open_at_every_probe() {
    // agy without its session hook: herdr learns the conversation only from
    // the database agy has open.
    let (mut app, terminal_id) = app_with_agent(Agent::Antigravity);
    let kind = TranscriptKind::Agy {
        shell_pid: None,
        reported_session_id: None,
        reported_session_path: None,
        direct_path: None,
    };
    let dir = std::env::temp_dir().join(format!(
        "herdr-bgwork-agy-switch-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    // Conversation A has no database yet (nothing runs); B is unreadable.
    let first = dir.join("a.db");
    let second = dir.join("b.db");
    std::fs::write(&second, b"not a database").expect("write b");
    let mut memory = WorkerMemory::default();
    // One probe of the agent, with nothing changed since the last unless
    // `force`, its answer delivered as the worker delivers it.
    let mut probe = |app: &mut App, resolved: Option<std::path::PathBuf>, force: bool| {
        crate::agent_transcript::agy::set_resolved_db_for_test(Some(resolved));
        let item = ProbeItem {
            terminal_id: terminal_id.clone(),
            kind: kind.clone(),
            force,
        };
        let work = count_item(&mut memory, &item);
        crate::agent_transcript::agy::set_resolved_db_for_test(None);
        app.handle_internal_event(AppEvent::AgentBackgroundWorkRefreshed {
            results: vec![BackgroundWorkResult {
                terminal_id: terminal_id.clone(),
                kind: kind.clone(),
                work,
            }],
        });
    };
    let none = json!({"subagents": 0, "reviews": 0, "ci_checks": 0});

    probe(&mut app, Some(first.clone()), true);
    assert_eq!(listed_agent(&mut app)["background_work"], none);

    // agy switched to B in the same process; herdr's view of the pane did
    // not change, yet the next probe counts B.
    probe(&mut app, Some(second), false);
    assert!(
        listed_agent(&mut app).get("background_work").is_none(),
        "B's work is unknown, not A's count"
    );

    probe(&mut app, Some(first), false);
    assert_eq!(listed_agent(&mut app)["background_work"], none);

    // No conversation herdr can find: unknown, not the last count.
    probe(&mut app, None, false);
    assert!(listed_agent(&mut app).get("background_work").is_none());

    let events = background_work_events(&app);
    assert_eq!(
        events
            .iter()
            .map(|event| event["background_work"].clone())
            .collect::<Vec<_>>(),
        vec![none.clone(), Value::Null, none, Value::Null],
        "each change is announced at the probe that found it"
    );
    let _ = std::fs::remove_dir_all(&dir);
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
        results: Vec::new(),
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
