//! The background work an omp session still runs, over synthetic sessions.

use std::time::{Duration, SystemTime};

use serde_json::json;

use super::{call, spawn_details, task_settled, text, Fixture};
use crate::agent_transcript::background_work::{
    counts_ci_check, counts_review, counts_subagent, omp_background_work, page_summary,
    record_summary, BackgroundCount, BackgroundWorkProbe, SessionSource, Tally,
};
use crate::api::schema::{
    AgentBackgroundWork, TranscriptCiCheckStatus as Ci, TranscriptReviewStatus as Review,
    TranscriptSubagentStatus as Subagent,
};

fn counted(path: &std::path::Path) -> AgentBackgroundWork {
    omp_background_work(path).unwrap().work
}

/// Dates the session file `age` into the past, so pages "read" after that
/// count as newer than the session.
fn backdate(session: &Fixture, age: Duration) -> SystemTime {
    let modified = SystemTime::now() - age;
    std::fs::File::options()
        .write(true)
        .open(&session.path)
        .unwrap()
        .set_modified(modified)
        .unwrap();
    modified
}

fn subagents(subagents: u32) -> AgentBackgroundWork {
    AgentBackgroundWork {
        subagents,
        ..AgentBackgroundWork::default()
    }
}

/// A session whose agent dispatched two background reviewers that still run.
fn two_background_reviewers(tag: &str) -> Fixture {
    let mut session = Fixture::new(tag);
    session.user("Review both heads");
    session.assistant(
        vec![call(
            "t1",
            "task",
            Some("Dispatching final reviews"),
            json!({"tasks": [
                {"name": "AppReview", "agent": "reviewer", "task": "Review the app head"},
                {"name": "DaemonReview", "agent": "reviewer", "task": "Review the daemon head"},
            ]}),
        )],
        "toolUse",
    );
    session.result(
        "t1",
        "task",
        false,
        spawn_details(&[
            ("AppReview", "Review the app head", None),
            ("DaemonReview", "Review the daemon head", None),
        ]),
    );
    session.assistant(vec![text("Both reviews are running.")], "stop");
    session
}

#[test]
fn only_running_subagents_and_queued_or_running_reviews_and_checks_count() {
    for (status, counts) in [
        (Subagent::Running, true),
        (Subagent::Completed, false),
        (Subagent::Failed, false),
        (Subagent::Aborted, false),
        (Subagent::Unknown, false),
    ] {
        assert_eq!(counts_subagent(status), counts, "{status:?}");
    }
    for (status, counts) in [
        (Review::Queued, true),
        (Review::Running, true),
        (Review::Approved, false),
        (Review::ChangesRequested, false),
        (Review::Blocked, false),
        (Review::Failed, false),
        (Review::Cancelled, false),
        (Review::Unknown, false),
    ] {
        assert_eq!(counts_review(status), counts, "{status:?}");
    }
    for (status, counts) in [
        (Ci::Queued, true),
        (Ci::Running, true),
        (Ci::Passed, false),
        (Ci::Failed, false),
        (Ci::Cancelled, false),
        (Ci::Unknown, false),
    ] {
        assert_eq!(counts_ci_check(status), counts, "{status:?}");
    }
}

#[test]
fn an_omp_session_counts_its_background_subagents_until_they_settle() {
    let mut session = two_background_reviewers("bgwork-count");
    assert_eq!(counted(&session.path), subagents(2));

    task_settled(&mut session, "AppReview", "completed", 60_000);
    assert_eq!(counted(&session.path), subagents(1));

    task_settled(&mut session, "DaemonReview", "failed", 60_000);
    assert_eq!(counted(&session.path), subagents(0));
}

#[test]
fn every_running_subagent_counts_though_the_page_lists_at_most_twenty() {
    let mut session = Fixture::new("bgwork-many");
    session.user("Fan out");
    let names: Vec<String> = (0..23).map(|n| format!("Rev{n:02}")).collect();
    let tasks: Vec<_> = names
        .iter()
        .map(|name| json!({"name": name, "agent": "reviewer", "task": "Review"}))
        .collect();
    session.assistant(
        vec![call("t1", "task", None, json!({ "tasks": tasks }))],
        "toolUse",
    );
    let spawns: Vec<(&str, &str, Option<&str>)> = names
        .iter()
        .map(|name| (name.as_str(), "Review", None))
        .collect();
    session.result("t1", "task", false, spawn_details(&spawns));
    session.assistant(vec![text("All running.")], "stop");

    assert_eq!(counted(&session.path), subagents(23));
    let page = session.newest();
    assert_eq!(page.subagents.map(|listed| listed.len()), Some(20));
    assert_eq!(
        page_summary(&session.path).map(|(_, count)| count.work),
        Some(subagents(23))
    );
}

#[test]
fn unknown_statuses_are_unresolved_unless_nothing_can_resolve_them() {
    let mut tally = Tally::default();
    tally.note_review(Review::Unknown, false);
    tally.note_review(Review::Unknown, true);
    tally.note_review(Review::Running, false);
    tally.note_ci_check(Ci::Unknown, false);
    tally.note_ci_check(Ci::Unknown, true);
    tally.note_ci_check(Ci::Queued, false);
    tally.note_subagent(Subagent::Unknown);
    assert_eq!(
        tally,
        Tally {
            running: 2,
            unresolved: 2
        }
    );
}

#[test]
fn the_probe_keeps_recounting_while_some_status_is_unknown() {
    let mut session = Fixture::new("bgwork-unresolved");
    session.user("Watch CI");
    session.assistant(vec![text("Watching.")], "stop");
    let modified = backdate(&session, Duration::from_secs(1_000));
    record_summary(
        &session.path,
        modified + Duration::from_secs(100),
        BackgroundCount {
            work: AgentBackgroundWork::default(),
            unresolved: AgentBackgroundWork {
                ci_checks: 1,
                ..Default::default()
            },
        },
    );
    let source = SessionSource::Omp(session.path.clone());
    let mut probe = BackgroundWorkProbe::default();
    assert_eq!(
        probe.refresh(&source, false).map(|count| count.work),
        Some(subagents(0))
    );
    assert_eq!(probe.computations(), 0, "the page counted it");

    // Long past the settle window, nothing runs, but a status is unknown.
    probe.forget_change();
    assert_eq!(
        probe.refresh(&source, false).map(|count| count.work),
        Some(subagents(0))
    );
    assert_eq!(probe.computations(), 1, "an unresolved count is recounted");
}

#[test]
fn a_newer_page_wins_over_a_settled_zero_count() {
    let mut session = Fixture::new("bgwork-page-wins");
    session.user("Nothing yet");
    session.assistant(vec![text("Idle.")], "stop");
    backdate(&session, Duration::from_secs(1_000));
    let source = SessionSource::Omp(session.path.clone());
    let mut probe = BackgroundWorkProbe::default();
    assert_eq!(
        probe.refresh(&source, false).map(|count| count.work),
        Some(subagents(0))
    );
    probe.forget_change();

    record_summary(
        &session.path,
        SystemTime::now() + Duration::from_millis(1),
        BackgroundCount {
            work: subagents(1),
            unresolved: AgentBackgroundWork::default(),
        },
    );
    assert_eq!(
        probe.refresh(&source, false).map(|count| count.work),
        Some(subagents(1))
    );
    assert_eq!(probe.computations(), 1, "the page's count is taken as is");
}

#[test]
fn a_session_not_written_yet_runs_nothing_and_an_unreadable_one_is_unknown() {
    let session = Fixture::new("bgwork-missing");
    let unwritten = session.path.with_file_name("not-yet.jsonl");
    assert_eq!(counted(&unwritten), AgentBackgroundWork::default());

    let unreadable = session.path.with_file_name("no-such-dir").join("s.jsonl");
    assert!(omp_background_work(&unreadable).is_err());
    let mut probe = BackgroundWorkProbe::default();
    assert_eq!(probe.refresh(&SessionSource::Omp(unreadable), false), None);
}

#[test]
fn reading_the_owners_newest_page_records_its_counts() {
    let session = two_background_reviewers("bgwork-page");
    assert_eq!(page_summary(&session.path), None);

    let _ = session.newest();

    assert_eq!(
        page_summary(&session.path).map(|(_, count)| count.work),
        Some(subagents(2))
    );
}

#[test]
fn the_probe_recounts_only_when_the_session_changes_or_is_forced() {
    let mut session = two_background_reviewers("bgwork-probe");
    let source = SessionSource::Omp(session.path.clone());
    let mut probe = BackgroundWorkProbe::default();

    assert_eq!(
        probe.refresh(&source, false).map(|count| count.work),
        Some(subagents(2))
    );
    assert_eq!(probe.computations(), 1);
    assert_eq!(
        probe.refresh(&source, false).map(|count| count.work),
        Some(subagents(2))
    );
    assert_eq!(
        probe.computations(),
        1,
        "an unchanged session is not recounted"
    );

    task_settled(&mut session, "AppReview", "completed", 60_000);
    assert_eq!(
        probe.refresh(&source, false).map(|count| count.work),
        Some(subagents(1))
    );
    assert_eq!(probe.computations(), 2, "a grown session is recounted");

    assert_eq!(
        probe.refresh(&source, true).map(|count| count.work),
        Some(subagents(1))
    );
    assert_eq!(probe.computations(), 3, "a forced refresh recounts");
}
