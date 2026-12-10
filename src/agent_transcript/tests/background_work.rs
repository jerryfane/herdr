//! The background work an omp session still runs, over synthetic sessions.

use serde_json::json;

use super::{call, spawn_details, task_settled, text, Fixture};
use crate::agent_transcript::background_work::{
    counts_ci_check, counts_review, counts_subagent, omp_background_work, page_summary,
    BackgroundWorkProbe, SessionSource,
};
use crate::api::schema::{
    AgentBackgroundWork, TranscriptCiCheckStatus as Ci, TranscriptReviewStatus as Review,
    TranscriptSubagentStatus as Subagent,
};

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
    assert_eq!(omp_background_work(&session.path).unwrap(), subagents(2));

    task_settled(&mut session, "AppReview", "completed", 60_000);
    assert_eq!(omp_background_work(&session.path).unwrap(), subagents(1));

    task_settled(&mut session, "DaemonReview", "failed", 60_000);
    assert_eq!(omp_background_work(&session.path).unwrap(), subagents(0));
}

#[test]
fn a_session_not_written_yet_runs_nothing_and_an_unreadable_one_is_unknown() {
    let session = Fixture::new("bgwork-missing");
    let unwritten = session.path.with_file_name("not-yet.jsonl");
    assert_eq!(
        omp_background_work(&unwritten).unwrap(),
        AgentBackgroundWork::default()
    );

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
        page_summary(&session.path).map(|(_, work)| work),
        Some(subagents(2))
    );
}

#[test]
fn the_probe_recounts_only_when_the_session_changes_or_is_forced() {
    let mut session = two_background_reviewers("bgwork-probe");
    let source = SessionSource::Omp(session.path.clone());
    let mut probe = BackgroundWorkProbe::default();

    assert_eq!(probe.refresh(&source, false), Some(subagents(2)));
    assert_eq!(probe.computations(), 1);
    assert_eq!(probe.refresh(&source, false), Some(subagents(2)));
    assert_eq!(
        probe.computations(),
        1,
        "an unchanged session is not recounted"
    );

    task_settled(&mut session, "AppReview", "completed", 60_000);
    assert_eq!(probe.refresh(&source, false), Some(subagents(1)));
    assert_eq!(probe.computations(), 2, "a grown session is recounted");

    assert_eq!(probe.refresh(&source, true), Some(subagents(1)));
    assert_eq!(probe.computations(), 3, "a forced refresh recounts");
}
