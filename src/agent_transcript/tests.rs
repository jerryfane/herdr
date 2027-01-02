//! Normaliser, branch, paging and cursor rules over synthetic omp sessions.
//! Every fixture is made up here; none is copied from a real session.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};

use super::*;
use crate::api::schema::{
    AskFormStatus, AskQuestion, TranscriptAuthor, TranscriptNoteSource, TranscriptPlanItem,
    TranscriptStepStatus, TranscriptSubagentStatus, TranscriptTaskStatus, TranscriptTurnStatus,
};

mod archive;
mod background_work;

const T0_MS: u64 = 1_792_749_600_000; // 2026-10-23T10:00:00Z

/// A synthetic omp session file, appended to the way omp appends: one JSON
/// entry per line, each parented to the previous one unless told otherwise.
pub(crate) struct Fixture {
    dir: PathBuf,
    pub(crate) path: PathBuf,
    next: u32,
    last: Option<String>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub(crate) fn text(text: &str) -> Value {
    json!({"type": "text", "text": text})
}

pub(crate) fn thinking(text: &str) -> Value {
    json!({"type": "thinking", "thinking": text, "thinkingSignature": "sig"})
}

pub(crate) fn call(id: &str, name: &str, intent: Option<&str>, arguments: Value) -> Value {
    let mut part = json!({"type": "toolCall", "id": id, "name": name, "arguments": arguments});
    if let Some(intent) = intent {
        part["intent"] = json!(intent);
    }
    part
}

pub(crate) fn ask_call(id: &str, questions: Value) -> Value {
    call(
        id,
        "ask",
        Some("Asking which way to go"),
        json!({"questions": questions}),
    )
}

impl Fixture {
    pub(crate) fn new(tag: &str) -> Self {
        Self::create(tag, "")
    }

    /// A session file laid out the way omp stores it, with room for the
    /// `history.db` omp keeps beside `sessions/`.
    pub(crate) fn in_agent_dir(tag: &str) -> Self {
        Self::create(tag, "sessions/--tmp-project--")
    }

    fn create(tag: &str, subdir: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "herdr-transcript-test-{}-{tag}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(subdir)).unwrap();
        let path = dir
            .join(subdir)
            .join("2026-10-23T10-00-00-000Z_sess-1.jsonl");
        let mut fixture = Self {
            dir,
            path,
            next: 0,
            last: None,
        };
        fixture.raw(&format!(
            "{}\n",
            json!({"type": "title", "v": 1, "title": "Synthetic", "updatedAt": "2026-10-23T10:00:00.000Z", "pad": "    "})
        ));
        fixture.raw(&format!(
            "{}\n",
            json!({"type": "session", "version": 3, "id": "sess-1", "timestamp": "2026-10-23T10:00:00.000Z", "cwd": "/tmp/project"})
        ));
        fixture
    }

    pub(crate) fn raw(&mut self, bytes: &str) {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .unwrap();
        file.write_all(bytes.as_bytes()).unwrap();
    }

    /// Append `entry` under `parent` (the previous entry when `None`).
    pub(crate) fn push_under(&mut self, mut entry: Value, parent: Option<&str>) -> String {
        self.next += 1;
        let id = format!("{:08x}", self.next);
        let parent = parent.map(str::to_owned).or_else(|| self.last.clone());
        entry["id"] = json!(id);
        entry["parentId"] = parent.map_or(Value::Null, Value::String);
        entry["timestamp"] = json!(self.iso(self.next));
        self.raw(&format!("{entry}\n"));
        self.last = Some(id.clone());
        id
    }

    pub(crate) fn push(&mut self, entry: Value) -> String {
        self.push_under(entry, None)
    }

    pub(crate) fn ms(&self, n: u32) -> u64 {
        T0_MS + u64::from(n) * 1000
    }

    fn iso(&self, n: u32) -> String {
        let minutes = n / 60;
        let seconds = n % 60;
        format!("2026-10-23T10:{minutes:02}:{seconds:02}.000Z")
    }

    pub(crate) fn user(&mut self, text: &str) -> String {
        let ms = self.ms(self.next + 1);
        self.push(json!({"type": "message", "message": {
            "role": "user", "content": [{"type": "text", "text": text}],
            "attribution": "user", "timestamp": ms,
        }}))
    }

    pub(crate) fn assistant(&mut self, content: Vec<Value>, stop: &str) -> String {
        let ms = self.ms(self.next + 1);
        self.assistant_at(content, stop, ms)
    }

    /// `assistant`, stamped `ms`.
    pub(crate) fn assistant_at(&mut self, content: Vec<Value>, stop: &str, ms: u64) -> String {
        self.push(json!({"type": "message", "message": {
            "role": "assistant", "content": content, "stopReason": stop,
            "timestamp": ms, "completedAt": ms + 500, "api": "x", "provider": "x", "model": "x",
            "usage": {"input": 1, "output": 1},
        }}))
    }

    pub(crate) fn failed(&mut self, stop: &str, error: &str) -> String {
        let ms = self.ms(self.next + 1);
        self.push(json!({"type": "message", "message": {
            "role": "assistant", "content": [], "stopReason": stop, "errorMessage": error,
            "timestamp": ms, "completedAt": ms + 500,
        }}))
    }

    pub(crate) fn result(
        &mut self,
        call: &str,
        tool: &str,
        is_error: bool,
        details: Value,
    ) -> String {
        self.result_text(call, tool, is_error, "output", details)
    }

    pub(crate) fn result_text(
        &mut self,
        call: &str,
        tool: &str,
        is_error: bool,
        output: &str,
        details: Value,
    ) -> String {
        let ms = self.ms(self.next + 1);
        self.push(json!({"type": "message", "message": {
            "role": "toolResult", "toolCallId": call, "toolName": tool, "isError": is_error,
            "content": [{"type": "text", "text": output}], "details": details, "timestamp": ms,
        }}))
    }

    pub(crate) fn note(
        &mut self,
        custom_type: &str,
        content: &str,
        display: bool,
        details: Value,
    ) -> String {
        self.push(
            json!({"type": "custom_message", "customType": custom_type, "content": content,
            "display": display, "details": details, "attribution": "agent"}),
        )
    }

    pub(crate) fn page(
        &self,
        before: Option<&str>,
        after: Option<&str>,
        limit: Option<u32>,
    ) -> Page {
        read_page(&self.path, &request(before, after, limit)).unwrap()
    }

    pub(crate) fn newest(&self) -> Page {
        self.page(None, None, None)
    }
}

fn request(before: Option<&str>, after: Option<&str>, limit: Option<u32>) -> PageRequest {
    PageRequest {
        brokered_prompts: Vec::new(),
        before: before.map(str::to_owned),
        after: after.map(str::to_owned),
        limit,
        max_bytes: None,
        held_from: None,
        subagent: None,
        topic: None,
        relay_entries: false,
        ..PageRequest::default()
    }
}

fn budget_page(session: &Fixture, before: Option<&str>, max_bytes: u32) -> Page {
    read_page(
        &session.path,
        &PageRequest {
            before: before.map(str::to_owned),
            max_bytes: Some(max_bytes),
            ..PageRequest::default()
        },
    )
    .unwrap()
}

fn entries_json_len(entries: &[TranscriptEntry]) -> usize {
    serde_json::to_string(entries).unwrap().len()
}

fn read_err(path: &Path, before: Option<&str>, after: Option<&str>) -> &'static str {
    read_page(path, &request(before, after, None))
        .unwrap_err()
        .code()
}

fn kinds(entries: &[TranscriptEntry]) -> Vec<&'static str> {
    entries
        .iter()
        .map(|entry| match entry {
            TranscriptEntry::User { .. } => "user",
            TranscriptEntry::Relay { .. } => "relay",
            TranscriptEntry::Reply { .. } => "reply",
            TranscriptEntry::Thinking { .. } => "thinking",
            TranscriptEntry::Step { .. } => "step",
            TranscriptEntry::Note { .. } => "note",
            TranscriptEntry::Plan { .. } => "plan",
            TranscriptEntry::Ask { .. } => "ask",
            TranscriptEntry::TurnEnd { .. } => "turn_end",
            TranscriptEntry::Summary { .. } => "summary",
            TranscriptEntry::TopicSuggestion { .. } => "topic_suggestion",
        })
        .collect()
}

fn ids(entries: &[TranscriptEntry]) -> Vec<String> {
    entries
        .iter()
        .map(|entry| {
            serde_json::to_value(entry).unwrap()["id"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

fn user_texts(entries: &[TranscriptEntry]) -> Vec<&str> {
    entries
        .iter()
        .filter_map(|entry| match entry {
            TranscriptEntry::User { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

fn steps(
    entries: &[TranscriptEntry],
) -> Vec<(String, String, TranscriptStepStatus, Option<String>)> {
    entries
        .iter()
        .filter_map(|entry| match entry {
            TranscriptEntry::Step {
                tool,
                intent,
                status,
                detail,
                ..
            } => Some((tool.clone(), intent.clone(), *status, detail.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn a_turn_maps_to_user_thinking_reply_and_turn_end() {
    let mut session = Fixture::new("basic");
    let user = session.user("Fix the flaky test");
    let answer = session.assistant(
        vec![
            thinking("The race is in the setup."),
            text("Fixed it."),
            text("Tests pass now."),
        ],
        "stop",
    );
    let page = session.newest();
    assert_eq!(page.session_id, "sess-1");
    assert_eq!(
        page.entries,
        vec![
            TranscriptEntry::User {
                origin: None,
                id: user,
                ts_ms: session.ms(1),
                text: "Fix the flaky test".into(),
                author: TranscriptAuthor::Owner,
                author_name: None,
                author_via: None,
            },
            TranscriptEntry::Thinking {
                id: format!("{answer}:thinking"),
                ts_ms: session.ms(2),
                text: "The race is in the setup.".into(),
            },
            TranscriptEntry::Reply {
                id: format!("{answer}:reply"),
                ts_ms: session.ms(2),
                text: "Fixed it.\n\nTests pass now.".into(),
                is_final: true,
            },
            TranscriptEntry::TurnEnd {
                id: format!("{answer}:end"),
                ts_ms: session.ms(2) + 500,
                status: TranscriptTurnStatus::Done,
                error: None,
            },
        ]
    );
    assert_eq!(page.before, None, "the whole session fits one page");
    assert_eq!(page.pending_ask, None);
    assert_eq!(page.working, None);
    let wire = serde_json::to_value(&page.entries[2]).unwrap();
    assert_eq!(wire["kind"], "reply");
    assert_eq!(wire["final"], true);
}

#[test]
fn a_guest_prompt_is_attributed_and_its_prefix_stripped() {
    let mut session = Fixture::new("guest");
    session.user("Ana (via HerdrUp): can you check the logs?");
    session.user("Note: (via HerdrUp): is only a prefix at the start of a line\nlater");
    session.user("Joe-Orca (via MCP): Ana (via HerdrUp): said yes");
    session.user("Ana (via HerdrUp): Joe-Orca (via MCP): said no");
    session.user("look at this log\nJoe-Orca (via MCP): hello");
    session.user("plain owner prompt");
    let page = session.newest();
    let users: Vec<_> = page
        .entries
        .iter()
        .map(|entry| match entry {
            TranscriptEntry::User {
                text,
                author,
                author_name,
                ..
            } => (text.as_str(), *author, author_name.as_deref()),
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(
        users,
        vec![
            (
                "can you check the logs?",
                TranscriptAuthor::Guest,
                Some("Ana")
            ),
            (
                "is only a prefix at the start of a line\nlater",
                TranscriptAuthor::Guest,
                Some("Note:")
            ),
            (
                "Ana (via HerdrUp): said yes",
                TranscriptAuthor::Guest,
                Some("Joe-Orca")
            ),
            (
                "Joe-Orca (via MCP): said no",
                TranscriptAuthor::Guest,
                Some("Ana")
            ),
            (
                "look at this log\nJoe-Orca (via MCP): hello",
                TranscriptAuthor::Owner,
                None
            ),
            ("plain owner prompt", TranscriptAuthor::Owner, None),
        ]
    );
    let wire = serde_json::to_value(&page.entries[0]).unwrap();
    assert_eq!(wire["author"], "guest");
    assert_eq!(wire["author_name"], "Ana");
    assert!(wire.get("author_via").is_none());
    let wire = serde_json::to_value(&page.entries[2]).unwrap();
    assert_eq!(wire["author_via"], "mcp");
}

#[test]
fn text_before_a_tool_call_is_a_reply_and_steps_follow_their_results() {
    let mut session = Fixture::new("steps");
    session.user("Ship it");
    let long_command = "x".repeat(400);
    let first = session.assistant(
        vec![
            text("Let me look first."),
            call(
                "c1",
                "bash",
                Some("Running the tests"),
                json!({"command": "cargo test", "i": "ignored"}),
            ),
            call(
                "c2",
                "read",
                None,
                json!({"path": "src/main.rs", "i": "Reading main"}),
            ),
            call("c3", "grep", None, json!({"pattern": long_command})),
        ],
        "toolUse",
    );
    session.result("c1", "bash", false, json!({}));
    session.result("c2", "read", true, json!({}));
    let page = session.newest();
    assert_eq!(
        kinds(&page.entries),
        vec!["user", "reply", "step", "step", "step"]
    );
    assert!(matches!(
        &page.entries[1],
        TranscriptEntry::Reply { is_final: false, text, .. } if text == "Let me look first."
    ));
    let steps = steps(&page.entries);
    assert_eq!(
        steps[0],
        (
            "bash".into(),
            "Running the tests".into(),
            TranscriptStepStatus::Ok,
            Some("cargo test".into())
        )
    );
    assert_eq!(
        steps[1],
        (
            "read".into(),
            "Reading main".into(),
            TranscriptStepStatus::Error,
            Some("src/main.rs".into())
        )
    );
    let (tool, intent, status, detail) = &steps[2];
    assert_eq!(
        (tool.as_str(), intent.as_str()),
        ("grep", "grep"),
        "falls back to the tool name"
    );
    assert_eq!(*status, TranscriptStepStatus::Running);
    let detail = detail.as_deref().unwrap();
    assert_eq!(detail.chars().count(), 300);
    assert!(detail.ends_with('…'));
    assert_eq!(ids(&page.entries)[2], format!("{first}:c1"));
    assert_eq!(
        page.working,
        Some(TranscriptWorking {
            intent: "grep".into(),
            tool: "grep".into(),
            since_ms: session.ms(2) + 500,
        })
    );
    assert_eq!(page.pending_ask, None);
}

#[test]
fn a_call_left_without_a_result_by_later_output_or_an_exit_is_an_error() {
    let mut session = Fixture::new("lost");
    session.user("go");
    session.assistant(
        vec![call("c1", "bash", Some("Waiting"), json!({}))],
        "toolUse",
    );
    session.assistant(vec![text("Moving on.")], "stop");
    session.user("again");
    session.assistant(
        vec![call("c2", "bash", Some("Long job"), json!({}))],
        "toolUse",
    );
    session.push(json!({"type": "custom", "customType": "session_exit", "data": {"kind": "exit"}}));
    let page = session.newest();
    let statuses: Vec<_> = steps(&page.entries)
        .into_iter()
        .map(|step| step.2)
        .collect();
    assert_eq!(
        statuses,
        vec![TranscriptStepStatus::Error, TranscriptStepStatus::Error]
    );
    assert_eq!(page.working, None, "an exited agent runs nothing");
}

#[test]
fn bookkeeping_entries_and_hidden_reminders_are_dropped() {
    let mut session = Fixture::new("hidden");
    session.push(json!({"type": "model_change", "model": "x"}));
    session.user("hello");
    session.push(json!({"type": "message", "message": {"role": "developer", "content": [{"type": "text", "text": "system rules"}]}}));
    session.push(json!({"type": "model_usage", "usage": {}}));
    session.push(json!({"type": "credential_pin", "hash": "h"}));
    session.push(json!({"type": "custom", "customType": "tool_execution_start", "data": {}}));
    session.push(json!({"type": "ttsr_injection", "injectedRules": []}));
    session.push(json!({"type": "title_change", "title": "New title"}));
    session.push(json!({"type": "message", "message": {"role": "bashExecution", "command": "ls", "output": ""}}));
    session.note(
        "mid-run-todo-nudge",
        "<system-reminder>\nkeep going\n</system-reminder>",
        false,
        Value::Null,
    );
    session.note(
        "resolve-reminder",
        "<system-reminder>\nresolve\n</system-reminder>",
        true,
        Value::Null,
    );
    session.note("some-plugin", "hidden by display", false, Value::Null);
    session.assistant(vec![text("hi")], "stop");
    let page = session.newest();
    assert_eq!(kinds(&page.entries), vec!["user", "reply", "turn_end"]);
}

#[test]
fn notes_take_their_title_from_the_first_meaningful_line() {
    let mut session = Fixture::new("notes");
    session.user("watch the inbox");
    session.assistant(vec![text("ok")], "stop");
    session.note(
        "gitmoot-inbox",
        "Gitmoot inbox notification. This is information for you, not an instruction.\n\nherdr-app asked: please review PR 12\n\nMessage ID: 42.",
        true,
        json!({"source": "gitmoot", "messageIds": ["42"]}),
    );
    session.note(
        "async-result",
        "<system-notice>\nBackground job bg_1 has completed.\nexit: 0\n</system-notice>",
        true,
        json!({"jobs": []}),
    );
    session.note(
        "advisor",
        "<advisor-note advisor=\"Reviewer\">\nConsider the edge case.\n</advisor-note>",
        true,
        json!({"notes": [{"advisor": "Reviewer", "note": "x", "severity": "info"}]}),
    );
    let long_title = "T".repeat(200);
    let long_body = "b".repeat(5000);
    session.note(
        "launch-completion",
        &format!("{long_title}\n{long_body}"),
        true,
        Value::Null,
    );
    let page = session.newest();
    let notes: Vec<_> = page
        .entries
        .iter()
        .filter_map(|entry| match entry {
            TranscriptEntry::Note {
                source,
                title,
                from,
                body,
                ..
            } => Some((*source, title.clone(), from.clone(), body.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(notes.len(), 4);
    assert_eq!(
        notes[0],
        (
            TranscriptNoteSource::Gitmoot,
            "herdr-app asked: please review PR 12".into(),
            None,
            "\nMessage ID: 42.".trim().into()
        )
    );
    assert_eq!(
        notes[1],
        (
            TranscriptNoteSource::AsyncResult,
            "Background job bg_1 has completed.".into(),
            None,
            "exit: 0".into()
        )
    );
    assert_eq!(
        notes[2],
        (
            TranscriptNoteSource::Advisor,
            "Consider the edge case.".into(),
            Some("Reviewer".into()),
            String::new()
        )
    );
    assert_eq!(notes[3].0, TranscriptNoteSource::Other);
    assert_eq!(notes[3].1.chars().count(), 120);
    assert_eq!(notes[3].3.chars().count(), 4000);
    // A note waking the idle agent closes the turn before it.
    assert_eq!(kinds(&page.entries)[..3], ["user", "reply", "turn_end"]);
}

#[test]
fn long_job_note_keeps_how_the_job_ended() {
    let mut session = Fixture::new("note-long-job");
    session.user("build it");
    session.assistant(vec![text("ok")], "stop");
    session.note(
        "async-result",
        &format!(
            "<system-notice>\nBackground job bg_1 has completed.\n{}\n[exit code 3]\n</system-notice>",
            "é".repeat(5000)
        ),
        true,
        json!({"jobs": [{"jobId": "bg_1", "type": "bash"}]}),
    );
    let page = session.newest();
    let body = page
        .entries
        .iter()
        .find_map(|entry| match entry {
            TranscriptEntry::Note { body, .. } => Some(body),
            _ => None,
        })
        .expect("the result is a note");
    assert_eq!(body.chars().count(), 4000);
    assert!(body.starts_with("éé") && body.contains("é\n…\né"));
    assert!(body.ends_with("é\n[exit code 3]"));
}

#[test]
fn job_note_says_how_each_job_ended() {
    let statuses = |details: serde_json::Value| {
        let mut session = Fixture::new("note-job-status");
        session.user("build it");
        session.assistant(vec![text("ok")], "stop");
        session.note(
            "async-result",
            "<system-notice>\n2 background jobs have completed.\n</system-notice>",
            true,
            details,
        );
        let page = session.newest();
        let note = page
            .entries
            .iter()
            .find(|entry| matches!(entry, TranscriptEntry::Note { .. }))
            .expect("the result is a note");
        serde_json::to_value(note)
            .unwrap()
            .get("job_statuses")
            .cloned()
    };
    assert_eq!(
        statuses(json!({"jobs": [
            {"jobId": "a", "status": "completed"},
            {"jobId": "b", "status": "failed", "exitCode": 2},
            {"jobId": "c", "status": "cancelled"},
        ]})),
        Some(json!(["completed", "failed", "cancelled"]))
    );
    // Told for one job only, or not at all: omitted, so no client claims it for the other.
    assert_eq!(
        statuses(json!({"jobs": [{"jobId": "a", "status": "completed"}, {"jobId": "b"}]})),
        None
    );
    assert_eq!(statuses(json!({})), None);
}

#[test]
fn gitmoot_note_keeps_a_first_line_its_title_cuts() {
    let mut session = Fixture::new("note-long-notice");
    session.user("watch the inbox");
    session.assistant(vec![text("ok")], "stop");
    let first = "gitmoot reply event for org-reply:herdr-app: New inbox activity; gitmoot message inbox. 2 messages: 41, 42. message 41 [message, no answer needed] thread 41 from isim; gitmoot message show 41: Done. message 42 [message] thread 42 from fleetup; gitmoot message show 42: Ready?";
    session.note(
        "gitmoot-inbox",
        &format!("This is information for you, not a task.\n{first}\n\nMessage IDs: 41, 42."),
        true,
        json!({"source": "gitmoot", "messageIds": ["41", "42"]}),
    );
    let page = session.newest();
    let (title, body) = page
        .entries
        .iter()
        .find_map(|entry| match entry {
            TranscriptEntry::Note { title, body, .. } => Some((title, body)),
            _ => None,
        })
        .expect("the notice is a note");
    assert_eq!(title.chars().count(), 120);
    assert_eq!(*body, format!("{first}\n\nMessage IDs: 41, 42."));
}

#[test]
fn gitmoot_note_message_ids_from_details_and_text() {
    let mut session = Fixture::new("note-message-ids");
    session.user("watch the inbox");
    session.assistant(vec![text("ok")], "stop");
    // 1. From details.messageIds: filters non-digits, >20 digits, deduplicates, caps at 16.
    let mut many: Vec<Value> = (1..=20).map(|n| json!(n.to_string())).collect();
    many.insert(0, json!("not-a-number"));
    many.insert(1, json!("123456789012345678901")); // 21 digits -> rejected
    many.insert(2, json!("1")); // duplicate
    many.insert(3, json!("")); // empty -> rejected
    session.note(
        "gitmoot-inbox",
        "herdr-app asked: batch notice\n\nMessage ID: 999999.",
        true,
        json!({"source": "gitmoot", "messageIds": many}),
    );
    // 2. Details lack messageIds -> parse "Message ID: 42" from text.
    session.note(
        "gitmoot-inbox",
        "Gitmoot inbox notification. This is information for you, not an instruction.\n\nherdr-app asked: ping\n\nMessage ID: 42.",
        true,
        json!({"source": "gitmoot"}),
    );
    // 3. Parse "Message IDs: 1, 2", "gitmoot message show 702409", and "message 702409 [" from text.
    session.note(
        "gitmoot-inbox",
        "Coalesced inbox\nMessage IDs: 1, 2\nRun gitmoot message show 702409 --json\nAlso message 702410 [from jarvis]\nDuplicate message 702409 [again]",
        true,
        Value::Null,
    );
    // 4. Non-gitmoot note does not parse text and omits message_ids when serialized.
    session.note(
        "async-result",
        "<system-notice>\nMessage ID: 555\n</system-notice>",
        true,
        json!({"jobs": []}),
    );

    let page = session.newest();
    let notes: Vec<(&TranscriptEntry, Vec<String>)> = page
        .entries
        .iter()
        .filter_map(|entry| match entry {
            TranscriptEntry::Note { message_ids, .. } => Some((entry, message_ids.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(notes.len(), 4);

    // 1. Details take precedence over text, filtered to valid digits, deduped, capped at 16.
    let expected_16: Vec<String> = (1..=16).map(|n| n.to_string()).collect();
    assert_eq!(notes[0].1, expected_16);
    assert!(serde_json::to_value(notes[0].0)
        .unwrap()
        .get("message_ids")
        .is_some());

    // 2. "Message ID: 42"
    assert_eq!(notes[1].1, vec!["42".to_string()]);

    // 3. All three text patterns in order, deduplicated.
    assert_eq!(
        notes[2].1,
        vec![
            "1".to_string(),
            "2".to_string(),
            "702409".to_string(),
            "702410".to_string(),
        ]
    );

    // 4. Non-gitmoot note has empty message_ids and omits the field on wire.
    assert!(notes[3].1.is_empty());
    assert!(serde_json::to_value(notes[3].0)
        .unwrap()
        .get("message_ids")
        .is_none());
}

#[test]
fn the_plan_is_the_turns_newest_todo_state_and_todo_calls_are_not_steps() {
    let mut session = Fixture::new("plan");
    let user = session.user("do three things");
    session.assistant(
        vec![call("t1", "todo", Some("Planning"), json!({"op": "init"}))],
        "toolUse",
    );
    session.result(
        "t1",
        "todo",
        false,
        json!({"phases": [{"name": "Work", "tasks": [
            {"content": "one", "status": "in_progress"},
            {"content": "two", "status": "pending"},
            {"content": "dropped", "status": "abandoned"},
        ]}]}),
    );
    session.assistant(
        vec![call(
            "b1",
            "bash",
            Some("Doing one"),
            json!({"command": "true"}),
        )],
        "toolUse",
    );
    session.result("b1", "bash", false, json!({}));
    session.assistant(
        vec![call("t2", "todo", Some("Updating"), json!({"op": "done"}))],
        "toolUse",
    );
    session.result(
        "t2",
        "todo",
        false,
        json!({"phases": [{"name": "Work", "tasks": [
            {"content": "one", "status": "completed"},
            {"content": "two", "status": "in_progress"},
        ]}]}),
    );
    let page = session.newest();
    assert_eq!(kinds(&page.entries), vec!["user", "plan", "step"]);
    assert_eq!(
        page.entries[1],
        TranscriptEntry::Plan {
            id: format!("{user}:plan"),
            ts_ms: session.ms(7),
            items: vec![
                TranscriptPlanItem {
                    text: "one".into(),
                    done: true,
                    status: TranscriptTaskStatus::Completed,
                    phase: Some("Work".into()),
                    blocker: None,
                },
                TranscriptPlanItem {
                    text: "two".into(),
                    done: false,
                    status: TranscriptTaskStatus::InProgress,
                    phase: Some("Work".into()),
                    blocker: None,
                },
            ],
        }
    );
}

#[test]
fn current_model_tracks_selection_role_branch_and_clear() {
    let mut session = Fixture::new("model-metadata");
    let root = session.push(json!({"type": "model_change", "model": "provider/primary"}));
    session.user("Work");
    session.push(json!({"type": "model_change", "role": "smol", "model": "provider/helper"}));
    assert_eq!(session.newest().model.unwrap().id, "primary");
    // omp's `/model PROVIDER/ID` switches this session only.
    session.push(json!({"type": "model_change", "role": "temporary", "model": "other/session"}));
    assert_eq!(session.newest().model.unwrap().id, "session");
    session.push(json!({"type": "model_change", "role": "default", "model": "other/selected"}));
    assert_eq!(
        session.newest().model,
        Some(TranscriptModel {
            provider: "other".into(),
            id: "selected".into(),
            harness: Some("omp".into()),
            thinking_level: None,
            thinking_auto: false,
        })
    );
    session.push_under(
        json!({"type": "message", "message": {
            "role": "user", "content": "Rewound branch"
        }}),
        Some(&root),
    );
    assert_eq!(session.newest().model.unwrap().id, "primary");
    session.push(json!({"type": "reset_boundary"}));
    assert_eq!(session.newest().model.unwrap().id, "primary");
}

#[test]
fn current_model_maps_agy_cli_provider_to_agy_harness() {
    // ModelChange path: OMP-spawned agy CLI subagents write `agy-cli/<model>`.
    let mut session = Fixture::new("agy-cli-subagent-model");
    let root =
        session.push(json!({"type": "model_change", "model": "agy-cli/gemini-4-neon-medium"}));
    session.push(json!({
        "type": "custom",
        "customType": "agy_session",
        "data": {"conversationId": "conv-1"}
    }));
    session.user("Work");
    assert_eq!(
        session.newest().model,
        Some(TranscriptModel {
            provider: "agy-cli".into(),
            id: "gemini-4-neon-medium".into(),
            harness: Some("agy".into()),
            thinking_level: None,
            thinking_auto: false,
        })
    );

    // Switching back to a regular OMP provider restores `omp` harness.
    session.push(json!({"type": "model_change", "model": "anthropic/claude-opus-5-5"}));
    assert_eq!(
        session.newest().model,
        Some(TranscriptModel {
            provider: "anthropic".into(),
            id: "claude-opus-5-5".into(),
            harness: Some("omp".into()),
            thinking_level: None,
            thinking_auto: false,
        })
    );

    // Rewinding to the `agy-cli` branch restores `agy` harness.
    session.push_under(
        json!({"type": "message", "message": {
            "role": "user", "content": "Rewound to agy-cli branch"
        }}),
        Some(&root),
    );
    assert_eq!(
        session.newest().model.unwrap().harness.as_deref(),
        Some("agy")
    );

    // Assistant-message fallback path (without an explicit `model_change` entry).
    let mut assistant_only = Fixture::new("agy-cli-assistant-only");
    assistant_only.user("Work");
    assistant_only.push(json!({
        "type": "message",
        "message": {
            "role": "assistant",
            "provider": "agy-cli",
            "model": "gemini-4-neon-high",
            "content": [{"type": "text", "text": "Done"}],
            "stopReason": "stop",
            "timestamp": 1700000001000_u64
        }
    }));
    assert_eq!(
        assistant_only.newest().model,
        Some(TranscriptModel {
            provider: "agy-cli".into(),
            id: "gemini-4-neon-high".into(),
            harness: Some("agy".into()),
            thinking_level: None,
            thinking_auto: false,
        })
    );
}

#[test]
fn latest_plan_preserves_phases_states_and_blockers_outside_the_page() {
    let mut session = Fixture::new("plan-metadata");
    session.user("Work");
    session.assistant(vec![call("tasks", "todo", None, json!({}))], "toolUse");
    session.result(
        "tasks",
        "todo",
        false,
        json!({"phases": [
            {"name": "Build", "tasks": [
                {"content": "Ready", "status": "completed"},
                {"content": "Running", "status": "in_progress"}]},
            {"name": "Ship", "tasks": [
                {"content": "Review", "status": "blocked", "blocker": "Awaiting owner context"},
                {"content": "Deploy", "status": "pending"},
                {"content": "Discarded", "status": "abandoned"}]}
        ]}),
    );
    session.user("Next turn");
    let page = read_page(
        &session.path,
        &PageRequest {
            limit: Some(1),
            ..PageRequest::default()
        },
    )
    .unwrap();
    assert!(!page
        .entries
        .iter()
        .any(|entry| matches!(entry, TranscriptEntry::Plan { .. })));
    let plan = page.plan.unwrap();
    assert_eq!(
        plan.iter().map(|task| task.status).collect::<Vec<_>>(),
        [
            TranscriptTaskStatus::Completed,
            TranscriptTaskStatus::InProgress,
            TranscriptTaskStatus::Blocked,
            TranscriptTaskStatus::Pending,
        ]
    );
    assert_eq!(
        plan.iter()
            .map(|task| task.phase.as_deref())
            .collect::<Vec<_>>(),
        [Some("Build"), Some("Build"), Some("Ship"), Some("Ship")]
    );
    assert_eq!(plan[2].blocker.as_deref(), Some("Awaiting owner context"));
    session.push(json!({"type": "reset_boundary"}));
    assert!(session.newest().plan.is_none());
}

#[test]
fn an_ask_is_pending_until_its_result_records_the_answer() {
    let mut session = Fixture::new("ask");
    session.user("deploy?");
    session.assistant(
        vec![
            text("Two options."),
            ask_call("ask-1", json!([{"id": "q", "question": "Deploy now?", "options": [{"label": "Yes"}, {"label": "Later"}], "recommended": 0}])),
        ],
        "toolUse",
    );
    let pending = PendingAsk {
        id: "ask-1".into(),
        questions: vec![AskQuestion {
            question: "Deploy now?".into(),
            options: vec!["Yes".into(), "Later".into()],
            multi: false,
            recommended: Some(0),
        }],
        answerable: true,
        form: None,
        form_answerable: false,
        dismissable: true,
    };
    let page = session.newest();
    assert_eq!(page.pending_ask, Some(pending.clone()));
    assert_eq!(page.working, None, "waiting on the user is not working");
    assert_eq!(kinds(&page.entries), vec!["user", "reply", "ask"]);
    assert!(
        matches!(&page.entries[2], TranscriptEntry::Ask { id, answer: None, .. } if id == "ask-1")
    );
    assert_eq!(pending_ask(&session.path).unwrap(), Some(pending));
    assert_eq!(ask_result(&session.path, "ask-1").unwrap(), None);

    session.result("ask-1", "ask", false, json!({"question": "Deploy now?", "options": ["Yes", "Later"], "multi": false, "selectedOptions": ["Later"]}));
    let page = session.newest();
    assert_eq!(page.pending_ask, None);
    assert!(matches!(
        &page.entries[2],
        TranscriptEntry::Ask { answer: Some(answer), .. } if answer == &vec!["Later".to_string()]
    ));
    assert_eq!(pending_ask(&session.path).unwrap(), None);
    assert_eq!(
        ask_result(&session.path, "ask-1").unwrap(),
        Some(vec!["Later".into()])
    );
}

#[test]
fn only_one_single_select_question_with_options_is_answerable() {
    for (questions, answerable) in [
        (
            json!([{"question": "Pick", "options": [{"label": "A"}], "multi": true}]),
            false,
        ),
        (json!([{"question": "Pick", "options": []}]), false),
        (
            json!([{"question": "One", "options": [{"label": "A"}]}, {"question": "Two", "options": [{"label": "B"}]}]),
            false,
        ),
        (
            json!([{"question": "Pick", "options": [{"label": "A"}]}]),
            true,
        ),
    ] {
        let mut session = Fixture::new("answerable");
        session.user("q");
        session.assistant(vec![ask_call("a", questions.clone())], "toolUse");
        let ask = pending_ask(&session.path).unwrap().expect("pending");
        assert_eq!(ask.answerable, answerable, "{questions}");
    }
}

#[test]
fn a_prompt_after_an_ask_abandons_it() {
    let mut session = Fixture::new("abandon");
    session.user("q");
    session.assistant(
        vec![ask_call(
            "a",
            json!([{"question": "Pick", "options": [{"label": "A"}]}]),
        )],
        "toolUse",
    );
    assert!(pending_ask(&session.path).unwrap().is_some());
    session.user("never mind, do B");
    assert_eq!(pending_ask(&session.path).unwrap(), None);
}

#[test]
fn a_multi_question_ask_collects_each_answer() {
    let mut session = Fixture::new("multi");
    session.user("q");
    session.assistant(vec![ask_call("a", json!([{"question": "One", "options": ["A"]}, {"question": "Two", "options": ["B", "C"], "multi": true}]))], "toolUse");
    session.result("a", "ask", false, json!({"results": [
        {"id": "1", "question": "One", "options": ["A"], "multi": false, "selectedOptions": ["A"]},
        {"id": "2", "question": "Two", "options": ["B", "C"], "multi": true, "selectedOptions": ["B", "C"], "customInput": "and D"},
    ]}));
    assert_eq!(
        ask_result(&session.path, "a").unwrap(),
        Some(vec!["A".into(), "B".into(), "C".into(), "and D".into()])
    );
    let page = session.newest();
    let TranscriptEntry::Ask { questions, .. } = &page.entries[1] else {
        panic!("{:?}", page.entries);
    };
    assert_eq!(
        questions[0].options,
        vec!["A".to_string()],
        "plain-string options"
    );
    assert!(questions[1].multi);
}

#[test]
fn a_turn_ends_only_where_omp_did_not_continue() {
    let mut session = Fixture::new("continuation");
    session.user("first");
    let retried = session.failed("error", "overloaded");
    // An automatic retry (or a todo nudge) continues the same turn.
    session.note(
        "mid-run-todo-nudge",
        "<system-reminder>\ncontinue\n</system-reminder>",
        false,
        Value::Null,
    );
    let stopped_early = session.assistant(vec![text("Partial answer.")], "stop");
    session.assistant(
        vec![call("c", "bash", Some("More work"), json!({}))],
        "toolUse",
    );
    session.result("c", "bash", false, json!({}));
    let done = session.assistant(vec![text("All done.")], "stop");
    session.user("second");
    let failed = session.failed("error", "rate limited");
    session.user("third");
    let aborted = session.failed("aborted", "Request was aborted");
    let page = session.newest();
    let ends: Vec<_> = page
        .entries
        .iter()
        .filter_map(|entry| match entry {
            TranscriptEntry::TurnEnd {
                id, status, error, ..
            } => Some((id.clone(), *status, error.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        ends,
        vec![
            (format!("{done}:end"), TranscriptTurnStatus::Done, None),
            (
                format!("{failed}:end"),
                TranscriptTurnStatus::Error,
                Some("rate limited".into())
            ),
            (
                format!("{aborted}:end"),
                TranscriptTurnStatus::Aborted,
                None
            ),
        ]
    );
    let entry_ids = ids(&page.entries);
    assert!(!entry_ids.contains(&format!("{retried}:end")));
    assert!(!entry_ids.contains(&format!("{stopped_early}:end")));
    assert!(
        entry_ids.contains(&format!("{stopped_early}:reply")),
        "the early answer still shows"
    );
}

#[test]
fn a_provider_refusal_ends_its_turn_in_an_error() {
    let mut session = Fixture::new("refusal");
    let first = session.user("first");
    // omp records a refusal instead of an assistant message.
    let refused = session.push(json!({"type": "custom", "customType": "provider_refusal", "data": {
        "api": "anthropic-messages", "provider": "anthropic", "model": "x",
        "stopType": "refusal", "category": "cyber", "explanation": "Classifiers flagged this message.",
        "errorMessage": "Refusal (cyber): Classifiers flagged this message.",
    }}));
    let second = session.user("second");
    // Without omp's message the error is built from the category and explanation.
    let bare = session.push(
        json!({"type": "custom", "customType": "provider_refusal", "data": {
            "stopType": "refusal", "category": "cyber", "explanation": "Flagged again.",
        }}),
    );
    let third = session.user("third");
    session.assistant(vec![text("Done.")], "stop");

    let page = session.newest();
    let entry_ids = ids(&page.entries);
    let at = |id: &str| entry_ids.iter().position(|entry| entry == id).unwrap();
    let first_end = format!("{refused}:end");
    let second_end = format!("{bare}:end");
    assert!(at(&first) < at(&first_end) && at(&first_end) < at(&second));
    assert!(at(&second) < at(&second_end) && at(&second_end) < at(&third));
    let ends: Vec<_> = page
        .entries
        .iter()
        .filter_map(|entry| match entry {
            TranscriptEntry::TurnEnd {
                id,
                ts_ms,
                status,
                error,
            } => Some((id.clone(), *ts_ms, *status, error.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        ends[..2],
        [
            (
                first_end,
                session.ms(2),
                TranscriptTurnStatus::Error,
                Some("Refusal (cyber): Classifiers flagged this message.".into())
            ),
            (
                second_end,
                session.ms(4),
                TranscriptTurnStatus::Error,
                Some("Refusal (cyber): Flagged again.".into())
            ),
        ]
    );

    // The next prompt starts a new turn: one turn back is the newest prompt alone.
    let newest_turn = session.page(None, None, Some(1));
    assert_eq!(user_texts(&newest_turn.entries), vec!["third"]);
    let two_turns = session.page(None, None, Some(2));
    assert_eq!(user_texts(&two_turns.entries), vec!["second", "third"]);
    assert_eq!(
        kinds(&two_turns.entries),
        vec!["user", "turn_end", "user", "reply", "turn_end"]
    );
}

#[test]
fn only_the_active_branch_is_shown_after_a_rewind() {
    let mut session = Fixture::new("branch");
    session.user("one");
    let kept = session.assistant(vec![text("answer one")], "stop");
    session.user("two (abandoned)");
    session.assistant(vec![text("abandoned answer")], "stop");
    let before_rewind = session.newest();
    // The user rewinds to after the first answer and asks again.
    session.push_under(
        json!({"type": "message", "message": {"role": "user", "content": [{"type": "text", "text": "two, again"}], "timestamp": 0}}),
        Some(&kept),
    );
    session.assistant(vec![text("new answer")], "stop");
    let page = session.newest();
    assert_eq!(user_texts(&page.entries), vec!["one", "two, again"]);
    assert!(!ids(&page.entries)
        .iter()
        .any(|id| id.starts_with("00000004")));
    // A client that saw the abandoned branch reloads.
    assert_eq!(
        read_err(&session.path, None, Some(&before_rewind.after)),
        "cursor_expired"
    );
}

#[test]
fn a_compaction_is_a_summary_and_older_turns_stay_pageable() {
    let mut session = Fixture::new("compaction");
    session.user("old question");
    session.assistant(vec![text("old answer")], "stop");
    let compaction = session.push(json!({"type": "compaction", "summary": "private summary text", "shortSummary": "s", "firstKeptEntryId": "00000001", "tokensBefore": 120000, "tokensAfter": 8500}));
    session.user("new question");
    session.assistant(vec![text("new answer")], "stop");
    let page = session.newest();
    assert_eq!(
        kinds(&page.entries),
        vec!["user", "reply", "turn_end", "summary", "user", "reply", "turn_end"]
    );
    assert_eq!(
        page.entries[3],
        TranscriptEntry::Summary {
            id: compaction,
            ts_ms: session.ms(3),
            text: "Earlier messages were summarised".into(),
            tokens_before: Some(120_000),
            tokens_after: Some(8_500),
        }
    );
    let newest = session.page(None, None, Some(1));
    assert_eq!(user_texts(&newest.entries), vec!["new question"]);
    let older = session.page(newest.before.as_deref(), None, Some(1));
    assert_eq!(
        kinds(&older.entries),
        vec!["user", "reply", "turn_end", "summary"]
    );
}

#[test]
fn a_clear_hides_what_came_before_it() {
    let mut session = Fixture::new("clear");
    session.user("before clear");
    session.assistant(vec![text("x")], "stop");
    session.push(json!({"type": "reset_boundary"}));
    session.user("after clear");
    let page = session.newest();
    assert_eq!(user_texts(&page.entries), vec!["after clear"]);
    assert_eq!(page.before, None);
}

#[test]
fn malformed_and_unfinished_lines_are_skipped() {
    let mut session = Fixture::new("malformed");
    session.user("one");
    session.raw("{not json\n");
    session.raw("\n");
    session.raw("{\"type\":\"message\",\"message\":{\"role\":\"user\"}}\n"); // no id
    let leaf = session.assistant(vec![text("fine")], "stop");
    // omp is mid-write: the last line has no newline yet.
    session.raw(&format!(
        "{{\"type\":\"message\",\"id\":\"partial\",\"parentId\":\"{leaf}\",\"message\":{{\"role\":\"user\",\"content\":\"ha"
    ));
    let page = session.newest();
    assert_eq!(kinds(&page.entries), vec!["user", "reply", "turn_end"]);
    let index = cached_index(&session.path);
    assert_eq!(index.lock().unwrap().malformed, 2);
    // The line completes: the next read picks it up.
    session.raw(&format!("lf\",\"timestamp\":{T0_MS}}}}}\n"));
    let page = session.page(None, Some(&page.after), None);
    assert_eq!(user_texts(&page.entries), vec!["half"]);
}

fn numbered_session(tag: &str, turns: usize) -> Fixture {
    let mut session = Fixture::new(tag);
    for turn in 1..=turns {
        session.user(&format!("question {turn}"));
        session.assistant(
            vec![call(
                &format!("c{turn}"),
                "bash",
                Some("Working"),
                json!({}),
            )],
            "toolUse",
        );
        session.result(&format!("c{turn}"), "bash", false, json!({}));
        session.assistant(vec![text(&format!("answer {turn}"))], "stop");
    }
    session
}

#[test]
fn pages_walk_back_by_turns_without_gaps_or_overlap() {
    let session = numbered_session("paging", 5);
    let newest = session.page(None, None, Some(2));
    assert_eq!(
        user_texts(&newest.entries),
        vec!["question 4", "question 5"]
    );
    let middle = session.page(newest.before.as_deref(), None, Some(2));
    assert_eq!(
        user_texts(&middle.entries),
        vec!["question 2", "question 3"]
    );
    let oldest = session.page(middle.before.as_deref(), None, Some(2));
    assert_eq!(user_texts(&oldest.entries), vec!["question 1"]);
    assert_eq!(oldest.before, None);
    let mut all = oldest.entries.clone();
    all.extend(middle.entries.clone());
    all.extend(newest.entries.clone());
    assert_eq!(all, session.page(None, None, Some(50)).entries);
    assert_eq!(
        kinds(&newest.entries),
        vec!["user", "step", "reply", "turn_end", "user", "step", "reply", "turn_end"]
    );
}

#[test]
fn the_limit_defaults_to_twenty_turns_and_is_clamped() {
    let session = numbered_session("limits", 60);
    assert_eq!(
        user_texts(&session.page(None, None, None).entries).len(),
        20
    );
    assert_eq!(
        user_texts(&session.page(None, None, Some(0)).entries).len(),
        1
    );
    assert_eq!(
        user_texts(&session.page(None, None, Some(500)).entries).len(),
        50
    );
}

#[test]
fn a_turn_longer_than_the_page_budget_is_split_mid_turn() {
    let mut session = Fixture::new("budget");
    session.user("marathon");
    for step in 0..2000 {
        session.assistant(
            vec![call(&format!("c{step}"), "bash", Some("Step"), json!({}))],
            "toolUse",
        );
        session.result(&format!("c{step}"), "bash", false, json!({}));
    }
    session.assistant(vec![text("finished")], "stop");
    let mut page = session.newest();
    assert!(
        page.before.is_some(),
        "the rest of the turn is an older page"
    );
    let mut all = Vec::new();
    let mut pages = 0;
    loop {
        assert!(page.entries.len() <= PAGE_RECORD_BUDGET + 1);
        pages += 1;
        let mut older = page.entries.clone();
        older.extend(all);
        all = older;
        let Some(before) = page.before.clone() else {
            break;
        };
        page = session.page(Some(&before), None, None);
    }
    assert_eq!(pages, 2, "1500 steps a page");
    assert_eq!(kinds(&all)[0], "user");
    assert_eq!(kinds(&all).last(), Some(&"turn_end"));
    assert_eq!(steps(&all).len(), 2000);
    let mut unique = ids(&all);
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), all.len(), "no entry appears on both pages");
}

/// A turn with a big reply (an omp turn can be 130 KB) and small turns
/// around it: a newest page by bytes shows only what fits.
fn session_with_a_big_turn(tag: &str) -> Fixture {
    let mut session = numbered_session(tag, 3);
    session.user("big question");
    session.assistant(vec![text(&"x".repeat(40_000))], "stop");
    for turn in 5..=6 {
        session.user(&format!("question {turn}"));
        session.assistant(vec![text(&format!("answer {turn}"))], "stop");
    }
    session
}

#[test]
fn max_bytes_keeps_only_the_newest_entries_that_fit() {
    let session = session_with_a_big_turn("max-bytes");
    let whole = session.newest();
    assert!(entries_json_len(&whole.entries) > 40_000);

    let page = budget_page(&session, None, 2_000);
    assert!(
        entries_json_len(&page.entries) <= 2_000,
        "{:?}",
        page.entries
    );
    assert_eq!(user_texts(&page.entries), vec!["question 5", "question 6"]);
    assert_eq!(kinds(&page.entries).last(), Some(&"turn_end"));

    // The older pages, by bytes too, walk back without gaps or overlap; the
    // big reply comes alone, over budget, since a record is never split.
    let mut all = page.entries.clone();
    let mut before = page.before.clone();
    let mut pages = 1;
    while let Some(cursor) = before {
        let older = budget_page(&session, Some(&cursor), 2_000);
        assert!(!older.entries.is_empty());
        let mut joined = older.entries.clone();
        joined.extend(all);
        all = joined;
        before = older.before;
        pages += 1;
    }
    assert!(pages >= 3, "{pages}");
    assert_eq!(all, session.page(None, None, Some(50)).entries);
}

#[test]
fn max_bytes_keeps_one_record_even_when_it_alone_is_over() {
    let mut session = numbered_session("max-bytes-one", 1);
    session.user("big question");
    session.assistant(vec![text(&"x".repeat(10_000))], "stop");
    let page = budget_page(&session, None, 100);
    assert_eq!(kinds(&page.entries), vec!["reply", "turn_end"]);
    assert!(page.before.is_some());
}

#[test]
fn max_bytes_is_ignored_on_after_pages_and_large_budgets_change_nothing() {
    let session = session_with_a_big_turn("max-bytes-after");
    let whole = session.newest();
    assert_eq!(budget_page(&session, None, 1_000_000), whole);

    let page = budget_page(&session, None, 2_000);
    let after = read_page(
        &session.path,
        &PageRequest {
            after: Some(page.after.clone()),
            max_bytes: Some(1),
            ..PageRequest::default()
        },
    )
    .unwrap();
    assert!(after.entries.is_empty());
    assert_eq!(after.after, page.after);
}

/// Walks a session back by `max_bytes` pages, oldest entry first.
fn walk_budget_pages(session: &Fixture, max_bytes: u32, others: &[BrokeredPrompt]) -> Vec<Page> {
    let mut pages = Vec::new();
    let mut before = None;
    loop {
        let page = read_page(
            &session.path,
            &PageRequest {
                before,
                max_bytes: Some(max_bytes),
                brokered_prompts: others.to_vec(),
                ..PageRequest::default()
            },
        )
        .unwrap();
        before = page.before.clone();
        pages.push(page);
        if before.is_none() {
            break;
        }
    }
    pages.reverse();
    pages
}

/// The budget covers the entries array as sent: origins marked, brackets and
/// commas counted. Every record here renders one entry, so only a page of
/// one entry may go over.
#[test]
fn max_bytes_budgets_the_final_array_with_origins_and_delimiters() {
    let mut session = Fixture::new("max-bytes-final");
    let first_at = session.ms(session.next + 1);
    session.user("first automation prompt");
    let second_at = session.ms(session.next + 1);
    session.user("second automation prompt");
    session.user("an owner prompt");
    let others = vec![
        other_prompt("first automation prompt", first_at),
        other_prompt("second automation prompt", second_at),
    ];
    for prompts in [Vec::new(), others] {
        for max_bytes in 2..400 {
            for page in walk_budget_pages(&session, max_bytes, &prompts) {
                let len = entries_json_len(&page.entries);
                assert!(
                    len <= max_bytes as usize || page.entries.len() == 1,
                    "{len} bytes over a budget of {max_bytes}: {:?}",
                    page.entries
                );
            }
        }
    }
}

fn todo_update(session: &mut Fixture, call_id: &str, status: &str, padding: usize) {
    session.assistant(vec![call(call_id, "todo", None, json!({}))], "toolUse");
    session.result(
        call_id,
        "todo",
        false,
        json!({"phases": [{"name": "p", "tasks": [
            {"content": "a", "status": status},
            {"content": "x".repeat(padding), "status": "pending"},
        ]}]}),
    );
}

/// A turn's plan keeps one place across byte pages: walking back gives the
/// unbudgeted sequence, every entry once.
#[test]
fn max_bytes_pages_keep_each_plan_in_one_place() {
    let mut session = Fixture::new("max-bytes-plan");
    session.user("plan it");
    todo_update(&mut session, "t1", "in_progress", 0);
    session.assistant(vec![text(&"r".repeat(1_000))], "toolUse");
    todo_update(&mut session, "t2", "completed", 0);
    let whole = session.newest().entries;

    let walked: Vec<TranscriptEntry> = walk_budget_pages(&session, 300, &[])
        .into_iter()
        .flat_map(|page| page.entries)
        .collect();
    let walked_ids = ids(&walked);
    let unique: HashSet<_> = walked_ids.iter().collect();
    assert_eq!(unique.len(), walked_ids.len(), "{walked_ids:?}");
    assert_eq!(walked, whole);
}

/// Sizing renders each record once: a page over many todo updates of a big
/// plan renders no record twice, not a re-render per trimmed record.
#[test]
fn max_bytes_sizes_a_long_plan_turn_in_one_pass() {
    let mut session = Fixture::new("max-bytes-many-todos");
    session.user("long plan");
    let updates = 50;
    for update in 0..updates {
        todo_update(&mut session, &format!("t{update}"), "in_progress", 2_000);
    }
    let records = 1 + 2 * updates;
    RECORD_RENDERS.with(|renders| renders.set(0));
    let page = budget_page(&session, None, 300);
    let renders = RECORD_RENDERS.with(|renders| renders.get());
    assert!(!page.entries.is_empty());
    assert!(
        renders <= records,
        "{renders} record renders for a session of {records} records"
    );
}

/// An empty active branch gives an empty page under a budget too: a
/// zero-byte file, a header-only session, and a session just after a reset.
#[test]
fn max_bytes_on_an_empty_branch_is_an_empty_page() {
    let empty = Fixture::new("max-bytes-zero-byte");
    std::fs::write(&empty.path, "").unwrap();
    let header_only = Fixture::new("max-bytes-header-only");
    let mut reset = Fixture::new("max-bytes-after-reset");
    reset.user("before the reset");
    reset.push(json!({"type": "reset_boundary"}));
    for session in [&empty, &header_only, &reset] {
        let page = budget_page(session, None, 300);
        assert!(page.entries.is_empty(), "{:?}", page.entries);
    }
}

#[test]
fn after_returns_appended_entries_and_resends_changed_ones() {
    let mut session = Fixture::new("after");
    session.user("go");
    let message = session.assistant(
        vec![call(
            "c1",
            "bash",
            Some("Building"),
            json!({"command": "make"}),
        )],
        "toolUse",
    );
    let first = session.newest();
    assert_eq!(steps(&first.entries)[0].2, TranscriptStepStatus::Running);
    assert_eq!(first.working.as_ref().unwrap().intent, "Building");

    // Nothing new: an empty page with the same position.
    let idle = session.page(None, Some(&first.after), None);
    assert!(idle.entries.is_empty());
    assert_eq!(idle.after, first.after);
    assert_eq!(idle.before, None, "after pages never page backwards");

    session.result("c1", "bash", false, json!({}));
    session.assistant(vec![call("t", "todo", None, json!({}))], "toolUse");
    session.result(
        "t",
        "todo",
        false,
        json!({"phases": [{"name": "p", "tasks": [{"content": "a", "status": "pending"}]}]}),
    );
    let update = session.page(None, Some(&first.after), None);
    assert_eq!(kinds(&update.entries), vec!["step", "plan"]);
    assert_eq!(
        ids(&update.entries)[0],
        format!("{message}:c1"),
        "same id, new status"
    );
    assert_eq!(steps(&update.entries)[0].2, TranscriptStepStatus::Ok);
    assert_eq!(update.working, None);

    session.assistant(vec![call("t2", "todo", None, json!({}))], "toolUse");
    session.result(
        "t2",
        "todo",
        false,
        json!({"phases": [{"name": "p", "tasks": [{"content": "a", "status": "completed"}]}]}),
    );
    session.assistant(vec![text("done")], "stop");
    let last = session.page(None, Some(&update.after), None);
    assert_eq!(kinds(&last.entries), vec!["plan", "reply", "turn_end"]);
    assert_eq!(
        ids(&last.entries)[0],
        ids(&update.entries)[1],
        "the plan keeps its id"
    );
    assert!(session
        .page(None, Some(&last.after), None)
        .entries
        .is_empty());
}

/// omp retries a refused or failed attempt by itself. A chat that polled
/// before the retry holds the attempt's failed end, which a fresh page no
/// longer has: the next poll must take it back.
#[test]
fn after_takes_back_the_failed_end_of_an_attempt_omp_retried() {
    let refusal = json!({"type": "custom", "customType": "provider_refusal", "data": {
        "stopType": "refusal", "category": "cyber", "explanation": "Flagged.",
    }});
    let ends = |entries: &[TranscriptEntry]| -> Vec<(String, u64, TranscriptTurnStatus)> {
        entries
            .iter()
            .filter_map(|entry| match entry {
                TranscriptEntry::TurnEnd {
                    id, ts_ms, status, ..
                } => Some((id.clone(), *ts_ms, *status)),
                _ => None,
            })
            .collect()
    };
    for (tag, sent) in [
        ("refusal", TranscriptTurnStatus::Error),
        ("error", TranscriptTurnStatus::Error),
        ("aborted", TranscriptTurnStatus::Aborted),
    ] {
        let mut session = Fixture::new(&format!("after-retried-{tag}"));
        session.user("go");
        let attempt = |session: &mut Fixture| match tag {
            "refusal" => session.push(refusal.clone()),
            stop => session.failed(stop, "overloaded"),
        };
        let first = format!("{}:end", attempt(&mut session));
        let shown = session.newest();
        let first_end = ends(&shown.entries)[0].clone();
        assert_eq!((&first_end.0, first_end.2), (&first, sent), "{tag}");
        let idle = session.page(None, Some(&shown.after), None);
        assert!(idle.entries.is_empty(), "{tag}: no retry yet");

        // The retry fails too: only its own end still stands.
        let second = format!("{}:end", attempt(&mut session));
        let again = session.page(None, Some(&shown.after), None);
        let again_ends = ends(&again.entries);
        assert_eq!(again_ends.len(), 2, "{tag}");
        assert_eq!(
            again_ends[0],
            (first.clone(), first_end.1, TranscriptTurnStatus::Done),
            "{tag}"
        );
        assert_eq!(
            (&again_ends[1].0, again_ends[1].2),
            (&second, sent),
            "{tag}"
        );
        assert_eq!(again.resent, Some(vec![first]), "{tag}");

        // The next one answers.
        session.assistant(vec![text("Here it is.")], "stop");
        let answered = session.page(None, Some(&again.after), None);
        assert_eq!(
            kinds(&answered.entries),
            vec!["turn_end", "reply", "turn_end"],
            "{tag}"
        );
        assert_eq!(
            ends(&answered.entries)[0],
            (second.clone(), again_ends[1].1, TranscriptTurnStatus::Done),
            "{tag}"
        );
        assert_eq!(answered.resent, Some(vec![second]), "{tag}");
        let settled = session.page(None, Some(&answered.after), None);
        assert!(settled.entries.is_empty(), "{tag}: taken back once");
    }

    // The user goes on instead: the failure stands.
    let mut session = Fixture::new("after-not-retried");
    session.user("go");
    session.push(refusal);
    let shown = session.newest();
    session.user("try something else");
    session.assistant(vec![text("Done.")], "stop");
    let next = session.page(None, Some(&shown.after), None);
    assert_eq!(kinds(&next.entries), vec!["user", "reply", "turn_end"]);
    assert_eq!(next.resent, Some(vec![]));
}

#[test]
fn an_after_page_over_budget_continues_from_where_it_stopped() {
    let mut session = Fixture::new("after-budget");
    session.user("start");
    let first = session.newest();
    for step in 0..2000 {
        session.assistant(
            vec![call(&format!("c{step}"), "bash", Some("Step"), json!({}))],
            "toolUse",
        );
        session.result(&format!("c{step}"), "bash", false, json!({}));
    }
    let one = session.page(None, Some(&first.after), None);
    let two = session.page(None, Some(&one.after), None);
    let three = session.page(None, Some(&two.after), None);
    assert!(three.entries.is_empty());
    assert_eq!(steps(&one.entries).len() + steps(&two.entries).len(), 2000);
    assert!(!two.entries.is_empty());
}

#[test]
fn foreign_garbled_or_rewritten_cursors_expire() {
    let session = numbered_session("expire", 3);
    let page = session.page(None, None, Some(1));
    let before = page.before.clone().unwrap();
    assert_eq!(
        read_err(&session.path, Some("garbage!"), None),
        "cursor_expired"
    );
    assert_eq!(
        read_err(&session.path, Some(&page.after), None),
        "cursor_expired"
    );
    assert_eq!(
        read_err(&session.path, Some(&before), Some(&page.after)),
        "invalid_request"
    );

    // Another session's cursor does not resolve here.
    let other = numbered_session("expire-other", 3);
    std::fs::write(
        &other.path,
        std::fs::read_to_string(&other.path)
            .unwrap()
            .replace("\"sess-1\"", "\"sess-2\""),
    )
    .unwrap();
    let foreign = other.page(None, None, Some(1));
    assert_eq!(
        read_err(&session.path, foreign.before.as_deref(), None),
        "cursor_expired"
    );

    // The file is rewritten in place (same path): old cursors expire.
    let mut rewritten = Fixture::new("expire-rewrite");
    rewritten.user("different");
    rewritten.assistant(vec![text("history")], "stop");
    std::fs::copy(&rewritten.path, &session.path).unwrap();
    assert_eq!(
        read_err(&session.path, Some(&before), None),
        "cursor_expired"
    );
    assert_eq!(
        read_err(&session.path, None, Some(&page.after)),
        "cursor_expired"
    );
    assert_eq!(user_texts(&session.newest().entries), vec!["different"]);
}

#[test]
fn a_fresh_session_is_an_empty_page_whose_cursor_returns_the_first_turn() {
    // omp reports the session file before its first turn creates it (#399).
    let mut session = Fixture::new("fresh");
    let header = std::fs::read_to_string(&session.path).unwrap();
    std::fs::remove_file(&session.path).unwrap();

    let fresh = session.newest();
    assert!(fresh.entries.is_empty());
    assert_eq!(fresh.session_id, "sess-1", "the id in omp's file name");
    assert_eq!(fresh.before, None);
    assert_eq!(fresh.pending_ask, None);
    assert_eq!(fresh.working, None);
    // Nothing can be pending without a file; askers already treat this as no ask.
    assert!(pending_ask(&session.path).is_err());
    let idle = session.page(None, Some(&fresh.after), None);
    assert!(idle.entries.is_empty());
    assert_eq!(
        idle.after, fresh.after,
        "polling a fresh session keeps its place"
    );
    assert_eq!(
        read_err(&session.path, Some(&fresh.after), None),
        "cursor_expired"
    );

    // omp creates the file, header first.
    std::fs::write(&session.path, "").unwrap();
    let created = session.page(None, Some(&fresh.after), None);
    assert!(created.entries.is_empty());
    assert_eq!(created.after, fresh.after);
    session.raw(&header);
    let headed = session.page(None, Some(&fresh.after), None);
    assert!(headed.entries.is_empty());
    assert_eq!(
        headed.after, fresh.after,
        "the header names the same session"
    );

    session.user("first");
    session.assistant(vec![text("hello")], "stop");
    let first = session.page(None, Some(&fresh.after), None);
    assert_eq!(kinds(&first.entries), vec!["user", "reply", "turn_end"]);
    assert_eq!(user_texts(&first.entries), vec!["first"]);
    assert_eq!(first.session_id, "sess-1");
    assert_eq!(pending_ask(&session.path).unwrap(), None);
    assert_eq!(
        session.newest().entries,
        first.entries,
        "the newest page agrees"
    );
}

#[test]
fn a_session_file_that_cannot_be_read_is_unavailable() {
    // Its directory is gone: not a session omp is about to start.
    let session = Fixture::new("missing-dir");
    std::fs::remove_dir_all(session.path.parent().unwrap()).unwrap();
    assert_eq!(
        read_err(&session.path, None, None),
        "transcript_unavailable"
    );
    assert!(pending_ask(&session.path).is_err());

    // Something other than a file is at the path.
    let session = Fixture::new("not-a-file");
    std::fs::remove_file(&session.path).unwrap();
    std::fs::create_dir(&session.path).unwrap();
    assert_eq!(
        read_err(&session.path, None, None),
        "transcript_unavailable"
    );
    assert!(pending_ask(&session.path).is_err());

    // The directory is a file.
    let session = Fixture::new("parent-is-a-file");
    let below = session.path.join("2026-10-23T10-00-00-000Z_sess-2.jsonl");
    assert_eq!(read_err(&below, None, None), "transcript_unavailable");
}

#[test]
fn appends_extend_the_index_instead_of_rescanning() {
    let mut session = numbered_session("incremental", 2);
    session.newest();
    let index = cached_index(&session.path);
    let first_offset = index.lock().unwrap().records[0].offset;
    session.user("question 3");
    let page = session.newest();
    assert_eq!(user_texts(&page.entries).last(), Some(&"question 3"));
    let index = index.lock().unwrap();
    assert_eq!(index.records[0].offset, first_offset);
    assert_eq!(index.records.len(), 9);
}

#[test]
fn iso_timestamps_parse_to_epoch_milliseconds() {
    assert_eq!(
        normalize::parse_iso8601_ms("2026-10-23T10:00:00.000Z"),
        Some(T0_MS)
    );
    assert_eq!(
        normalize::parse_iso8601_ms("2026-10-23T10:00:01.5Z"),
        Some(T0_MS + 1500)
    );
    assert_eq!(normalize::parse_iso8601_ms("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(
        normalize::parse_iso8601_ms("2024-02-29T00:00:00.000Z"),
        Some(1_709_164_800_000)
    );
    assert_eq!(normalize::parse_iso8601_ms("yesterday"), None);
}

/// `cargo test --release --bin herdr agent_transcript::tests::large_session_pages -- --ignored --nocapture`
/// Generates a ~150 MB synthetic session (long tool outputs, many turns) and
/// times the cold first page (full index scan) and warm pages.
#[test]
#[ignore = "generates a 150 MB file; run explicitly for timings"]
fn large_session_pages() {
    let mut session = Fixture::new("large");
    let output = "o".repeat(12_000);
    let mut turn = 0;
    while std::fs::metadata(&session.path).map_or(0, |meta| meta.len()) < 150_000_000 {
        turn += 1;
        session.user(&format!("question {turn}"));
        for step in 0..8 {
            let id = format!("c{turn}-{step}");
            session.assistant(
                vec![
                    thinking("Considering the next step carefully."),
                    call(&id, "bash", Some("Running"), json!({"command": "make"})),
                ],
                "toolUse",
            );
            session.push(json!({"type": "message", "message": {"role": "toolResult", "toolCallId": id, "toolName": "bash", "isError": false, "content": [{"type": "text", "text": output}], "details": {}}}));
        }
        session.assistant(vec![text("done")], "stop");
    }
    let size = std::fs::metadata(&session.path).unwrap().len();
    let started = std::time::Instant::now();
    let first = session.newest();
    let cold = started.elapsed();
    let started = std::time::Instant::now();
    let again = session.newest();
    let warm_newest = started.elapsed();
    let started = std::time::Instant::now();
    let older = session.page(first.before.as_deref(), None, None);
    let warm_older = started.elapsed();
    let started = std::time::Instant::now();
    let poll = session.page(None, Some(&first.after), None);
    let warm_after = started.elapsed();
    assert_eq!(first, again);
    assert_eq!(user_texts(&first.entries).len(), 20);
    assert_eq!(user_texts(&older.entries).len(), 20);
    assert!(poll.entries.is_empty());
    println!(
        "size={size} turns={turn} cold_first_page={cold:?} warm_newest={warm_newest:?} warm_before={warm_older:?} warm_after={warm_after:?}"
    );
}

fn recap_record(turn_id: &str) -> Value {
    json!({"type": "custom", "customType": "completion-recap", "data": {
        "version": 1, "sessionId": "sess-1", "turnId": turn_id,
        "state": "available", "text": "Parser fixed; review is next."
    }})
}

#[test]
fn recap_is_current_metadata_not_a_conversation_entry_and_can_be_cleared() {
    let mut session = Fixture::new("recap-current");
    session.user("Fix the parser");
    let turn = session.assistant(vec![text("Fixed")], "stop");
    let before = session.newest();
    session.push(recap_record(&turn));
    let page = session.newest();
    assert_eq!(page.entries, before.entries);
    assert_eq!(
        page.recap,
        Some(TranscriptRecap {
            turn_id: turn.clone(),
            text: "Parser fixed; review is next.".into(),
        })
    );
    let delta = session.page(None, Some(&before.after), None);
    assert_eq!(delta.recap, page.recap);
    let mut cleared = recap_record(&turn);
    cleared["data"]["state"] = json!("cleared");
    session.push(cleared);
    assert_eq!(session.newest().recap, None);
}

#[test]
fn late_recap_cannot_cross_new_work_or_a_reset() {
    for work in [
        json!({"type": "message", "message": {"role": "user", "content": "New request"}}),
        json!({"type": "message", "message": {"role": "assistant", "content": [], "stopReason": "stop"}}),
        json!({"type": "message", "message": {"role": "toolResult", "toolName": "read", "toolCallId": "x", "content": []}}),
        json!({"type": "compaction", "summary": "Not a completion recap"}),
        json!({"type": "reset_boundary"}),
    ] {
        let mut session = Fixture::new("recap-stale");
        session.user("Old request");
        let turn = session.assistant(vec![text("Old answer")], "stop");
        session.push(recap_record(&turn));
        session.push(work.clone());
        assert_eq!(session.newest().recap, None, "new work: {work}");
        session.push(recap_record(&turn));
        assert_eq!(session.newest().recap, None, "late result after: {work}");
    }
}

#[test]
fn recap_rejects_wrong_identity_unknown_version_and_empty_text() {
    for (field, value) in [
        ("version", json!(2)),
        ("sessionId", json!("another-session")),
        ("turnId", json!("older-turn")),
        ("state", json!("pending")),
        ("text", json!("  ")),
    ] {
        let mut session = Fixture::new("recap-invalid");
        session.user("Work");
        let turn = session.assistant(vec![text("Done")], "stop");
        let mut record = recap_record(&turn);
        record["data"][field] = value;
        session.push(record);
        assert_eq!(session.newest().recap, None, "{field}");
    }
}

/// Seconds since the epoch of fixture entry `n` (entries are one second apart).
fn entry_second(n: u64) -> i64 {
    i64::try_from(T0_MS / 1000 + n).unwrap()
}

/// omp's `history.db` beside the fixture's `sessions/`, with omp's own schema.
fn write_history(session: &Fixture, rows: &[(&str, &str, i64)]) {
    let db = rusqlite::Connection::open(session.dir.join("history.db")).unwrap();
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS session_recaps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            cwd TEXT NOT NULL,
            recap TEXT NOT NULL,
            created_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s','now') AS INTEGER))
        );",
    )
    .unwrap();
    for (session_id, recap, created_at) in rows {
        db.execute(
            "INSERT INTO session_recaps (session_id, cwd, recap, created_at) VALUES (?1, '/tmp/project', ?2, ?3)",
            rusqlite::params![session_id, recap, created_at],
        )
        .unwrap();
    }
}

#[test]
fn history_recap_is_shown_only_when_written_after_the_newest_reply() {
    let mut session = Fixture::in_agent_dir("history-recap");
    session.user("Fix the parser");
    let turn = session.assistant(vec![text("Fixed")], "stop");
    // Written in the reply's own second: whole-second rows cannot prove it came after.
    write_history(&session, &[("sess-1", "Same second.", entry_second(2))]);
    assert_eq!(session.newest().recap, None);
    write_history(
        &session,
        &[("sess-1", " Parser fixed; review is next. ", entry_second(3))],
    );
    assert_eq!(
        session.newest().recap,
        Some(TranscriptRecap {
            turn_id: turn,
            text: "Parser fixed; review is next.".into(),
        })
    );
}

#[test]
fn history_recap_is_hidden_by_newer_work() {
    let mut session = Fixture::in_agent_dir("history-stale");
    session.user("Fix the parser");
    session.assistant(vec![text("Fixed")], "stop");
    write_history(&session, &[("sess-1", "Parser fixed.", entry_second(3))]);
    assert!(session.newest().recap.is_some());
    session.user("Now add a test");
    assert_eq!(session.newest().recap, None, "pending user request");
    session.assistant(vec![text("Test added")], "stop");
    assert_eq!(session.newest().recap, None, "reply newer than the recap");
}

#[test]
fn history_recap_uses_this_session_newest_row() {
    let mut session = Fixture::in_agent_dir("history-identity");
    session.user("Work");
    session.assistant(vec![text("Done")], "stop");
    write_history(
        &session,
        &[
            ("sess-1", "Older recap.", entry_second(3)),
            ("sess-1", "Newest recap.", entry_second(5)),
            ("another-session", "Not this session.", entry_second(9)),
        ],
    );
    assert_eq!(session.newest().recap.unwrap().text, "Newest recap.");
}

#[test]
fn turn_bound_records_take_precedence_over_history() {
    let mut session = Fixture::in_agent_dir("history-precedence");
    session.user("Work");
    let turn = session.assistant(vec![text("Done")], "stop");
    session.push(recap_record(&turn));
    write_history(&session, &[("sess-1", "From history.", entry_second(9))]);
    assert_eq!(
        session.newest().recap.unwrap().text,
        "Parser fixed; review is next."
    );
    let mut cleared = recap_record(&turn);
    cleared["data"]["state"] = json!("cleared");
    session.push(cleared);
    assert_eq!(
        session.newest().recap,
        None,
        "a cleared record is not replaced by history"
    );
}

#[test]
fn unreadable_history_means_no_recap() {
    let mut session = Fixture::in_agent_dir("history-unreadable");
    session.user("Work");
    session.assistant(vec![text("Done")], "stop");
    assert_eq!(session.newest().recap, None, "no history.db");
    std::fs::write(session.dir.join("history.db"), b"not a database").unwrap();
    assert_eq!(session.newest().recap, None, "corrupt history.db");
}

#[test]
fn current_model_carries_the_newest_thinking_level() {
    let mut session = Fixture::new("thinking-level");
    session.push(
        json!({"type": "thinking_level_change", "thinkingLevel": "high", "configured": "high"}),
    );
    let selected =
        session.push(json!({"type": "model_change", "model": "anthropic/claude-opus-5-5"}));
    session.user("Work");
    let effort = |session: &Fixture| {
        let model = session.newest().model.unwrap();
        assert_eq!(model.id, "claude-opus-5-5");
        (model.thinking_level, model.thinking_auto)
    };
    assert_eq!(effort(&session), (Some("high".into()), false));
    session.push(
        json!({"type": "thinking_level_change", "thinkingLevel": "xhigh", "configured": "auto"}),
    );
    assert_eq!(
        effort(&session),
        (Some("xhigh".into()), true),
        "auto, resolved"
    );
    session.push(
        json!({"type": "thinking_level_change", "thinkingLevel": null, "configured": "auto"}),
    );
    assert_eq!(effort(&session), (None, true), "auto, not classified yet");
    session.push(
        json!({"type": "thinking_level_change", "thinkingLevel": "off", "configured": "off"}),
    );
    assert_eq!(effort(&session), (None, false), "off is no effort");
    session.push(json!({"type": "thinking_level_change", "thinkingLevel": "inherit"}));
    assert_eq!(effort(&session), (None, false));
    session.push(
        json!({"type": "thinking_level_change", "thinkingLevel": "turbo", "configured": "turbo"}),
    );
    assert_eq!(
        effort(&session),
        (None, false),
        "unknown levels are dropped"
    );
    session.push(json!({"type": "thinking_level_change", "thinkingLevel": "medium"}));
    assert_eq!(
        effort(&session),
        (Some("medium".into()), false),
        "an entry from before `configured` existed"
    );
    // A rewind to before the later changes restores the branch's own level.
    session.push_under(
        json!({"type": "message", "message": {"role": "user", "content": "Rewound"}}),
        Some(&selected),
    );
    assert_eq!(effort(&session), (Some("high".into()), false));
    session.push(json!({"type": "reset_boundary"}));
    assert_eq!(
        effort(&session),
        (Some("high".into()), false),
        "survives /clear"
    );

    let plain = serde_json::to_value(TranscriptModel {
        provider: "p".into(),
        id: "m".into(),
        harness: None,
        thinking_level: None,
        thinking_auto: false,
    })
    .unwrap();
    assert_eq!(
        plain,
        json!({"provider": "p", "id": "m"}),
        "old apps see no new keys"
    );
}

/// A `task` tool result as omp writes it when it spawns background
/// subagents: `(id, assignment, description)` per spawn.
pub(crate) fn spawn_details(spawns: &[(&str, &str, Option<&str>)]) -> Value {
    let progress: Vec<Value> = spawns
        .iter()
        .enumerate()
        .map(|(index, (id, task, description))| {
            let mut item = json!({
                "index": index, "id": id, "agent": "reviewer", "agentSource": "bundled",
                "modelRole": "slow", "status": "pending",
                "task": format!("Complete assignment thoroughly:\n\n{task}"),
                "assignment": task, "recentTools": [], "recentOutput": [], "toolCount": 0,
                "requests": 0, "tokens": 0, "cost": 0, "durationMs": 0,
            });
            if let Some(description) = description {
                item["description"] = json!(description);
            }
            item
        })
        .collect();
    json!({
        "projectAgentsDir": null, "results": [], "totalDurationMs": 1, "progress": progress,
        "async": {"state": "running", "jobId": spawns[0].0, "type": "task"},
    })
}

/// The `async-result` note omp writes when background subagent `id` settles.
fn task_settled(session: &mut Fixture, id: &str, status: &str, duration_ms: u64) -> String {
    session.note(
        "async-result",
        &format!(
            "<system-notice>\nBackground job {id} has completed.\n\n<task-result id=\"{id}\" agent=\"reviewer\" status=\"{status}\" duration=\"1m0s\">\n<output>\nLGTM\n</output>\n</task-result>\n\nRead the transcript at history://{id}\n</system-notice>"
        ),
        true,
        json!({"jobs": [{"jobId": id, "type": "task", "label": id, "durationMs": duration_ms}]}),
    )
}

/// Subagent `id`'s own session file beside `parent`, as omp lays it out,
/// with a header naming `parent_session`.
pub(crate) fn child_file(parent: &Path, id: &str, parent_session: &str) -> PathBuf {
    let dir = parent.with_file_name(parent.file_stem().unwrap());
    let path = dir.join(format!("{id}.jsonl"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let header = json!({
        "type": "session", "version": 3, "id": format!("child-{id}"),
        "timestamp": "2026-10-23T10:00:00.000Z", "cwd": "/tmp/project",
        "parentSession": parent_session,
    });
    std::fs::write(&path, format!("{header}\n")).unwrap();
    path
}

fn append(path: &Path, lines: &[Value]) {
    let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    for line in lines {
        writeln!(file, "{line}").unwrap();
    }
}

fn subagent_states(page: &Page) -> Vec<(String, TranscriptSubagentStatus)> {
    page.subagents
        .iter()
        .flatten()
        .map(|subagent| (subagent.id.clone(), subagent.status))
        .collect()
}

#[test]
fn a_background_task_is_a_running_subagent_until_its_async_result() {
    let mut session = Fixture::new("subagents");
    session.user("Review both heads");
    session.assistant(
        vec![call(
            "t1",
            "task",
            Some("Dispatching final reviews"),
            json!({"context": "# Goal\nA long shared context", "tasks": [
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
            ("AppReview", "Review the app head", Some("#12 app review")),
            ("DaemonReview", "Review the daemon head", None),
        ]),
    );
    session.assistant(vec![text("Both reviews are running.")], "stop");
    let page = session.newest();
    let spawned_ms = session.ms(3);
    assert_eq!(
        page.subagents,
        Some(vec![
            TranscriptSubagent {
                id: "AppReview".into(),
                agent: "reviewer".into(),
                label: Some("#12 app review".into()),
                task: Some("Review the app head".into()),
                status: TranscriptSubagentStatus::Running,
                started_ms: spawned_ms,
                finished_ms: None,
                duration_ms: None,
                last_intent: None,
                last_ms: None,
                has_transcript: false,
            },
            TranscriptSubagent {
                id: "DaemonReview".into(),
                agent: "reviewer".into(),
                label: Some("DaemonReview".into()),
                task: Some("Review the daemon head".into()),
                status: TranscriptSubagentStatus::Running,
                started_ms: spawned_ms,
                finished_ms: None,
                duration_ms: None,
                last_intent: None,
                last_ms: None,
                has_transcript: false,
            },
        ])
    );
    // The step names what it spawned, not the call's JSON.
    assert_eq!(
        steps(&page.entries)[0].3.as_deref(),
        Some("AppReview, DaemonReview")
    );

    // A background bash job's result settles nothing, even under the same id.
    session.note(
        "async-result",
        "<system-notice>\nBackground job AppReview has completed.\nexit: 0\n</system-notice>",
        true,
        json!({"jobs": [{"jobId": "AppReview", "type": "bash", "label": "cargo test", "durationMs": 5000}]}),
    );
    assert_eq!(
        subagent_states(&session.newest()),
        vec![
            ("AppReview".into(), TranscriptSubagentStatus::Running),
            ("DaemonReview".into(), TranscriptSubagentStatus::Running),
        ]
    );

    let settled = task_settled(&mut session, "AppReview", "completed", 60_000);
    let settled_ms = session.ms(session.next);
    let page = session.newest();
    assert_eq!(
        subagent_states(&page),
        vec![
            ("DaemonReview".into(), TranscriptSubagentStatus::Running),
            ("AppReview".into(), TranscriptSubagentStatus::Completed),
        ],
        "running first"
    );
    let app = &page.subagents.as_ref().unwrap()[1];
    assert_eq!(app.finished_ms, Some(settled_ms));
    assert_eq!(app.duration_ms, Some(60_000), "omp's own duration");
    // The async result still renders as a note.
    assert!(ids(&page.entries).contains(&settled));

    task_settled(&mut session, "DaemonReview", "failed (exit 1)", 90_000);
    assert_eq!(
        subagent_states(&session.newest()),
        vec![
            ("AppReview".into(), TranscriptSubagentStatus::Completed),
            ("DaemonReview".into(), TranscriptSubagentStatus::Failed),
        ]
    );

    // Finished subagents belong to their turn.
    session.user("Thanks, next thing");
    assert_eq!(session.newest().subagents, None);
}

/// A subagent file in `parent`'s directory, started at `started` and naming
/// `named` as its parent session; no `task` record spawns it.
fn eval_child(parent: &Path, id: &str, named: &str, started: &str) -> PathBuf {
    let dir = parent.with_file_name(parent.file_stem().unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let header = json!({
        "type": "session", "version": 3, "id": format!("child-{id}"),
        "timestamp": started, "cwd": "/tmp/project", "parentSession": named,
    });
    let path = dir.join(format!("{id}.jsonl"));
    std::fs::write(&path, format!("{header}\n")).unwrap();
    path
}

/// Moves `path`'s modification time `seconds` into the past.
fn age_file(path: &Path, seconds: u64) {
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(seconds))
        .unwrap();
}

#[test]
fn subagents_without_a_task_record_show_only_while_they_work() {
    let mut session = Fixture::new("active-subagents");
    let parent = session.path.clone();
    let parent_session = parent.to_string_lossy().into_owned();
    let dir = parent.with_file_name(parent.file_stem().unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let child = |id: &str, named: &str, started: &str| eval_child(&parent, id, named, started);
    let age = age_file;

    session.user("Fix both slices");
    // Spawned from `eval` cells: no `task` record in this session.
    let working = child("Working", &parent_session, "2026-10-23T10:00:02.000Z");
    append(
        &working,
        &[
            json!({"type": "message", "id": "w1", "parentId": null, "timestamp": "2026-10-23T10:00:03.000Z", "message": {"role": "assistant", "content": [{"type": "toolCall", "id": "k1", "name": "read", "arguments": {"path": "src/main.rs"}}], "stopReason": "toolUse", "timestamp": 1}}),
            json!({"type": "custom", "customType": "tool_execution_start", "id": "w2", "parentId": "w1", "timestamp": "2026-10-23T10:00:04.000Z", "data": {"toolCallId": "k1", "toolName": "read", "startedAt": "2026-10-23T10:00:04.000Z", "intent": "Reading the runner"}}),
        ],
    );
    let idle = child("Idle", &parent_session, "2026-10-23T10:00:02.000Z");
    age(&idle, 2 * 3600);
    let ended = child("Ended", &parent_session, "2026-10-23T10:00:02.000Z");
    append(
        &ended,
        &[
            json!({"type": "message", "id": "e1", "parentId": null, "timestamp": "2026-10-23T10:00:03.000Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "Done."}], "stopReason": "stop", "timestamp": 1}}),
            json!({"type": "custom", "customType": "session_exit", "id": "e2", "parentId": "e1", "timestamp": "2026-10-23T10:00:04.000Z", "data": {"reason": "dispose", "kind": "normal"}}),
        ],
    );
    child(
        "Elsewhere",
        "/tmp/other-session.jsonl",
        "2026-10-23T10:00:02.000Z",
    );
    std::fs::write(dir.join("changes.jsonl"), "{\"a\":1}\n{\"b\":2}\n").unwrap();
    // A `task` spawn: its own record describes it, once.
    session.assistant(
        vec![call(
            "t1",
            "task",
            None,
            json!({"name": "Rev", "task": "Review"}),
        )],
        "toolUse",
    );
    session.result(
        "t1",
        "task",
        false,
        spawn_details(&[("Rev", "Review", Some("review"))]),
    );
    child("Rev", &parent_session, "2026-10-23T10:00:04.000Z");
    session.assistant(vec![text("Both are running.")], "stop");
    task_settled(&mut session, "Rev", "completed", 1_000);

    let page = session.newest();
    let subagents = page.subagents.as_ref().unwrap();
    assert_eq!(
        subagent_states(&page),
        vec![
            ("Working".into(), TranscriptSubagentStatus::Running),
            ("Rev".into(), TranscriptSubagentStatus::Completed),
        ],
        "only a working file without a record; the task record keeps its own row"
    );
    assert_eq!(
        subagents[0].last_intent.as_deref(),
        Some("Reading the runner")
    );
    assert_eq!(subagents[0].started_ms, T0_MS + 2_000);
    assert!(subagents[0].has_transcript);
    assert_eq!(subagents[1].label.as_deref(), Some("review"));

    // It stays while it works, across a newer prompt and a quiet tool call;
    // it goes once its file has been quiet longer than a tool may run.
    session.user("How is it going?");
    assert_eq!(
        subagent_states(&session.newest()),
        vec![("Working".into(), TranscriptSubagentStatus::Running)]
    );
    age(&working, 30 * 60);
    assert_eq!(
        subagent_states(&session.newest()),
        vec![("Working".into(), TranscriptSubagentStatus::Running)]
    );
    age(&working, 2 * 3600);
    assert_eq!(session.newest().subagents, None);

    // `/clear` forgets those started before it, even while they work.
    let fresh = |path: &Path| {
        append(
            path,
            &[
                json!({"type": "custom", "customType": "note", "id": "n", "parentId": null, "timestamp": "2026-10-23T10:00:30.000Z"}),
            ],
        )
    };
    fresh(&working);
    session.push(json!({"type": "reset_boundary"}));
    session.user("Start over");
    child("After", &parent_session, "2026-10-23T10:59:00.000Z");
    assert_eq!(
        subagent_states(&session.newest()),
        vec![("After".into(), TranscriptSubagentStatus::Running)]
    );
}

#[test]
fn a_subagent_without_a_task_record_shows_until_its_session_exits() {
    let mut session = Fixture::new("eval-subagent-exit");
    let parent_session = session.path.to_string_lossy().into_owned();
    session.user("Fix it");
    let worker = eval_child(
        &session.path,
        "Worker",
        &parent_session,
        "2026-10-23T10:00:02.000Z",
    );
    let running = || vec![("Worker".to_owned(), TranscriptSubagentStatus::Running)];
    // A partial yield, a provider error before a retry, and a final yield
    // with its session kept open: none of them is an end.
    append(
        &worker,
        &[
            json!({"type": "message", "id": "w1", "parentId": null, "timestamp": "2026-10-23T10:00:03.000Z", "message": {"role": "assistant", "content": [{"type": "toolCall", "id": "k1", "name": "yield", "arguments": {"type": ["findings"], "data": {}}}], "stopReason": "toolUse", "timestamp": 1}}),
            json!({"type": "custom", "customType": "tool_execution_start", "id": "w2", "parentId": "w1", "timestamp": "2026-10-23T10:00:04.000Z", "data": {"toolCallId": "k1", "toolName": "yield", "startedAt": "2026-10-23T10:00:04.000Z", "intent": "Submitting findings"}}),
            json!({"type": "message", "id": "w3", "parentId": "w2", "timestamp": "2026-10-23T10:00:05.000Z", "message": {"role": "toolResult", "toolCallId": "k1", "toolName": "yield", "isError": false, "content": [{"type": "text", "text": "Partial result submitted."}], "details": {"type": ["findings"]}, "timestamp": 2}}),
        ],
    );
    assert_eq!(subagent_states(&session.newest()), running());
    append(
        &worker,
        &[
            json!({"type": "message", "id": "w4", "parentId": "w3", "timestamp": "2026-10-23T10:00:06.000Z", "message": {"role": "assistant", "content": [], "stopReason": "error", "errorMessage": "529 overloaded", "timestamp": 3}}),
        ],
    );
    assert_eq!(subagent_states(&session.newest()), running());
    append(
        &worker,
        &[
            json!({"type": "message", "id": "w5", "parentId": "w4", "timestamp": "2026-10-23T10:00:07.000Z", "message": {"role": "toolResult", "toolCallId": "k2", "toolName": "yield", "isError": false, "content": [{"type": "text", "text": "Result submitted."}], "details": {"status": "success"}, "timestamp": 4}}),
        ],
    );
    assert_eq!(subagent_states(&session.newest()), running());
    // Its session exits: it is gone.
    append(
        &worker,
        &[
            json!({"type": "custom", "customType": "session_exit", "id": "w6", "parentId": "w5", "timestamp": "2026-10-23T10:00:08.000Z", "data": {"reason": "signal", "kind": "normal"}}),
        ],
    );
    assert_eq!(session.newest().subagents, None);
    // The agent exits and `omp --restore` resumes the subagent in its file.
    session.push(json!({"type": "custom", "customType": "session_exit", "data": {"reason": "signal", "kind": "normal"}}));
    session.user("Continue");
    append(
        &worker,
        &[
            json!({"type": "custom", "customType": "tool_execution_start", "id": "w7", "parentId": "w6", "timestamp": "2026-10-23T10:00:30.000Z", "data": {"toolCallId": "k3", "toolName": "bash", "startedAt": "2026-10-23T10:00:30.000Z", "intent": "Rerunning the tests"}}),
        ],
    );
    assert_eq!(subagent_states(&session.newest()), running());
}

#[test]
fn a_subagent_created_in_the_tick_its_directory_was_listed_still_shows() {
    let mut session = Fixture::new("eval-subagent-tick");
    let parent_session = session.path.to_string_lossy().into_owned();
    session.user("Fix both");
    let first = eval_child(
        &session.path,
        "First",
        &parent_session,
        "2026-10-23T10:00:02.000Z",
    );
    assert_eq!(
        subagent_states(&session.newest()),
        vec![("First".into(), TranscriptSubagentStatus::Running)]
    );
    let dir = first.parent().unwrap().to_path_buf();
    let listed = std::fs::metadata(&dir).unwrap().modified().unwrap();
    eval_child(
        &session.path,
        "Second",
        &parent_session,
        "2026-10-23T10:00:02.000Z",
    );
    // Created in the same timestamp tick: the directory's time stays put.
    std::fs::File::open(&dir)
        .unwrap()
        .set_modified(listed)
        .unwrap();
    assert_eq!(
        subagent_states(&session.newest()),
        vec![
            ("First".into(), TranscriptSubagentStatus::Running),
            ("Second".into(), TranscriptSubagentStatus::Running),
        ]
    );
}

#[test]
fn rewinding_off_a_task_spawn_does_not_list_its_subagent_without_its_record() {
    let mut session = Fixture::new("eval-subagent-rewind");
    let parent_session = session.path.to_string_lossy().into_owned();
    session.user("one");
    let kept = session.assistant(vec![text("answer one")], "stop");
    session.user("Review it");
    session.assistant(
        vec![call(
            "t1",
            "task",
            None,
            json!({"name": "OldDirect", "task": "Review"}),
        )],
        "toolUse",
    );
    session.result(
        "t1",
        "task",
        false,
        spawn_details(&[("OldDirect", "Review", None)]),
    );
    child_file(&session.path, "OldDirect", &parent_session);
    assert_eq!(
        subagent_states(&session.newest()),
        vec![("OldDirect".into(), TranscriptSubagentStatus::Running)]
    );
    session.push_under(
        json!({"type": "message", "message": {"role": "user", "content": [{"type": "text", "text": "two, again"}], "timestamp": 0}}),
        Some(&kept),
    );
    assert_eq!(session.newest().subagents, None);
}

#[test]
fn a_subagent_whose_request_was_refused_fails_when_it_exits() {
    let mut session = Fixture::new("subagent-refusal");
    let parent_session = session.path.to_string_lossy().into_owned();
    session.user("Review it");
    session.assistant(
        vec![call(
            "t1",
            "task",
            None,
            json!({"name": "Refused", "agent": "task", "task": "Review"}),
        )],
        "toolUse",
    );
    session.result(
        "t1",
        "task",
        false,
        spawn_details(&[("Refused", "Review", None)]),
    );
    let child = eval_child(
        &session.path,
        "Refused",
        &parent_session,
        "2026-10-23T10:00:04.000Z",
    );
    append(
        &child,
        &[
            json!({"type": "message", "id": "r1", "parentId": null, "timestamp": "2026-10-23T10:00:05.000Z", "message": {"role": "assistant", "content": [{"type": "toolCall", "id": "k1", "name": "read", "arguments": {"path": "src/main.rs"}}], "stopReason": "toolUse", "timestamp": 1}}),
            json!({"type": "message", "id": "r2", "parentId": "r1", "timestamp": "2026-10-23T10:00:06.000Z", "message": {"role": "toolResult", "toolCallId": "k1", "toolName": "read", "isError": false, "content": [{"type": "text", "text": "fn main() {}"}], "timestamp": 2}}),
            json!({"type": "custom", "customType": "provider_refusal", "id": "r3", "parentId": "r2", "timestamp": "2026-10-23T10:00:07.000Z", "data": {"stopType": "refusal", "category": "cyber", "errorMessage": "Refusal (cyber): flagged."}}),
            json!({"type": "custom", "customType": "session_exit", "id": "r4", "parentId": "r3", "timestamp": "2026-10-23T10:00:08.000Z", "data": {"reason": "dispose", "kind": "normal"}}),
        ],
    );
    assert_eq!(
        subagent_states(&session.newest()),
        vec![("Refused".into(), TranscriptSubagentStatus::Failed)]
    );
}

#[test]
fn an_exit_or_a_clear_settles_running_subagents() {
    let mut session = Fixture::new("subagents-exit");
    session.user("Start the long one");
    session.assistant(
        vec![call(
            "t1",
            "task",
            None,
            json!({"name": "Old", "agent": "task", "task": "Run for hours"}),
        )],
        "toolUse",
    );
    session.result(
        "t1",
        "task",
        false,
        spawn_details(&[("Old", "Run for hours", None)]),
    );
    session.user("Meanwhile, another");
    assert_eq!(
        subagent_states(&session.newest()),
        vec![("Old".into(), TranscriptSubagentStatus::Running)],
        "a running subagent stays listed in later turns"
    );
    session.assistant(
        vec![call(
            "t2",
            "task",
            None,
            json!({"name": "New", "agent": "task", "task": "Quick one"}),
        )],
        "toolUse",
    );
    session.result(
        "t2",
        "task",
        false,
        spawn_details(&[("New", "Quick one", None)]),
    );
    session.push(json!({"type": "custom", "customType": "session_exit", "data": {"reason": "dispose", "kind": "normal"}}));
    let exit_ms = session.ms(session.next);
    let page = session.newest();
    assert_eq!(
        subagent_states(&page),
        vec![("New".into(), TranscriptSubagentStatus::Aborted)],
        "the exit aborts both; the older turn's is no longer listed"
    );
    assert_eq!(
        page.subagents.as_ref().unwrap()[0].finished_ms,
        Some(exit_ms)
    );

    session.user("Resume");
    session.assistant(
        vec![call(
            "t3",
            "task",
            None,
            json!({"name": "Third", "agent": "task", "task": "Again"}),
        )],
        "toolUse",
    );
    session.result(
        "t3",
        "task",
        false,
        spawn_details(&[("Third", "Again", None)]),
    );
    assert_eq!(
        subagent_states(&session.newest()),
        vec![("Third".into(), TranscriptSubagentStatus::Running)]
    );
    session.push(json!({"type": "reset_boundary"}));
    assert_eq!(session.newest().subagents, None, "/clear forgets them");
}

#[test]
fn a_subagent_reports_its_own_files_newest_intent_and_end() {
    let mut session = Fixture::new("subagents-child");
    session.user("Review it");
    session.assistant(
        vec![call(
            "t1",
            "task",
            None,
            json!({"name": "Rev", "agent": "reviewer", "task": "Review"}),
        )],
        "toolUse",
    );
    session.result(
        "t1",
        "task",
        false,
        spawn_details(&[("Rev", "Review", None), ("NoFile", "Review", None)]),
    );
    let parent = session.path.to_string_lossy().into_owned();
    let child = child_file(&session.path, "Rev", &parent);
    append(
        &child,
        &[
            json!({"type": "message", "id": "c1", "parentId": null, "timestamp": "2026-10-23T10:01:00.000Z", "message": {"role": "user", "content": [{"type": "text", "text": "Review"}], "timestamp": 1}}),
            json!({"type": "message", "id": "c2", "parentId": "c1", "timestamp": "2026-10-23T10:01:05.000Z", "message": {"role": "assistant", "content": [{"type": "toolCall", "id": "k1", "name": "read", "arguments": {"path": "src/main.rs"}}], "stopReason": "toolUse", "timestamp": 2}}),
            json!({"type": "custom", "customType": "tool_execution_start", "id": "c3", "parentId": "c2", "timestamp": "2026-10-23T10:01:06.000Z", "data": {"toolCallId": "k1", "toolName": "read", "startedAt": "2026-10-23T10:01:06.000Z", "intent": "Reading the diff"}}),
        ],
    );
    let page = session.newest();
    let rev = &page.subagents.as_ref().unwrap()[0];
    assert_eq!(rev.id, "Rev");
    assert_eq!(rev.status, TranscriptSubagentStatus::Running);
    assert_eq!(rev.last_intent.as_deref(), Some("Reading the diff"));
    assert_eq!(rev.last_ms, Some(T0_MS + 66_000));
    assert!(rev.has_transcript);
    let no_file = &page.subagents.as_ref().unwrap()[1];
    assert_eq!(
        (no_file.id.as_str(), no_file.has_transcript),
        ("NoFile", false)
    );

    // `hub wait` consumed the async result: the child's own exit after its
    // yield completes it.
    append(
        &child,
        &[
            json!({"type": "message", "id": "c4", "parentId": "c3", "timestamp": "2026-10-23T10:01:07.000Z", "message": {"role": "toolResult", "toolCallId": "k1", "toolName": "read", "isError": false, "content": [], "timestamp": 3}}),
            json!({"type": "message", "id": "c5", "parentId": "c4", "timestamp": "2026-10-23T10:01:08.000Z", "message": {"role": "assistant", "content": [{"type": "toolCall", "id": "k2", "name": "yield", "arguments": {"data": {}}}], "stopReason": "toolUse", "timestamp": 4}}),
            json!({"type": "message", "id": "c6", "parentId": "c5", "timestamp": "2026-10-23T10:01:09.000Z", "message": {"role": "toolResult", "toolCallId": "k2", "toolName": "yield", "isError": false, "content": [{"type": "text", "text": "Result submitted."}], "details": {"status": "success"}, "timestamp": 5}}),
            json!({"type": "custom", "customType": "session_exit", "id": "c7", "parentId": "c6", "timestamp": "2026-10-23T10:01:10.000Z", "data": {"reason": "dispose", "kind": "normal"}}),
        ],
    );
    let page = session.newest();
    let rev = page
        .subagents
        .iter()
        .flatten()
        .find(|subagent| subagent.id == "Rev")
        .unwrap();
    assert_eq!(rev.status, TranscriptSubagentStatus::Completed);
    assert_eq!(rev.finished_ms, Some(T0_MS + 70_000));
    assert_eq!(rev.last_intent.as_deref(), Some("Reading the diff"));
    assert!(rev.has_transcript);
}

#[test]
fn wait_tool_results_settle_subagents_without_child_files() {
    let mut session = Fixture::new("subagents-wait");
    session.user("Fix issues");
    session.assistant(
        vec![
            call(
                "t1",
                "task",
                None,
                json!({"name": "Done", "agent": "task", "task": "Complete me"}),
            ),
            call("w0", "wait", None, json!({"timeout": 5})),
            call("w1", "wait", None, json!({"timeout": 60})),
        ],
        "toolUse",
    );
    session.result(
        "t1",
        "task",
        false,
        spawn_details(&[
            ("Done", "Complete me", None),
            ("Boom", "Fail me", None),
            ("Cancel", "Cancel me", None),
            ("StillGoing", "Keep running", None),
        ]),
    );
    // Polling tick (`status: "running"`) and non-task (`type: "bash"`) jobs must
    // leave every task subagent running.
    session.result(
        "w0",
        "wait",
        false,
        json!({
            "jobs": [
                {"id": "Done", "type": "task", "status": "running", "durationMs": 1_000},
                {"id": "Boom", "type": "bash", "status": "completed", "durationMs": 500}
            ]
        }),
    );
    assert_eq!(
        subagent_states(&session.newest()),
        vec![
            ("Done".into(), TranscriptSubagentStatus::Running),
            ("Boom".into(), TranscriptSubagentStatus::Running),
            ("Cancel".into(), TranscriptSubagentStatus::Running),
            ("StillGoing".into(), TranscriptSubagentStatus::Running),
        ]
    );

    // Terminal `wait` toolResult settles `Done`, `Boom`, and `Cancel` (whose wait
    // job id collided as `Cancel-2` with `agentUrlId: "Cancel"`) even though
    // none of them has a child `.jsonl` file on disk.
    let settled_at = T0_MS + 99_500;
    session.result(
        "w1",
        "wait",
        false,
        json!({
            "jobs": [
                {
                    "id": "Done",
                    "type": "task",
                    "status": "completed",
                    "durationMs": 12_345,
                    "settledAtMs": settled_at,
                    "resultText": "Example prose quoting <task-result id=\"Done\" status=\"failed\"> should not override completed"
                },
                {
                    "id": "Boom",
                    "type": "task",
                    "status": "failed",
                    "durationMs": 4_200,
                    "errorText": "<task-result id=\"Boom\" agent=\"task\" status=\"failed (exit 1)\"></task-result>"
                },
                {
                    "id": "Cancel-2",
                    "type": "task",
                    "status": "failed",
                    "durationMs": 2_100,
                    "agentUrlId": "Cancel",
                    "errorText": "<task-result id=\"Cancel\" agent=\"task\" status=\"cancelled\"></task-result>"
                },
                {
                    "id": "StillGoing",
                    "type": "task",
                    "status": "running",
                    "durationMs": 15_000
                }
            ]
        }),
    );
    let wait_ts = session.ms(session.next);
    let page = session.newest();
    let list = page.subagents.as_ref().unwrap();
    let find = |id: &str| list.iter().find(|s| s.id == id).unwrap();

    assert_eq!(find("StillGoing").status, TranscriptSubagentStatus::Running);
    assert_eq!(find("Done").status, TranscriptSubagentStatus::Completed);
    assert_eq!(find("Done").finished_ms, Some(settled_at));
    assert_eq!(find("Done").duration_ms, Some(12_345));
    assert!(!find("Done").has_transcript);

    assert_eq!(find("Boom").status, TranscriptSubagentStatus::Failed);
    assert_eq!(find("Boom").finished_ms, Some(wait_ts));
    assert_eq!(find("Boom").duration_ms, Some(4_200));

    assert_eq!(find("Cancel").status, TranscriptSubagentStatus::Aborted);
    assert_eq!(find("Cancel").finished_ms, Some(wait_ts));
    assert_eq!(find("Cancel").duration_ms, Some(2_100));

    // A later user turn drops the three settled subagents and keeps only `StillGoing`,
    // then a subsequent `wait` settles `StillGoing` and leaves `subagents == None`.
    session.user("Next turn");
    assert_eq!(
        subagent_states(&session.newest()),
        vec![("StillGoing".into(), TranscriptSubagentStatus::Running)]
    );
    session.assistant(vec![call("w2", "wait", None, json!({}))], "toolUse");
    session.result(
        "w2",
        "wait",
        false,
        json!({
            "jobs": [
                {"id": "StillGoing", "type": "task", "status": "completed", "durationMs": 25_000}
            ]
        }),
    );
    assert_eq!(session.newest().subagents, None);

    // Re-spawning a previously settled ID puts it back in Running until settled again.
    session.assistant(
        vec![call(
            "t2",
            "task",
            None,
            json!({"name": "Done", "agent": "task", "task": "Second run"}),
        )],
        "toolUse",
    );
    session.result(
        "t2",
        "task",
        false,
        spawn_details(&[("Done", "Second run", None)]),
    );
    assert_eq!(
        subagent_states(&session.newest()),
        vec![("Done".into(), TranscriptSubagentStatus::Running)]
    );
}

fn nested_json_array(depth: usize) -> String {
    let mut out = String::with_capacity(depth * 2 + 1);
    for _ in 0..depth {
        out.push('[');
    }
    out.push('0');
    for _ in 0..depth {
        out.push(']');
    }
    out
}

#[test]
fn wait_settlement_skips_deeply_nested_opaque_payloads_and_isolates_malformed_rows() {
    let mut session = Fixture::new("subagents-wait-lightweight");
    session.user("Run background work");
    session.assistant(
        vec![
            call("t1", "task", None, json!({"name": "Deep"})),
            call("w1", "wait", None, json!({"timeout": 60})),
        ],
        "toolUse",
    );
    session.result(
        "t1",
        "task",
        false,
        spawn_details(&[
            ("Deep", "Deeply nested payload", None),
            ("Sibling", "Valid sibling next to malformed rows", None),
        ]),
    );

    // Write a raw JSONL wait toolResult carrying a 135-level nested JSON array
    // in `details.structured.data`, another in a job's `structured.data`, and
    // incomplete/malformed sibling rows alongside valid task rows.
    let deep = nested_json_array(135);
    let parent_id = session.last.clone().unwrap();
    session.next += 1;
    let id = format!("e{}", session.next);
    let ts_ms = session.ms(session.next);
    let ts_iso = format!("2026-10-23T10:01:{:02}.000Z", session.next % 60);
    let raw_line = format!(
        r#"{{"type":"message","id":"{id}","parentId":"{parent_id}","timestamp":"{ts_iso}","message":{{"role":"toolResult","toolCallId":"w1","toolName":"wait","isError":false,"timestamp":{ts_ms},"content":{deep},"details":{{"structured":{{"data":{deep}}},"jobs":[null,42,{{"type":"bash","status":"completed"}},{{"id":123,"type":"task","status":"completed"}},{{"id":"Deep","type":"task","status":"completed","durationMs":1234,"structured":{{"data":{deep}}}}},{{"id":"BrokenSibling","type":999,"status":["bad"]}},{{"id":"Sibling","type":"task","status":"failed","durationMs":"not-a-number","errorText":"<task-result id=\"Sibling\" status=\"cancelled\"></task-result>"}}]}}}}}}"#
    );
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&session.path)
            .unwrap();
        writeln!(file, "{raw_line}").unwrap();
    }
    session.last = Some(id);

    let page = session.newest();
    let list = page.subagents.as_ref().unwrap();
    let find = |name: &str| list.iter().find(|s| s.id == name).unwrap();
    assert_eq!(find("Deep").status, TranscriptSubagentStatus::Completed);
    assert_eq!(find("Deep").duration_ms, Some(1234));
    assert_eq!(find("Sibling").status, TranscriptSubagentStatus::Aborted);
}

#[test]
fn wait_settlement_matches_agent_url_id_over_job_id_and_falls_back_only_when_absent() {
    let mut session = Fixture::new("subagents-wait-agent-url-id");
    session.user("Collide ids");
    session.assistant(
        vec![
            call("t1", "task", None, json!({"name": "bg_1"})),
            call("w1", "wait", None, json!({})),
            call("w2", "wait", None, json!({})),
            call("w3", "wait", None, json!({})),
        ],
        "toolUse",
    );
    session.result(
        "t1",
        "task",
        false,
        spawn_details(&[
            ("bg_1", "Real bg_1", None),
            ("bg_1-2", "Unrelated bg_1-2", None),
            ("bg_2", "Fallback bg_2", None),
            ("bg_3-2", "Unrelated bg_3-2", None),
        ]),
    );

    // Wrong-match & missing-match case: OMP produced `id: "bg_1-2", agentUrlId: "bg_1"`.
    // Must settle `bg_1` and leave unrelated `bg_1-2` Running.
    session.result(
        "w1",
        "wait",
        false,
        json!({
            "jobs": [{
                "id": "bg_1-2",
                "agentUrlId": "bg_1",
                "type": "task",
                "status": "completed",
                "durationMs": 500
            }]
        }),
    );
    assert_eq!(
        subagent_states(&session.newest()),
        vec![
            ("bg_1-2".into(), TranscriptSubagentStatus::Running),
            ("bg_2".into(), TranscriptSubagentStatus::Running),
            ("bg_3-2".into(), TranscriptSubagentStatus::Running),
            ("bg_1".into(), TranscriptSubagentStatus::Completed),
        ]
    );

    // Absent-target with `agentUrlId` present: `bg_3` was never spawned, `bg_3-2` is
    // running. Because `agentUrlId` is present, must NOT fall back to `id: "bg_3-2"`.
    session.result(
        "w2",
        "wait",
        false,
        json!({
            "jobs": [{
                "id": "bg_3-2",
                "agentUrlId": "bg_3",
                "type": "task",
                "status": "completed",
                "durationMs": 600
            }]
        }),
    );
    let page = session.newest();
    let list = page.subagents.as_ref().unwrap();
    assert_eq!(
        list.iter().find(|s| s.id == "bg_3-2").unwrap().status,
        TranscriptSubagentStatus::Running,
        "must not fall back to job.id when agentUrlId is present"
    );

    // Fallback when `agentUrlId` is absent: matches `job.id`.
    session.result(
        "w3",
        "wait",
        false,
        json!({
            "jobs": [{
                "id": "bg_2",
                "type": "task",
                "status": "completed",
                "durationMs": 700
            }]
        }),
    );
    let page = session.newest();
    let list = page.subagents.as_ref().unwrap();
    assert_eq!(
        list.iter().find(|s| s.id == "bg_2").unwrap().status,
        TranscriptSubagentStatus::Completed
    );
    assert_eq!(
        list.iter().find(|s| s.id == "bg_1-2").unwrap().status,
        TranscriptSubagentStatus::Running
    );
}

#[test]
fn wait_settlement_present_invalid_agent_url_id_never_falls_back_to_job_id() {
    let mut session = Fixture::new("subagents-wait-invalid-agent-url-id");
    session.user("Invalid agentUrlId must not settle colliding job.id");
    session.assistant(
        vec![
            call("t1", "task", None, json!({"name": "bg_1"})),
            call("w1", "wait", None, json!({})),
        ],
        "toolUse",
    );
    session.result(
        "t1",
        "task",
        false,
        spawn_details(&[
            ("bg_1-2", "Unrelated live bg_1-2", None),
            ("bg_2-2", "Unrelated live bg_2-2", None),
            ("bg_3-2", "Unrelated live bg_3-2", None),
            ("bg_4-2", "Unrelated live bg_4-2", None),
            ("bg_5-2", "Unrelated live bg_5-2", None),
            ("bg_6-2", "Unrelated live bg_6-2", None),
        ]),
    );

    session.result(
        "w1",
        "wait",
        false,
        json!({
            "jobs": [
                {"id": "bg_1-2", "agentUrlId": 123, "type": "task", "status": "completed"},
                {"id": "bg_2-2", "agentUrlId": null, "type": "task", "status": "completed"},
                {"id": "bg_3-2", "agentUrlId": true, "type": "task", "status": "completed"},
                {"id": "bg_4-2", "agentUrlId": {}, "type": "task", "status": "completed"},
                {"id": "bg_5-2", "agentUrlId": [], "type": "task", "status": "completed"},
                {"id": "bg_6-2", "agentUrlId": "", "type": "task", "status": "completed"}
            ]
        }),
    );

    let page = session.newest();
    let list = page.subagents.as_ref().unwrap();
    for id in ["bg_1-2", "bg_2-2", "bg_3-2", "bg_4-2", "bg_5-2", "bg_6-2"] {
        assert_eq!(
            list.iter().find(|s| s.id == id).unwrap().status,
            TranscriptSubagentStatus::Running,
            "present invalid agentUrlId must not fall back to job.id for {id}"
        );
    }
    let mut idx = super::index::SessionIndex::new(&session.path);
    let _ = idx.refresh().unwrap();
    assert!(
        idx.records
            .iter()
            .all(|rec| rec.kind != super::index::Kind::WaitResult),
        "wait result with only invalid agentUrlId rows must not be classified as Kind::WaitResult"
    );
}

#[test]
fn wait_settlement_survives_1e400_in_malformed_siblings_and_structured_data() {
    let mut session = Fixture::new("subagents-wait-1e400");
    session.user("Survive out-of-range f64 numbers");
    session.assistant(
        vec![
            call("t1", "task", None, json!({"name": "Good"})),
            call("w1", "wait", None, json!({})),
        ],
        "toolUse",
    );
    session.result(
        "t1",
        "task",
        false,
        spawn_details(&[
            ("Good", "Valid completed sibling", None),
            ("KeepRunning", "Must stay running", None),
        ]),
    );

    let parent_id = session.last.clone().unwrap();
    session.next += 1;
    let id = format!("e{}", session.next);
    let ts_ms = session.ms(session.next);
    let ts_iso = format!("2026-10-23T10:01:{:02}.000Z", session.next % 60);
    let raw_line = format!(
        r#"{{"type":"message","id":"{id}","parentId":"{parent_id}","timestamp":"{ts_iso}","message":{{"role":"toolResult","toolCallId":"w1","toolName":"wait","isError":false,"timestamp":{ts_ms},"content":[1e400],"details":{{"structured":{{"data":[1e400,-1e400]}},"jobs":[{{"id":"KeepRunning","type":"task","status":1e400}},{{"id":1e400,"type":"task","status":"completed"}},{{"id":"KeepRunning","agentUrlId":1e400,"type":"task","status":"completed"}},{{"id":"Good","type":"task","status":"completed","elapsedMs":1e400,"durationMs":1e400,"settledAtMs":1e400,"structured":{{"data":1e400}}}}]}}}}}}"#
    );
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&session.path)
            .unwrap();
        writeln!(file, "{raw_line}").unwrap();
    }
    session.last = Some(id);

    let mut idx = super::index::SessionIndex::new(&session.path);
    let _ = idx.refresh().unwrap();
    assert!(
        idx.records
            .iter()
            .any(|rec| rec.kind == super::index::Kind::WaitResult),
        "valid sibling must still classify line as Kind::WaitResult despite 1e400"
    );

    let page = session.newest();
    let list = page.subagents.as_ref().unwrap();
    assert_eq!(
        list.iter().find(|s| s.id == "Good").unwrap().status,
        TranscriptSubagentStatus::Completed
    );
    assert_eq!(
        list.iter().find(|s| s.id == "KeepRunning").unwrap().status,
        TranscriptSubagentStatus::Running
    );
}

#[test]
fn wait_settlement_survives_lone_surrogate_in_either_row_order() {
    for (order_label, sibling_first) in [
        ("surrogate-before-valid", false),
        ("valid-before-surrogate", true),
    ] {
        let mut session = Fixture::new(&format!("subagents-wait-surrogate-{order_label}"));
        session.user("Survive escaped lone UTF-16 surrogates from JSON.stringify");
        session.assistant(
            vec![
                call("t1", "task", None, json!({"name": "Good"})),
                call("w1", "wait", None, json!({})),
            ],
            "toolUse",
        );
        session.result(
            "t1",
            "task",
            false,
            spawn_details(&[
                ("Good", "Valid completed sibling", None),
                ("KeepRunning", "Must stay running", None),
            ]),
        );

        let valid_row = r#"{"id":"Good","type":"task","status":"completed","durationMs":250}"#;
        let surrogate_rows = [
            // Escaped lone surrogate in resultText, errorText, status, and unknown key
            r#"{"id":"KeepRunning","type":"task","status":"\ud800","resultText":"prefix \ud800 suffix","errorText":"\udfff","\ud800":"ignored"}"#,
            // Escaped lone surrogate in agentUrlId must stay invalid and NEVER fall back to job.id
            r#"{"id":"KeepRunning","agentUrlId":"\ud800","type":"task","status":"completed","resultText":"\ud800"}"#,
            // Escaped lone surrogate in id
            r#"{"id":"\ud800","type":"task","status":"completed"}"#,
        ]
        .join(",");
        let jobs_json = if sibling_first {
            format!("{valid_row},{surrogate_rows}")
        } else {
            format!("{surrogate_rows},{valid_row}")
        };

        let parent_id = session.last.clone().unwrap();
        session.next += 1;
        let id = format!("e{}", session.next);
        let ts_ms = session.ms(session.next);
        let ts_iso = format!("2026-10-23T10:01:{:02}.000Z", session.next % 60);
        let raw_line = format!(
            r#"{{"type":"message","id":"{id}","parentId":"{parent_id}","timestamp":"{ts_iso}","message":{{"role":"toolResult","toolCallId":"w1","toolName":"wait","isError":false,"timestamp":{ts_ms},"content":[],"details":{{"jobs":[{jobs_json}]}}}}}}"#
        );
        {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&session.path)
                .unwrap();
            writeln!(file, "{raw_line}").unwrap();
        }
        session.last = Some(id);

        let mut idx = super::index::SessionIndex::new(&session.path);
        let _ = idx.refresh().unwrap();
        assert!(
            idx.records
                .iter()
                .any(|rec| rec.kind == super::index::Kind::WaitResult),
            "{order_label}: valid sibling must classify line as Kind::WaitResult"
        );

        let page = session.newest();
        let list = page.subagents.as_ref().unwrap();
        assert_eq!(
            list.iter().find(|s| s.id == "Good").unwrap().status,
            TranscriptSubagentStatus::Completed,
            "{order_label}: valid sibling must still settle"
        );
        assert_eq!(
            list.iter().find(|s| s.id == "KeepRunning").unwrap().status,
            TranscriptSubagentStatus::Running,
            "{order_label}: lone surrogate agentUrlId/status must never settle KeepRunning"
        );
    }
}

#[test]
fn wait_settlement_lightweight_decode_property_fuzz_300_seeded_cases() {
    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn pick(&mut self, bound: usize) -> usize {
            (self.next() as usize) % bound
        }
    }

    let start = std::time::Instant::now();
    let mut rng = SplitMix64(0x0054_7548_2026_u64);
    const BASES: &[&str] = &["bg_1", "bg_2", "bg_3"];

    for case in 0..300 {
        let mut session = Fixture::new(&format!("wait-decode-fuzz-{case}"));
        session.user("Fuzz wait settlement");
        let mut spawned_ids: Vec<(&str, &str, Option<&str>)> = Vec::new();
        let mut expected: std::collections::HashMap<String, TranscriptSubagentStatus> =
            std::collections::HashMap::new();
        for &base in BASES {
            spawned_ids.push((base, "work", None));
            expected.insert(base.to_owned(), TranscriptSubagentStatus::Running);
            if rng.pick(2) == 0 {
                let suffixed: &'static str = match base {
                    "bg_1" => "bg_1-2",
                    "bg_2" => "bg_2-2",
                    _ => "bg_3-2",
                };
                spawned_ids.push((suffixed, "unrelated", None));
                expected.insert(suffixed.to_owned(), TranscriptSubagentStatus::Running);
            }
        }
        session.assistant(
            vec![
                call("t1", "task", None, json!({"name": "batch"})),
                call("w1", "wait", None, json!({})),
            ],
            "toolUse",
        );
        session.result("t1", "task", false, spawn_details(&spawned_ids));

        let mut job_fragments = Vec::new();
        let mut expected_has_terminal_task = false;
        let row_count = 1 + rng.pick(8);
        for _ in 0..row_count {
            match rng.pick(6) {
                // Malformed non-object, 1e400 field, lone surrogate, or incomplete row
                0 => {
                    let bad = match rng.pick(11) {
                        0 => "null",
                        1 => "123",
                        2 => r#""stray""#,
                        3 => "[]",
                        4 => r#"{"type":"bash","status":"completed"}"#,
                        5 => r#"{"id":42,"type":true,"status":null}"#,
                        6 => r#"{"id":"bg_1","type":"task","status":1e400}"#,
                        7 => r#"{"id":1e400,"type":"task","status":"completed"}"#,
                        8 => {
                            r#"{"id":"bg_1","type":"task","status":"\ud800","resultText":"bad \ud800"}"#
                        }
                        9 => r#"{"\ud800":1,"id":"\udfff","type":"task","status":"completed"}"#,
                        _ => "1e400",
                    };
                    job_fragments.push(bad.to_owned());
                }
                // Valid task row with colliding `id` and `agentUrlId` + optional deep opaque payload + 1e400
                1 | 2 => {
                    let base = BASES[rng.pick(BASES.len())];
                    let job_id = format!("{base}-2");
                    let use_url_id = rng.pick(3) != 0;
                    let (raw_status, want) = match rng.pick(3) {
                        0 => ("completed", TranscriptSubagentStatus::Completed),
                        1 => ("failed", TranscriptSubagentStatus::Failed),
                        _ => ("cancelled", TranscriptSubagentStatus::Aborted),
                    };
                    let depth = if rng.pick(3) == 0 {
                        130 + rng.pick(25)
                    } else {
                        rng.pick(8)
                    };
                    let opaque = nested_json_array(depth);
                    let url_field = if use_url_id {
                        format!(r#","agentUrlId":"{base}""#)
                    } else {
                        String::new()
                    };
                    let extra_huge = if rng.pick(3) == 0 {
                        r#","elapsedMs":1e400"#
                    } else {
                        ""
                    };
                    job_fragments.push(format!(
                        r#"{{"id":"{job_id}"{url_field},"type":"task","status":"{raw_status}","durationMs":100{extra_huge},"structured":{{"data":{opaque}}}}}"#
                    ));
                    expected_has_terminal_task = true;
                    let target = if use_url_id { base } else { job_id.as_str() };
                    if let Some(status) = expected.get_mut(target) {
                        if *status == TranscriptSubagentStatus::Running {
                            *status = want;
                        }
                    }
                }
                // Running task row or bash row — must not settle
                3 => {
                    let base = BASES[rng.pick(BASES.len())];
                    if rng.pick(2) == 0 {
                        job_fragments.push(format!(
                            r#"{{"id":"{base}","type":"task","status":"running"}}"#
                        ));
                    } else {
                        job_fragments.push(format!(
                            r#"{{"id":"{base}","type":"bash","status":"completed"}}"#
                        ));
                    }
                }
                // Present non-string / empty / lone-surrogate agentUrlId colliding with live `bg_1-2` — must never fall back
                4 => {
                    let invalid_url = match rng.pick(7) {
                        0 => "123",
                        1 => "null",
                        2 => "true",
                        3 => "{}",
                        4 => "1e400",
                        5 => r#""\ud800""#,
                        _ => r#""""#,
                    };
                    job_fragments.push(format!(
                        r#"{{"id":"bg_1-2","agentUrlId":{invalid_url},"type":"task","status":"completed"}}"#
                    ));
                }
                // Unknown string agentUrlId colliding with live `bg_1-2` — valid terminal task row (so index classifies), must never fall back
                _ => {
                    expected_has_terminal_task = true;
                    job_fragments.push(
                        r#"{"id":"bg_1-2","agentUrlId":"bg_missing","type":"task","status":"completed"}"#
                            .to_owned(),
                    );
                }
            }
        }

        let top_depth = if rng.pick(3) == 0 { 132 } else { 2 };
        let top_opaque = nested_json_array(top_depth);
        let top_huge = if rng.pick(2) == 0 { "1e400" } else { "0" };
        let parent_id = session.last.clone().unwrap();
        session.next += 1;
        let id = format!("e{}", session.next);
        let ts_ms = session.ms(session.next);
        let ts_iso = format!("2026-10-23T10:02:{:02}.000Z", session.next % 60);
        let jobs_json = job_fragments.join(",");
        let raw_line = format!(
            r#"{{"type":"message","id":"{id}","parentId":"{parent_id}","timestamp":"{ts_iso}","message":{{"role":"toolResult","toolCallId":"w1","toolName":"wait","isError":false,"timestamp":{ts_ms},"content":{top_opaque},"details":{{"structured":{{"data":{top_opaque},"huge":{top_huge}}},"jobs":[{jobs_json}]}}}}}}"#
        );
        {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&session.path)
                .unwrap();
            writeln!(file, "{raw_line}").unwrap();
        }
        session.last = Some(id);

        // Assert index classification agrees 100% with settlement extraction!
        let mut idx = super::index::SessionIndex::new(&session.path);
        let _ = idx.refresh().unwrap();
        let indexed_as_wait = idx
            .records
            .iter()
            .any(|rec| rec.kind == super::index::Kind::WaitResult);
        assert_eq!(
            indexed_as_wait, expected_has_terminal_task,
            "case {case} index/settlement classification mismatch: {raw_line}"
        );

        let actual: std::collections::HashMap<String, TranscriptSubagentStatus> = session
            .newest()
            .subagents
            .unwrap_or_default()
            .into_iter()
            .map(|s| (s.id, s.status))
            .collect();
        assert_eq!(actual, expected, "case {case} mismatch: {raw_line}");
    }
    assert!(
        start.elapsed() < std::time::Duration::from_secs(15),
        "300 seeded cases exceeded bounded runtime: {:?}",
        start.elapsed()
    );
}

#[test]
fn subagents_state_machine_property_fuzz_250_seeded_sessions() {
    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn pick(&mut self, bound: usize) -> usize {
            (self.next() as usize) % bound
        }
    }

    const IDS: &[&str] = &["Alpha", "Beta", "Gamma", "Delta"];
    let mut rng = SplitMix64(0x5EED_2026_u64);

    for case in 0..250 {
        let mut session = Fixture::new(&format!("subagents-fuzz-{case}"));
        let mut expected: std::collections::HashMap<String, (TranscriptSubagentStatus, usize)> =
            std::collections::HashMap::new();
        let mut turn = 0usize;
        let mut call_seq = 0usize;
        let steps = 4 + rng.pick(16);

        session.user("Start");
        for _ in 0..steps {
            let id = IDS[rng.pick(IDS.len())];
            match rng.pick(8) {
                // Background spawn
                0 | 1 => {
                    call_seq += 1;
                    let cid = format!("c{call_seq}");
                    session.assistant(
                        vec![call(&cid, "task", None, json!({"name": id}))],
                        "toolUse",
                    );
                    session.result(&cid, "task", false, spawn_details(&[(id, "work", None)]));
                    expected.insert(id.to_owned(), (TranscriptSubagentStatus::Running, turn));
                }
                // `wait` polling tick (`running`) — must not settle anything
                2 => {
                    call_seq += 1;
                    let cid = format!("c{call_seq}");
                    session.assistant(vec![call(&cid, "wait", None, json!({}))], "toolUse");
                    session.result(
                        &cid,
                        "wait",
                        false,
                        json!({"jobs": [{"id": id, "type": "task", "status": "running", "durationMs": 500}]}),
                    );
                }
                // `wait` terminal settlement (completed / failed / cancelled)
                3 | 4 => {
                    call_seq += 1;
                    let cid = format!("c{call_seq}");
                    let (raw_status, error_text, want) = match rng.pick(3) {
                        0 => (
                            "completed",
                            Value::Null,
                            TranscriptSubagentStatus::Completed,
                        ),
                        1 => (
                            "failed",
                            json!(format!(
                                "<task-result id=\"{id}\" status=\"failed\"></task-result>"
                            )),
                            TranscriptSubagentStatus::Failed,
                        ),
                        _ => (
                            "failed",
                            json!(format!(
                                "<task-result id=\"{id}\" status=\"cancelled\"></task-result>"
                            )),
                            TranscriptSubagentStatus::Aborted,
                        ),
                    };
                    session.assistant(vec![call(&cid, "wait", None, json!({}))], "toolUse");
                    session.result(
                        &cid,
                        "wait",
                        false,
                        json!({"jobs": [{
                            "id": id,
                            "type": "task",
                            "status": raw_status,
                            "durationMs": 1_234,
                            "errorText": error_text
                        }]}),
                    );
                    if let Some((st, _)) = expected.get_mut(id) {
                        if *st == TranscriptSubagentStatus::Running {
                            *st = want;
                        }
                    }
                }
                // `async-result` settlement
                5 => {
                    let (raw, want) = if rng.pick(2) == 0 {
                        ("completed", TranscriptSubagentStatus::Completed)
                    } else {
                        ("failed", TranscriptSubagentStatus::Failed)
                    };
                    session.push(json!({
                        "type": "custom_message",
                        "customType": "async-result",
                        "content": format!("<task-result id=\"{id}\" agent=\"task\" status=\"{raw}\"></task-result>"),
                        "details": {"jobs": [{"jobId": id, "type": "task", "durationMs": 999}]}
                    }));
                    if let Some((st, _)) = expected.get_mut(id) {
                        if *st == TranscriptSubagentStatus::Running {
                            *st = want;
                        }
                    }
                }
                // New user turn
                6 => {
                    turn += 1;
                    session.user(&format!("Turn {turn}"));
                }
                // `/clear` reset boundary
                _ => {
                    session.push(json!({"type": "reset_boundary"}));
                    expected.clear();
                    turn += 1;
                }
            }
        }

        let page = session.newest();
        let actual: std::collections::HashMap<String, TranscriptSubagentStatus> = page
            .subagents
            .unwrap_or_default()
            .into_iter()
            .map(|s| {
                if s.status != TranscriptSubagentStatus::Running {
                    assert!(
                        s.finished_ms.is_some(),
                        "case {case}: settled {} lacks finished_ms",
                        s.id
                    );
                    assert!(
                        s.duration_ms.is_some(),
                        "case {case}: settled {} lacks duration_ms",
                        s.id
                    );
                }
                (s.id, s.status)
            })
            .collect();
        let want: std::collections::HashMap<String, TranscriptSubagentStatus> = expected
            .into_iter()
            .filter(|(_, (st, spawned_turn))| {
                *st == TranscriptSubagentStatus::Running || *spawned_turn == turn
            })
            .map(|(id, (st, _))| (id, st))
            .collect();
        assert_eq!(actual, want, "case {case}: state mismatch");
    }
}

#[test]
fn the_subagent_param_pages_only_a_real_child_of_the_session() {
    let mut session = Fixture::new("subagents-page");
    session.user("Review it");
    let parent = session.path.to_string_lossy().into_owned();
    let child = child_file(&session.path, "Rev", &parent);
    append(
        &child,
        &[
            json!({"type": "message", "id": "c1", "parentId": null, "timestamp": "2026-10-23T10:01:00.000Z", "message": {"role": "user", "content": [{"type": "text", "text": "Review the head"}], "timestamp": 1}}),
            json!({"type": "message", "id": "c2", "parentId": "c1", "timestamp": "2026-10-23T10:01:05.000Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "Looks good."}], "stopReason": "stop", "timestamp": 2}}),
        ],
    );
    let subagent = |id: &str| PageRequest {
        subagent: Some(id.into()),
        ..PageRequest::default()
    };
    let page = read_page(&session.path, &subagent("Rev")).unwrap();
    assert_eq!(page.session_id, "child-Rev");
    assert_eq!(kinds(&page.entries), vec!["user", "reply", "turn_end"]);
    // Its cursors page the child, not the parent.
    let after = read_page(
        &session.path,
        &PageRequest {
            after: Some(page.after.clone()),
            ..subagent("Rev")
        },
    )
    .unwrap();
    assert!(after.entries.is_empty());

    // Valid session files that name the parent, but outside its directory.
    child_file(&session.path, "../Escape", &parent);
    child_file(&session.path, "a/b", &parent);
    // In the directory, but another session's.
    child_file(&session.path, "Stray", "/elsewhere/session.jsonl");
    for id in [
        "../Escape",
        "a/b",
        "..",
        "",
        "Missing",
        "Stray",
        "Rev.jsonl",
    ] {
        let error = read_page(&session.path, &subagent(id)).unwrap_err();
        assert_eq!(error.code(), "subagent_not_found", "{id:?}");
    }
}

#[test]
fn a_subagents_own_subagents_are_shown_and_paged_by_their_dotted_ids() {
    let mut session = Fixture::new("nested-subagents");
    session.user("Review it");
    let main = session.path.to_string_lossy().into_owned();
    let rev = child_file(&session.path, "Rev", &main);
    append(
        &rev,
        &[json!({
            "type": "message", "id": "r1", "parentId": null, "timestamp": "2026-10-23T10:01:00.000Z",
            "message": {
                "role": "toolResult", "toolCallId": "t1", "toolName": "task", "isError": false,
                "content": [], "details": spawn_details(&[("Rev.Scout", "Look around", None)]),
            },
        })],
    );
    let scout = child_file(&rev, "Rev.Scout", &rev.to_string_lossy());
    append(
        &scout,
        &[json!({
            "type": "custom", "customType": "tool_execution_start", "id": "s1", "parentId": null,
            "timestamp": "2026-10-23T10:02:00.000Z",
            "data": {"toolCallId": "c1", "toolName": "read", "intent": "Reading the parser"},
        })],
    );
    child_file(&scout, "Rev.Scout.Deep", &scout.to_string_lossy());
    // One no `task` record lists, as an `eval` cell spawns it.
    child_file(&rev, "Rev.Cell", &rev.to_string_lossy());

    let page = |id: &str| {
        let request = PageRequest {
            subagent: Some(id.into()),
            ..PageRequest::default()
        };
        read_page(&session.path, &request)
    };
    let mut listed = page("Rev").unwrap().subagents.unwrap();
    listed.sort_by(|a, b| a.id.cmp(&b.id));
    assert_eq!(listed.len(), 2, "{listed:?}");
    assert_eq!(listed[0].id, "Rev.Cell");
    assert_eq!(listed[1].id, "Rev.Scout");
    assert!(listed[1].has_transcript);
    assert_eq!(listed[1].last_intent.as_deref(), Some("Reading the parser"));
    for id in ["Rev.Scout", "Rev.Scout.Deep", "Rev.Cell"] {
        assert_eq!(page(id).unwrap().session_id, format!("child-{id}"));
    }

    // Real files whose own header, or one on the way to them, names another
    // session; and ids that are no chain of names.
    child_file(&rev, "Rev.Stray", &main);
    let other = child_file(&session.path, "Other", "/elsewhere/session.jsonl");
    child_file(&other, "Other.Scout", &other.to_string_lossy());
    child_file(&rev, "../Escape", &rev.to_string_lossy());
    for id in [
        "Rev.Stray",
        "Other.Scout",
        "Rev.Missing",
        "Scout",
        "Rev.",
        ".Rev",
        "Rev..Scout",
        "Rev.Scout.",
        "Rev/Rev.Scout",
        "Rev.../Escape",
        "Rev./../Escape",
        "Rev.\\Scout",
        "..",
    ] {
        let error = page(id).err().map(|error| error.code());
        assert_eq!(error, Some("subagent_not_found"), "{id:?}");
    }
}

#[test]
fn task_step_details_and_results_name_the_subagents() {
    let names = |arguments: Value| normalize::step_detail("task", Some(&arguments));
    assert_eq!(
        names(json!({"agent": "explore", "name": "Scout", "task": "Find it"})).as_deref(),
        Some("Scout")
    );
    assert_eq!(
        names(json!({"agent": "explore", "task": "\n  Find the bug\nin detail"})).as_deref(),
        Some("Find the bug"),
        "an unnamed spawn shows its assignment's first line"
    );
    assert_eq!(
        names(json!({"context": "{\"secret\": 1}", "tasks": []})),
        None,
        "never the raw arguments"
    );
    let status = |text: &str| normalize::task_result_status(text, "Rev");
    for (envelope, expected) in [
        ("completed", Some(TranscriptSubagentStatus::Completed)),
        ("failed (exit 1)", Some(TranscriptSubagentStatus::Failed)),
        ("merge failed", Some(TranscriptSubagentStatus::Failed)),
        ("cancelled", Some(TranscriptSubagentStatus::Aborted)),
        ("parked", Some(TranscriptSubagentStatus::Unknown)),
    ] {
        let text = format!(
            "<task-result id=\"Other\" agent=\"a\" status=\"completed\">x</task-result>\n<task-result id=\"Rev\" agent=\"reviewer\" status=\"{envelope}\" duration=\"3s\">"
        );
        assert_eq!(status(&text), expected, "{envelope}");
    }
    assert_eq!(status("Background job Rev has completed."), None);
}

fn user_origins(page: &Page) -> Vec<(String, Option<crate::terminal::TurnOrigin>)> {
    page.entries
        .iter()
        .filter_map(|entry| match entry {
            TranscriptEntry::User { text, origin, .. } => Some((text.clone(), *origin)),
            _ => None,
        })
        .collect()
}

fn other_prompt(text: &str, submitted_unix_ms: u64) -> BrokeredPrompt {
    BrokeredPrompt::new(text, submitted_unix_ms, crate::terminal::TurnOrigin::Other)
}

#[test]
fn owner_app_prompts_mark_their_user_turns_mine() {
    use crate::terminal::TurnOrigin;

    let mut session = Fixture::new("origin-mine");
    let app_at = session.ms(session.next + 1);
    session.user("fix the build");
    session.assistant(vec![text("fixed")], "stop");
    let cli_at = session.ms(session.next + 1);
    session.user("fix the build");
    session.assistant(vec![text("already fixed")], "stop");
    // A guest's prompt reaches herdr without `input_source`.
    let guest_at = session.ms(session.next + 1);
    session.user("summarise the logs");
    session.assistant(vec![text("clean")], "stop");
    session.user("typed in the pane");
    session.assistant(vec![text("ok")], "stop");
    let late_ms = session.ms(session.next + 1);
    session.user("queued too long");
    let prompts = vec![
        // Queued past the delivery window: its turn stays unknown.
        BrokeredPrompt::new(
            "queued too long",
            late_ms - 10 * 60 * 1_000 - 1,
            TurnOrigin::Mine,
        ),
        BrokeredPrompt::new("fix the build", app_at, TurnOrigin::Mine),
        other_prompt("fix the build", cli_at),
        other_prompt("summarise the logs", guest_at),
    ];

    let page = read_page(
        &session.path,
        &PageRequest {
            brokered_prompts: prompts,
            ..PageRequest::default()
        },
    )
    .unwrap();
    assert_eq!(
        user_origins(&page),
        vec![
            ("fix the build".into(), Some(TurnOrigin::Mine)),
            ("fix the build".into(), Some(TurnOrigin::Other)),
            ("summarise the logs".into(), Some(TurnOrigin::Other)),
            ("typed in the pane".into(), None),
            ("queued too long".into(), None),
        ]
    );
    let wire = serde_json::to_value(&page.entries).unwrap();
    let users: Vec<_> = wire
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["kind"] == "user")
        .collect();
    assert_eq!(users[0]["origin"], "mine");
    assert_eq!(users[1]["origin"], "other");
    assert!(
        users[3].get("origin").is_none(),
        "unknown turns omit origin"
    );
}

#[test]
fn brokered_non_owner_prompts_mark_their_user_turns_in_order() {
    use crate::terminal::TurnOrigin;

    let mut session = Fixture::new("origin");
    // Typed by the owner before herdr brokered anything with the same text.
    session.user("review PR 12");
    session.assistant(vec![text("ok")], "stop");
    for _ in 0..6 {
        session.push(json!({"type": "model_change", "model": "m"}));
    }
    let brokered_at = session.ms(session.next + 1);
    session.user("review PR 12");
    session.assistant(vec![text("done")], "stop");
    session.user("check the logs");
    session.assistant(vec![text("clean")], "stop");
    session.user("review PR 12");
    let prompts = vec![other_prompt("review PR 12\r\n", brokered_at)];

    let page = read_page(
        &session.path,
        &PageRequest {
            brokered_prompts: prompts.clone(),
            ..PageRequest::default()
        },
    )
    .unwrap();
    assert_eq!(
        user_origins(&page),
        vec![
            ("review PR 12".into(), None),
            ("review PR 12".into(), Some(TurnOrigin::Other)),
            ("check the logs".into(), None),
            ("review PR 12".into(), None),
        ]
    );
    let wire = serde_json::to_value(&page.entries).unwrap();
    let users: Vec<_> = wire
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["kind"] == "user")
        .collect();
    assert_eq!(users[1]["origin"], "other");
    assert!(users[0].get("origin").is_none(), "owner turns omit origin");

    // A page that starts after the match still marks it the same way.
    let older = read_page(
        &session.path,
        &PageRequest {
            limit: Some(1),
            brokered_prompts: prompts,
            ..PageRequest::default()
        },
    )
    .unwrap();
    assert_eq!(user_origins(&older), vec![("review PR 12".into(), None)]);
}

#[test]
fn without_remembered_prompts_no_user_turn_is_marked() {
    let mut session = Fixture::new("origin-none");
    session.user("gitmoot review PR 12");
    let page = session.newest();
    assert_eq!(
        user_origins(&page),
        vec![("gitmoot review PR 12".into(), None)]
    );
}

/// The origins a page updates, by entry id.
fn origin_updates(page: &Page) -> Vec<(String, Option<crate::terminal::TurnOrigin>)> {
    page.origin_updates
        .iter()
        .map(|update| (update.id.clone(), update.origin))
        .collect()
}

/// The ids of the user entries a page carries.
fn user_ids(page: &Page) -> Vec<String> {
    page.entries
        .iter()
        .filter_map(|entry| match entry {
            TranscriptEntry::User { id, .. } => Some(id.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn every_user_entry_marked_after_it_was_sent_gets_its_origin_on_the_next_after_page() {
    use crate::terminal::TurnOrigin;

    // Two automation prompts; the client first read both entries before
    // either was confirmed delivered.
    let mut session = Fixture::new("origin-late");
    let first_at = session.ms(session.next + 1);
    session.user("first automation");
    session.assistant(vec![text("ok")], "stop");
    let second_at = session.ms(session.next + 1);
    session.user("second automation");
    let request = |after: Option<&str>, prompts: Vec<BrokeredPrompt>| PageRequest {
        after: after.map(str::to_owned),
        brokered_prompts: prompts,
        ..PageRequest::default()
    };
    let first = read_page(&session.path, &request(None, Vec::new())).unwrap();
    assert_eq!(
        user_origins(&first),
        vec![
            ("first automation".into(), None),
            ("second automation".into(), None)
        ]
    );
    assert!(first.origin_updates.is_empty(), "newest pages have none");
    let held = user_ids(&first);

    // Both are confirmed; the next `after` page updates both by id, oldest
    // first, and sends neither entry again.
    let delivered = vec![
        other_prompt("first automation", first_at),
        other_prompt("second automation", second_at),
    ];
    session.assistant(vec![text("on it")], "stop");
    let next = read_page(
        &session.path,
        &request(Some(&first.after), delivered.clone()),
    )
    .unwrap();
    assert!(user_origins(&next).is_empty(), "{:?}", next.entries);
    assert_eq!(
        origin_updates(&next),
        vec![
            (held[0].clone(), Some(TurnOrigin::Other)),
            (held[1].clone(), Some(TurnOrigin::Other)),
        ]
    );

    // Nothing changed since: no update again.
    let again = read_page(&session.path, &request(Some(&next.after), delivered)).unwrap();
    assert!(
        again.origin_updates.is_empty(),
        "{:?}",
        again.origin_updates
    );
}
/// An `after` page lists the entries it re-sent from before the cursor (the
/// step whose status changed), and nothing that was appended since, whatever
/// its origin or clock. The late-marked prompt is not re-sent: its origin
/// goes as an update.
#[test]
fn an_after_page_lists_its_resent_entries() {
    let mut session = Fixture::new("resent");
    let automation_at = session.ms(session.next + 1);
    let automation = session.user("automation");
    let message = session.assistant(
        vec![call("c1", "bash", Some("Building"), json!({}))],
        "toolUse",
    );
    let request =
        |before: Option<&str>, after: Option<&str>, prompts: Vec<BrokeredPrompt>| PageRequest {
            before: before.map(str::to_owned),
            after: after.map(str::to_owned),
            brokered_prompts: prompts,
            ..PageRequest::default()
        };
    let first = read_page(&session.path, &request(None, None, Vec::new())).unwrap();
    assert_eq!(first.resent, None, "newest pages omit it");

    session.result("c1", "bash", false, json!({}));
    let reply = session.assistant(vec![text("built")], "stop");
    let guest = session.user("guest prompt");
    let delivered = vec![other_prompt("automation\r\n", automation_at)];
    let next = read_page(
        &session.path,
        &request(None, Some(&first.after), delivered.clone()),
    )
    .unwrap();
    let step = format!("{message}:c1");
    assert_eq!(next.resent, Some(vec![step.clone()]));
    assert_eq!(ids(&next.entries)[0], step, "re-sent entries come first");
    assert!(!ids(&next.entries).contains(&automation), "{next:?}");
    assert_eq!(
        origin_updates(&next),
        vec![(automation, Some(crate::terminal::TurnOrigin::Other))]
    );
    let all = ids(&next.entries);
    assert!(all.contains(&guest), "{all:?}");
    assert!(all.iter().any(|id| id.starts_with(&reply)), "{all:?}");

    let tail = read_page(
        &session.path,
        &PageRequest {
            limit: Some(1),
            ..request(None, None, delivered.clone())
        },
    )
    .unwrap();
    let older = read_page(
        &session.path,
        &request(Some(tail.before.as_deref().unwrap()), None, delivered),
    )
    .unwrap();
    assert_eq!(older.resent, None, "before pages omit it");
}

/// A step whose status changed is re-sent by itself and listed.
#[test]
fn a_changed_step_is_listed_as_resent() {
    let mut session = Fixture::new("resent-step");
    session.user("go");
    let message = session.assistant(
        vec![call("c1", "bash", Some("Building"), json!({}))],
        "toolUse",
    );
    let first = session.newest();
    session.result("c1", "bash", false, json!({}));
    let update = session.page(None, Some(&first.after), None);
    assert_eq!(update.resent, Some(vec![format!("{message}:c1")]));
}

/// An `after` page that re-sent nothing says so with an empty list.
#[test]
fn an_after_page_with_only_new_entries_has_an_empty_resent() {
    let mut session = Fixture::new("resent-none");
    session.user("go");
    session.assistant(vec![text("ok")], "stop");
    let first = session.newest();
    let idle = session.page(None, Some(&first.after), None);
    assert_eq!(idle.resent, Some(Vec::new()));
    session.user("again");
    session.assistant(vec![text("done")], "stop");
    let next = session.page(None, Some(&first.after), None);
    assert!(!next.entries.is_empty());
    assert_eq!(next.resent, Some(Vec::new()));
}

/// A long-running agent shared with a guest: the client loaded only the
/// newest turn. When the guest's next prompt is delivered, the `after` page
/// updates the held entry only: never the guest's older prompt from history
/// the client never loaded.
#[test]
fn an_after_page_updates_origins_only_in_the_clients_window() {
    use crate::terminal::TurnOrigin;

    let mut session = Fixture::new("origin-floor");
    let old_at = session.ms(session.next + 1);
    session.user("guest: old question");
    session.assistant(vec![text("old answer")], "stop");
    let held_at = session.ms(session.next + 1);
    session.user("guest: held question");
    session.assistant(vec![text("held answer")], "stop");
    let request =
        |after: Option<&str>, limit: Option<u32>, prompts: Vec<BrokeredPrompt>| PageRequest {
            after: after.map(str::to_owned),
            limit,
            brokered_prompts: prompts,
            ..PageRequest::default()
        };
    let served = vec![other_prompt("guest: old question", old_at)];
    let first = read_page(&session.path, &request(None, Some(1), served)).unwrap();
    assert_eq!(
        user_origins(&first),
        vec![("guest: held question".into(), None)]
    );
    let held = user_ids(&first);

    let new_at = session.ms(session.next + 1);
    session.user("guest: new question");
    session.assistant(vec![text("new answer")], "stop");
    let delivered = vec![
        other_prompt("guest: old question", old_at),
        other_prompt("guest: held question", held_at),
        other_prompt("guest: new question", new_at),
    ];
    let next = read_page(
        &session.path,
        &request(Some(&first.after), None, delivered.clone()),
    )
    .unwrap();
    assert_eq!(
        origin_updates(&next),
        vec![(held[0].clone(), Some(TurnOrigin::Other))]
    );
    assert_eq!(
        user_origins(&next),
        vec![("guest: new question".into(), Some(TurnOrigin::Other))]
    );

    // The floor stays with the window the next `after` page extends: what it
    // holds is as served, and the newest entry comes marked.
    let last_at = session.ms(session.next + 1);
    session.user("guest: last question");
    let mut all = delivered;
    all.push(other_prompt("guest: last question", last_at));
    let later = read_page(&session.path, &request(Some(&next.after), None, all)).unwrap();
    assert!(
        later.origin_updates.is_empty(),
        "{:?}",
        later.origin_updates
    );
    assert_eq!(
        user_origins(&later),
        vec![("guest: last question".into(), Some(TurnOrigin::Other))]
    );
}

/// The client read the newest turn, then scrolled in the older one while
/// both prompts were still unconfirmed. Once both are delivered, its next
/// `after` poll (on the newest page's cursor, saying it holds the session
/// from its start) updates both entries, oldest first, not only the newest.
#[test]
fn scrolled_history_receives_late_origin_updates() {
    use crate::terminal::TurnOrigin;

    let mut session = Fixture::new("origin-scrolled");
    let first_at = session.ms(session.next + 1);
    session.user("guest: first question");
    session.assistant(vec![text("first answer")], "stop");
    let second_at = session.ms(session.next + 1);
    session.user("guest: second question");
    session.assistant(vec![text("second answer")], "stop");
    let newest = read_page(
        &session.path,
        &PageRequest {
            limit: Some(1),
            ..PageRequest::default()
        },
    )
    .unwrap();
    let older = read_page(
        &session.path,
        &PageRequest {
            before: newest.before.clone(),
            limit: Some(1),
            ..PageRequest::default()
        },
    )
    .unwrap();
    assert_eq!(
        user_origins(&older),
        vec![("guest: first question".into(), None)]
    );
    assert_eq!(older.before, None, "the client now holds the whole session");
    let held = [user_ids(&older), user_ids(&newest)].concat();

    let delivered = vec![
        other_prompt("guest: first question", first_at),
        other_prompt("guest: second question", second_at),
    ];
    let next = read_page(
        &session.path,
        &PageRequest {
            after: Some(newest.after.clone()),
            held_from: Some(older.before.clone().unwrap_or_default()),
            brokered_prompts: delivered,
            ..PageRequest::default()
        },
    )
    .unwrap();
    assert!(user_origins(&next).is_empty(), "{:?}", next.entries);
    assert_eq!(
        origin_updates(&next),
        vec![
            (held[0].clone(), Some(TurnOrigin::Other)),
            (held[1].clone(), Some(TurnOrigin::Other)),
        ]
    );
}

/// #434: the client scrolled in guest 2's older turn while its prompt was
/// unconfirmed, but its next `after` poll left before the scroll landed and
/// still said it held only the newest page. That poll consumed the changed
/// fingerprint. The poll after it, saying it holds the whole session with the
/// same prompts, must still bring the newly held entry's late origin, once.
#[test]
fn a_widened_floor_updates_late_origins_of_newly_held_history() {
    use crate::terminal::TurnOrigin;

    let mut session = Fixture::new("origin-widened");
    let older_at = session.ms(session.next + 1);
    session.user("guest 2: older question");
    session.assistant(vec![text("older answer")], "stop");
    let newer_at = session.ms(session.next + 1);
    session.user("guest: newer question");
    session.assistant(vec![text("newer answer")], "stop");
    let newest = read_page(
        &session.path,
        &PageRequest {
            limit: Some(1),
            ..PageRequest::default()
        },
    )
    .unwrap();
    let older = read_page(
        &session.path,
        &PageRequest {
            before: newest.before.clone(),
            limit: Some(1),
            ..PageRequest::default()
        },
    )
    .unwrap();
    assert_eq!(
        user_origins(&older),
        vec![("guest 2: older question".into(), None)]
    );
    assert_eq!(older.before, None);

    let delivered = vec![
        other_prompt("guest 2: older question", older_at),
        other_prompt("guest: newer question", newer_at),
    ];
    let poll = |after: &str, held_from: Option<String>| {
        read_page(
            &session.path,
            &PageRequest {
                after: Some(after.to_owned()),
                held_from,
                brokered_prompts: delivered.clone(),
                ..PageRequest::default()
            },
        )
        .unwrap()
    };
    // In flight before the older page landed: the newest page's window only.
    let first = poll(&newest.after, newest.before.clone());
    assert_eq!(
        origin_updates(&first),
        vec![(user_ids(&newest)[0].clone(), Some(TurnOrigin::Other))]
    );
    // Same prompts, wider window: the newly held entry gets its origin.
    let widened = poll(&first.after, Some(String::new()));
    assert_eq!(
        origin_updates(&widened),
        vec![(user_ids(&older)[0].clone(), Some(TurnOrigin::Other))]
    );
    // Nothing more once the window and the prompts are both as served.
    let settled = poll(&widened.after, Some(String::new()));
    assert!(
        settled.origin_updates.is_empty(),
        "{:?}",
        settled.origin_updates
    );
    for page in [&first, &widened, &settled] {
        assert!(user_origins(page).is_empty(), "{:?}", page.entries);
    }
}

/// #652 review, without a byte budget: a held 950 KiB pasted log is marked
/// late on the poll where an ask comes up. The update names the entry by id,
/// so the reply stays small beside the ask, and it goes once.
#[test]
fn a_late_mark_on_a_huge_held_prompt_goes_once_beside_a_pending_ask() {
    use crate::terminal::TurnOrigin;

    let mut session = Fixture::new("origin-update-huge");
    let at = session.ms(session.next + 1);
    let pasted = format!("guest: pasted log {}", "z".repeat(950 * 1024));
    let id = session.user(&pasted);
    session.assistant(vec![text("read it")], "stop");
    let held = session.newest();
    assert_eq!(user_origins(&held), vec![(pasted.clone(), None)]);
    session.assistant(
        vec![call(
            "f1",
            "ask",
            Some("Asking"),
            json!({"html": FORM_HTML}),
        )],
        "toolUse",
    );
    let poll = |after: &str| {
        read_page(
            &session.path,
            &PageRequest {
                after: Some(after.to_owned()),
                brokered_prompts: vec![other_prompt(&pasted, at)],
                ..PageRequest::default()
            },
        )
        .unwrap()
    };
    let asking = poll(&held.after);
    assert!(asking.pending_ask.is_some(), "the ask is pending");
    assert!(
        user_origins(&asking).is_empty(),
        "the log is not sent again"
    );
    assert_eq!(origin_updates(&asking), vec![(id, Some(TurnOrigin::Other))]);
    let bytes = serde_json::to_vec(&asking.entries).unwrap().len()
        + serde_json::to_vec(&asking.origin_updates).unwrap().len();
    assert!(bytes < 64 * 1024, "a {bytes}-byte page");
    let settled = poll(&asking.after);
    assert!(
        settled.origin_updates.is_empty(),
        "{:?}",
        settled.origin_updates
    );
}

/// More held entries owe their origin than one reply carries
/// (`ORIGIN_UPDATE_LIMIT`): the rest stay owed in the cursor and go on the
/// next poll, each entry once.
#[test]
fn origin_updates_past_the_cap_go_on_the_next_poll() {
    use crate::agent_transcript::ORIGIN_UPDATE_LIMIT;

    let count = ORIGIN_UPDATE_LIMIT + 100;
    let mut session = Fixture::new("origin-update-cap");
    for n in 0..count {
        session.user(&format!("turn {n}"));
        session.assistant(vec![text("ok")], "stop");
    }
    let newest = session.page(None, None, Some(1));
    // The client now holds the whole session, the history before the newest
    // page with no origins known: every entry there owes its origin.
    let poll = |after: &str| {
        read_page(
            &session.path,
            &PageRequest {
                after: Some(after.to_owned()),
                held_from: Some(String::new()),
                ..PageRequest::default()
            },
        )
        .unwrap()
    };
    let first = poll(&newest.after);
    assert_eq!(first.origin_updates.len(), ORIGIN_UPDATE_LIMIT);
    let second = poll(&first.after);
    let third = poll(&second.after);
    assert!(
        third.origin_updates.is_empty(),
        "{:?}",
        third.origin_updates
    );
    let sent = [origin_updates(&first), origin_updates(&second)].concat();
    assert!(sent.iter().all(|(_, origin)| origin.is_none()));
    let len = sent.len();
    let mut ids: Vec<_> = sent.into_iter().map(|(id, _)| id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), len, "each entry once");
    assert_eq!(len, count - 1, "every entry before the newest page");
}

/// An after cursor from the origin replay (#645–#660) ends in a replay line
/// (`resume end revisit`, or `resume` alone in its first form) where this
/// writes the held origins. It still polls, never an error the desktop would
/// poll into again, and the held entries' origins go once as updates.
#[test]
fn an_origin_replay_cursor_still_polls_and_owes_every_held_origin() {
    use crate::terminal::TurnOrigin;
    use base64::Engine as _;

    let mut session = Fixture::new("origin-legacy-cursor");
    let at = session.ms(session.next + 1);
    let id = session.user("guest: question");
    session.assistant(vec![text("answer")], "stop");
    let delivered = vec![other_prompt("guest: question", at)];
    let request = |after: Option<String>| PageRequest {
        after,
        brokered_prompts: delivered.clone(),
        ..PageRequest::default()
    };
    let first = read_page(&session.path, &request(None)).unwrap();
    assert_eq!(
        user_origins(&first),
        vec![("guest: question".into(), Some(TurnOrigin::Other))]
    );
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let raw = String::from_utf8(engine.decode(&first.after).unwrap()).unwrap();
    let (kept, held) = raw.rsplit_once('\n').unwrap();
    assert!(held.starts_with('o'), "{raw:?}");
    for replay in ["0 2 1", "0"] {
        let legacy = engine.encode(format!("{kept}\n{replay}"));
        let next = read_page(&session.path, &request(Some(legacy))).unwrap();
        assert!(next.entries.is_empty(), "{:?}", next.entries);
        assert_eq!(
            origin_updates(&next),
            vec![(id.clone(), Some(TurnOrigin::Other))]
        );
        let settled = read_page(&session.path, &request(Some(next.after))).unwrap();
        assert!(
            settled.origin_updates.is_empty(),
            "{:?}",
            settled.origin_updates
        );
    }
}

/// A guest reads only `other` origins (#664), in its entries, its origin
/// updates and the held origins its cursor carries: no `mine` mark of the
/// owner's goes to it, and its cursor still polls.
#[test]
fn a_guest_page_and_cursor_hold_no_mine_origin() {
    use crate::terminal::TurnOrigin;
    use base64::Engine as _;

    // The held origins: the cursor's last line, after its `o`.
    let held = |after: &str| {
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let raw = String::from_utf8(engine.decode(after).unwrap()).unwrap();
        let (_, held) = raw.rsplit_once('\n').unwrap();
        held.strip_prefix('o').unwrap().to_owned()
    };
    let mut session = Fixture::new("origin-guest-cursor");
    let mine_at = session.ms(session.next + 1);
    session.user("from the app");
    session.assistant(vec![text("ok")], "stop");
    let other_at = session.ms(session.next + 1);
    session.user("from a script");
    session.assistant(vec![text("ok")], "stop");
    let mut prompts = vec![
        BrokeredPrompt::new("from the app", mine_at, TurnOrigin::Mine),
        other_prompt("from a script", other_at),
    ];
    let request = |prompts: &[BrokeredPrompt], after: Option<&str>, guest| PageRequest {
        after: after.map(str::to_owned),
        held_from: after.map(|_| String::new()),
        brokered_prompts: prompts.to_vec(),
        guest,
        ..PageRequest::default()
    };

    let owner = read_page(&session.path, &request(&prompts, None, false)).unwrap();
    assert!(held(&owner.after).contains('m'), "{}", held(&owner.after));
    let guest = read_page(&session.path, &request(&prompts, None, true)).unwrap();
    assert_eq!(
        user_origins(&guest),
        vec![
            ("from the app".into(), None),
            ("from a script".into(), Some(TurnOrigin::Other)),
        ]
    );
    assert!(!held(&guest.after).contains('m'), "{}", held(&guest.after));

    // The owner sends another prompt: the guest's poll delivers it unmarked.
    let again_at = session.ms(session.next + 1);
    session.user("again from the app");
    session.assistant(vec![text("ok")], "stop");
    prompts.push(BrokeredPrompt::new(
        "again from the app",
        again_at,
        TurnOrigin::Mine,
    ));
    let next = read_page(&session.path, &request(&prompts, Some(&guest.after), true)).unwrap();
    assert_eq!(
        user_origins(&next),
        vec![("again from the app".into(), None)]
    );
    assert!(
        next.origin_updates
            .iter()
            .all(|update| update.origin != Some(TurnOrigin::Mine)),
        "{:?}",
        next.origin_updates
    );
    assert!(!held(&next.after).contains('m'), "{}", held(&next.after));
    let settled = read_page(&session.path, &request(&prompts, Some(&next.after), true)).unwrap();
    assert!(settled.entries.is_empty(), "{:?}", settled.entries);
    assert!(
        settled.origin_updates.is_empty(),
        "{:?}",
        settled.origin_updates
    );
}

/// A guest polling with a cursor from before #666, shaped like the owner's
/// and holding `mine` marks, under a reply too full for any update: the new
/// cursor holds no `mine` (no guest page showed one, so none is owed).
#[test]
fn a_guest_polling_a_legacy_owner_cursor_under_a_full_reply_drops_mine() {
    use crate::terminal::TurnOrigin;
    use base64::Engine as _;

    let held = |after: &str| {
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let raw = String::from_utf8(engine.decode(after).unwrap()).unwrap();
        let (_, held) = raw.rsplit_once('\n').unwrap();
        held.strip_prefix('o').unwrap().to_owned()
    };
    let mut session = Fixture::new("origin-guest-legacy");
    let mine_at = session.ms(session.next + 1);
    session.user("from the app");
    session.assistant(vec![text("ok")], "stop");
    let other_at = session.ms(session.next + 1);
    session.user("from a script");
    session.assistant(vec![text("ok")], "stop");
    let prompts = vec![
        BrokeredPrompt::new("from the app", mine_at, TurnOrigin::Mine),
        other_prompt("from a script", other_at),
    ];
    let owner = read_page(
        &session.path,
        &PageRequest {
            brokered_prompts: prompts.clone(),
            ..PageRequest::default()
        },
    )
    .unwrap();
    assert!(held(&owner.after).contains('m'), "{}", held(&owner.after));

    let full = crate::agent_transcript::ReplyLimit {
        max_bytes: 0,
        measure: std::sync::Arc::new(|_| 1),
    };
    let guest = read_page(
        &session.path,
        &PageRequest {
            after: Some(owner.after),
            held_from: Some(String::new()),
            brokered_prompts: prompts,
            reply: Some(full),
            guest: true,
            ..PageRequest::default()
        },
    )
    .unwrap();
    assert!(
        guest.origin_updates.is_empty(),
        "{:?}",
        guest.origin_updates
    );
    assert!(!held(&guest.after).contains('m'), "{}", held(&guest.after));
}

#[test]
fn an_after_page_clears_the_origin_of_a_user_entry_whose_mark_was_forgotten() {
    use crate::terminal::TurnOrigin;
    let mut session = Fixture::new("origin-cleared");
    let at = session.ms(session.next + 1);
    let user = session.user("continue");
    session.assistant(vec![text("on it")], "stop");
    let page = |after: Option<String>, brokered_prompts: Vec<BrokeredPrompt>| {
        read_page(
            &session.path,
            &PageRequest {
                after,
                brokered_prompts,
                ..PageRequest::default()
            },
        )
        .unwrap()
    };
    let first = page(None, vec![other_prompt("continue", at)]);
    assert_eq!(
        user_origins(&first),
        vec![("continue".into(), Some(TurnOrigin::Other))]
    );
    // Retention forgot the prompt: the mark the client holds is stale, so it
    // is cleared by id.
    let cleared = page(Some(first.after.clone()), Vec::new());
    assert!(user_origins(&cleared).is_empty(), "{:?}", cleared.entries);
    assert_eq!(cleared.resent, Some(Vec::new()));
    assert_eq!(origin_updates(&cleared), vec![(user, None)]);
    // Nothing more once the prompts are as served.
    let settled = page(Some(cleared.after.clone()), Vec::new());
    assert!(
        settled.origin_updates.is_empty(),
        "{:?}",
        settled.origin_updates
    );
}

const FORM_HTML: &str = r#"<form><p>Two picks.</p><fieldset><legend>Database</legend>
<label><input type="radio" name="db" value="pg" checked> Postgres</label>
<label><input type="radio" name="db" value="my"> MySQL</label></fieldset>
<label>Notes <input name="notes"></label></form>"#;

fn form_session(tag: &str) -> Fixture {
    let mut session = Fixture::new(tag);
    session.user("pick");
    session.assistant(
        vec![call(
            "f1",
            "ask",
            Some("Asking"),
            json!({"html": FORM_HTML}),
        )],
        "toolUse",
    );
    session
}

fn form_entry(page: &Page) -> &TranscriptEntry {
    page.entries
        .iter()
        .find(|entry| matches!(entry, TranscriptEntry::Ask { .. }))
        .expect("ask entry")
}

#[test]
fn a_pending_form_ask_carries_the_form_and_compat_questions() {
    let session = form_session("form-pending");
    let pending = pending_ask(&session.path).unwrap().expect("pending");
    assert!(
        !pending.answerable,
        "the old selector path never drives forms"
    );
    assert!(pending.form_answerable);
    let form = pending.form.as_ref().unwrap();
    assert_eq!(form.intro.as_deref(), Some("Two picks."));
    assert_eq!(form.fields.len(), 2);
    assert_eq!(
        pending.questions.len(),
        1,
        "one compat question per choice field"
    );
    assert_eq!(pending.questions[0].question, "Database");
    assert_eq!(pending.questions[0].recommended, Some(0));
    let page = session.newest();
    let TranscriptEntry::Ask {
        form,
        answer,
        form_status,
        ..
    } = form_entry(&page)
    else {
        unreachable!()
    };
    assert!(form.is_some() && answer.is_none() && form_status.is_none());
}

#[test]
fn form_results_map_to_answered_timed_out_and_cancelled() {
    let answers = json!([
        {"name": "db", "question": "Database", "answer": "MySQL"},
        {"name": "notes", "question": "Notes", "answer": "fast"},
    ]);
    for (tag, details, is_error, status) in [
        (
            "form-answered",
            json!({"answers": answers}),
            false,
            AskFormStatus::Answered,
        ),
        (
            "form-timeout",
            json!({"answers": answers, "timedOut": true}),
            false,
            AskFormStatus::TimedOut,
        ),
        (
            "form-error",
            json!({"answers": answers}),
            true,
            AskFormStatus::Cancelled,
        ),
        ("form-empty", json!({}), false, AskFormStatus::Cancelled),
    ] {
        let mut session = form_session(tag);
        session.result("f1", "ask", is_error, details);
        assert_eq!(pending_ask(&session.path).unwrap(), None);
        let page = session.newest();
        let TranscriptEntry::Ask {
            answer,
            form_answer,
            form_status,
            ..
        } = form_entry(&page)
        else {
            unreachable!()
        };
        assert_eq!(*form_status, Some(status), "{tag}");
        if status == AskFormStatus::Cancelled && tag == "form-empty" {
            assert_eq!(*answer, None, "empty details are no answer, not Some([])");
            assert_eq!(form_answer.as_deref(), Some(&[][..]));
        } else {
            assert_eq!(
                answer.as_deref(),
                Some(&["Database: MySQL".to_string(), "Notes: fast".to_string()][..]),
                "{tag}"
            );
            assert_eq!(form_answer.as_ref().unwrap()[0].answer, "MySQL");
        }
    }
    let mut session = form_session("form-result");
    session.result("f1", "ask", false, json!({"answers": answers}));
    assert_eq!(
        form_ask_outcome(&session.path, "f1")
            .unwrap()
            .unwrap()
            .answers
            .len(),
        2
    );
}

#[test]
fn a_cancelled_questions_ask_has_no_answer() {
    let mut session = Fixture::new("questions-cancel");
    session.user("q");
    session.assistant(
        vec![ask_call(
            "a",
            json!([{"question": "Pick", "options": ["A"]}]),
        )],
        "toolUse",
    );
    session.result("a", "ask", true, json!({}));
    let page = session.newest();
    // Before ask forms, empty details became `answer: Some([])`, which apps
    // drew as an empty "You chose".
    let (answer, status) = page
        .entries
        .iter()
        .find_map(|entry| match entry {
            TranscriptEntry::Ask {
                answer,
                form_status,
                ..
            } => Some((answer.clone(), *form_status)),
            _ => None,
        })
        .unwrap();
    assert_eq!(answer, None, "{:?}", page.entries);
    // omp's Esc (or `agent.dismiss_ask`) reads cancelled, as for a form.
    assert_eq!(status, Some(AskFormStatus::Cancelled));
}

#[test]
fn an_answered_questions_ask_has_no_form_status() {
    let mut session = Fixture::new("questions-answered");
    session.user("q");
    session.assistant(
        vec![ask_call(
            "a",
            json!([{"question": "Pick", "options": ["A"]}]),
        )],
        "toolUse",
    );
    session.result("a", "ask", false, json!({"selectedOptions": ["A"]}));
    let page = session.newest();
    let status = page.entries.iter().find_map(|entry| match entry {
        TranscriptEntry::Ask { form_status, .. } => Some(*form_status),
        _ => None,
    });
    assert_eq!(status, Some(None), "{:?}", page.entries);
}

fn suggest(session: &mut Fixture, id: &str, message_ids: &[&str]) -> String {
    session.note(
        "topic-suggestion",
        "Suggested topic: Release notes",
        true,
        json!({"id": id, "title": "Release notes", "reason": "a separate subject",
            "messageIds": message_ids, "createdMs": T0_MS + 42}),
    )
}

fn suggestion_state(session: &mut Fixture, data: Value) -> String {
    session.push(json!({"type": "custom", "customType": "topic-suggestion-state", "data": data}))
}

fn the_suggestion(entries: &[TranscriptEntry], id: &str) -> Option<TranscriptEntry> {
    entries
        .iter()
        .find(|entry| matches!(entry, TranscriptEntry::TopicSuggestion { id: found, .. } if found == id))
        .cloned()
}

#[test]
fn a_topic_suggestion_shows_its_newest_state_and_is_resent_when_it_changes() {
    let mut session = Fixture::new("suggestion");
    let asked = session.user("draft the release notes");
    let answered = session.assistant(vec![text("drafting")], "stop");
    let note = suggest(&mut session, "sg_1", &[&asked, &answered]);

    let open = session.newest();
    assert_eq!(
        kinds(&open.entries),
        ["user", "reply", "turn_end", "topic_suggestion"]
    );
    assert!(
        !ids(&open.entries).contains(&note),
        "keyed by suggestion id"
    );
    assert_eq!(
        the_suggestion(&open.entries, "sg_1"),
        Some(TranscriptEntry::TopicSuggestion {
            id: "sg_1".into(),
            ts_ms: T0_MS + 42,
            title: "Release notes".into(),
            reason: "a separate subject".into(),
            message_ids: vec![asked.clone(), answered.clone()],
            message_count: 2,
            state: TopicSuggestionState::Open,
            topic_id: None,
            by: None,
        })
    );
    assert_eq!(
        serde_json::to_value(the_suggestion(&open.entries, "sg_1").unwrap()).unwrap(),
        json!({"kind": "topic_suggestion", "id": "sg_1", "ts_ms": T0_MS + 42,
            "title": "Release notes", "reason": "a separate subject",
            "message_ids": [asked, answered], "message_count": 2, "state": "open"})
    );

    // Dismissed by a guest: hidden itself, it re-sends the suggestion.
    suggestion_state(
        &mut session,
        json!({"id": "sg_1", "state": "dismissed", "by": "Ana (via HerdrUp)", "atMs": 1}),
    );
    // Another suggestion's state changes nothing here.
    suggestion_state(
        &mut session,
        json!({"id": "sg_other", "state": "accepted", "topicId": "X", "by": "owner"}),
    );
    let dismissed = session.page(None, Some(&open.after), None);
    assert_eq!(dismissed.resent, Some(vec!["sg_1".to_owned()]));
    assert_eq!(kinds(&dismissed.entries), ["topic_suggestion"]);
    let Some(TranscriptEntry::TopicSuggestion {
        state,
        topic_id,
        by,
        ..
    }) = the_suggestion(&dismissed.entries, "sg_1")
    else {
        panic!("{:?}", dismissed.entries);
    };
    assert_eq!(state, TopicSuggestionState::Dismissed);
    assert_eq!(topic_id, None);
    assert_eq!(by.as_deref(), Some("Ana (via HerdrUp)"));
    assert_eq!(
        the_suggestion(&session.newest().entries, "sg_1"),
        the_suggestion(&dismissed.entries, "sg_1"),
        "a newest page shows the same state"
    );

    // The owner changed their mind: the newest state wins.
    suggestion_state(
        &mut session,
        json!({"id": "sg_1", "state": "accepted", "topicId": "T1", "by": "owner", "atMs": 2}),
    );
    let later = session.user("thanks");
    let accepted = session.page(None, Some(&dismissed.after), None);
    assert_eq!(accepted.resent, Some(vec!["sg_1".to_owned()]));
    assert_eq!(ids(&accepted.entries), ["sg_1".to_owned(), later]);
    let Some(TranscriptEntry::TopicSuggestion {
        state,
        topic_id,
        by,
        ..
    }) = the_suggestion(&accepted.entries, "sg_1")
    else {
        panic!("{:?}", accepted.entries);
    };
    assert_eq!(state, TopicSuggestionState::Accepted);
    assert_eq!(topic_id.as_deref(), Some("T1"));
    assert_eq!(by.as_deref(), Some("owner"));

    // Nothing changed since: nothing is re-sent.
    let quiet = session.page(None, Some(&accepted.after), None);
    assert_eq!(quiet.resent, Some(Vec::new()));
    assert!(quiet.entries.is_empty(), "{:?}", quiet.entries);
}

#[test]
fn a_suggestion_before_the_clients_window_is_not_resent() {
    let mut session = Fixture::new("suggestion-floor");
    suggest(&mut session, "sg_old", &[]);
    session.user("one");
    session.assistant(vec![text("a")], "stop");
    session.user("two");
    session.assistant(vec![text("b")], "stop");
    // The client holds only the newest turn.
    let held = session.page(None, None, Some(1));
    assert!(the_suggestion(&held.entries, "sg_old").is_none());
    suggestion_state(
        &mut session,
        json!({"id": "sg_old", "state": "dismissed", "by": "owner"}),
    );
    let next = session.page(None, Some(&held.after), None);
    assert_eq!(next.resent, Some(Vec::new()));
    assert!(next.entries.is_empty(), "{:?}", next.entries);
    // The older page brings it in its newest state.
    let older = session.page(held.before.as_deref(), None, None);
    let Some(TranscriptEntry::TopicSuggestion { state, .. }) =
        the_suggestion(&older.entries, "sg_old")
    else {
        panic!("{:?}", older.entries);
    };
    assert_eq!(state, TopicSuggestionState::Dismissed);
}

#[test]
fn cache_lookup_does_not_block_on_unrelated_locked_session() {
    let mut session_a = Fixture::new("convoy-a");
    session_a.user("hello a");
    session_a.assistant(vec![text("reply a")], "stop");
    let mut session_b = Fixture::new("convoy-b");
    session_b.user("hello b");
    session_b.assistant(vec![text("reply b")], "stop");

    // Populate session A in CACHE and hold its SessionIndex mutex to simulate a
    // slow scan or page read on session A.
    let slot_a = cached_index(&session_a.path);
    let _guard_a = slot_a.lock().unwrap();

    let path_b = session_b.path.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let res = read_page(&path_b, &PageRequest::default());
        let _ = tx.send(res.map(|p| p.entries.len()));
    });

    let count = rx
        .recv_timeout(std::time::Duration::from_millis(500))
        .expect("reading session B must not stall while session A's SessionIndex mutex is held")
        .expect("session B page read should succeed");
    assert!(count >= 2, "expected session B entries, got {count}");
}

#[test]
fn warm_after_poll_does_not_reread_old_ci_review_subagent_and_user_records() {
    let mut session = Fixture::new("warm-omp-no-reread");
    for i in 0..25 {
        session.user(&format!("prompt {i}"));
        let call_ci = format!("ci_{i}");
        let call_rev = format!("rev_{i}");
        let call_task = format!("task_{i}");
        session.assistant(
            vec![
                call(
                    &call_ci,
                    "bash",
                    Some("Check PR"),
                    json!({"command": format!("gh pr checks {} --repo owner/repo", i + 1)}),
                ),
                call(
                    &call_rev,
                    "bash",
                    Some("Request review"),
                    json!({"command": format!("gitmoot review request --repo owner/repo --pr {} --head-sha {:040x}", i + 1, i + 1)}),
                ),
                call(&call_task, "task", Some("Spawn helper"), json!({})),
            ],
            "toolUse",
        );
        let ms_ci = session.ms(session.next + 1);
        session.push(json!({"type": "message", "message": {
            "role": "toolResult", "toolCallId": call_ci, "toolName": "bash", "isError": false,
            "content": [{"type": "text", "text": format!("https://github.com/owner/repo/pull/{}", i + 1)}],
            "timestamp": ms_ci,
        }}));
        let ms_rev = session.ms(session.next + 1);
        session.push(json!({"type": "message", "message": {
            "role": "toolResult", "toolCallId": call_rev, "toolName": "bash", "isError": false,
            "content": [{"type": "text", "text": format!("run: run-{i} (queued)\n")}],
            "timestamp": ms_rev,
        }}));
        session.result(
            &call_task,
            "task",
            false,
            json!({
                "progress": [{"id": format!("sub_{i}"), "agent": "worker", "status": "completed"}],
                "results": [{"id": format!("sub_{i}"), "exitCode": 0, "durationMs": 50}]
            }),
        );
        session.assistant(vec![text(&format!("done {i}"))], "stop");
    }

    let prompts = vec![BrokeredPrompt {
        submitted_unix_ms: T0_MS,
        sha256: origin::text_digest("prompt 0"),
        origin: crate::terminal::TurnOrigin::Mine,
    }];
    let req = PageRequest {
        guest: true,
        review: Some("skip-live-gitmoot".into()),
        brokered_prompts: prompts.clone(),
        ..PageRequest::default()
    };

    // Prime the cached SessionIndex and all incremental caches.
    let first = with_index(&session.path, |view| {
        let (ci, _, _) = view.ci_mentions()?;
        assert_eq!(ci.len(), 25);
        let reviews = view.review_requests()?;
        assert_eq!(reviews.len(), 25);
        let _ = view.current_subagents()?;
        let _ = view.marked_user_turns(&prompts)?;
        view.page(&req, 20, &prompts)
    })
    .unwrap();

    // Warm idle `after` poll with no new records appended must not re-read all
    // 25 turns of CI, review, subagent, and user records from disk.
    let after_req = PageRequest {
        after: Some(first.after.clone()),
        ..req
    };
    RECORD_READS.with(|reads| reads.set(0));
    let warm = with_index(&session.path, |view| {
        let (ci, _, _) = view.ci_mentions()?;
        assert_eq!(ci.len(), 25);
        let reviews = view.review_requests()?;
        assert_eq!(reviews.len(), 25);
        let _ = view.current_subagents()?;
        let _ = view.marked_user_turns(&prompts)?;
        view.page(&after_req, 20, &prompts)
    })
    .unwrap();
    let warm_reads = RECORD_READS.with(|reads| reads.get());
    assert!(warm.entries.is_empty());
    assert!(
        warm_reads <= 6,
        "warm idle after-poll re-read {warm_reads} old records from disk (expected <= 6)"
    );
}

#[test]
fn history_recap_cache_hits_when_unchanged_and_updates_when_db_changes() {
    let mut session = Fixture::in_agent_dir("history-recap-cache");
    session.user("question");
    let turn = session.assistant(vec![text("answer")], "stop");
    let db = session.dir.join("history.db");
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch(
        "CREATE TABLE session_recaps (id INTEGER PRIMARY KEY, session_id TEXT, recap TEXT, created_at INTEGER);",
    )
    .unwrap();
    let recap_ts = (T0_MS / 1000) as i64 + 600;
    conn.execute(
        "INSERT INTO session_recaps (session_id, recap, created_at) VALUES ('sess-1', 'first recap', ?1)",
        [recap_ts],
    )
    .unwrap();

    let p1 = session.newest();
    assert_eq!(
        p1.recap,
        Some(TranscriptRecap {
            turn_id: turn.clone(),
            text: "first recap".into(),
        })
    );
    // Repeated read hits cache cleanly.
    let p2 = session.newest();
    assert_eq!(p1.recap, p2.recap);

    // Immediately insert a newer recap (same microsecond!) -> SqliteDbStamp detects change.
    conn.execute(
        "INSERT INTO session_recaps (session_id, recap, created_at) VALUES ('sess-1', 'updated recap', ?1)",
        [recap_ts + 10],
    )
    .unwrap();
    let p3 = session.newest();
    assert_eq!(
        p3.recap,
        Some(TranscriptRecap {
            turn_id: turn,
            text: "updated recap".into(),
        })
    );
    drop(conn);
}

#[test]
fn history_recap_transient_sqlite_busy_not_cached_as_none() {
    let mut session = Fixture::in_agent_dir("history-recap-busy");
    session.user("question");
    let turn = session.assistant(vec![text("answer")], "stop");
    let db = session.dir.join("history.db");
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch(
        "CREATE TABLE session_recaps (id INTEGER PRIMARY KEY, session_id TEXT, recap TEXT, created_at INTEGER);",
    )
    .unwrap();
    let recap_ts = (T0_MS / 1000) as i64 + 600;
    conn.execute(
        "INSERT INTO session_recaps (session_id, recap, created_at) VALUES ('sess-1', 'real recap', ?1)",
        [recap_ts],
    )
    .unwrap();

    // Hold an EXCLUSIVE lock so history::latest_recap_from_db hits SQLITE_BUSY.
    conn.execute_batch("BEGIN EXCLUSIVE;").unwrap();
    let while_locked = session.newest();
    assert_eq!(while_locked.recap, None);

    // Release the lock without modifying the database -> next read must NOT
    // serve a cached None; it must fetch the real recap!
    conn.execute_batch("ROLLBACK;").unwrap();
    let after_unlock = session.newest();
    assert_eq!(
        after_unlock.recap,
        Some(TranscriptRecap {
            turn_id: turn,
            text: "real recap".into(),
        }),
        "transient SQLITE_BUSY error must not be cached as confirmed no-recap"
    );
    drop(conn);
}

#[test]
fn review_requests_invalidated_when_sibling_branch_overwrites_tool_result() {
    let mut session = Fixture::new("review-sibling-overwrite");
    let root = session.user("start");
    let aid = session.assistant(
        vec![call(
            "shared-call-1",
            "bash",
            Some("Review"),
            json!({"command": "gitmoot review request --repo o/r --pr 42"}),
        )],
        "toolUse",
    );
    let _r1 = session.push(json!({"type": "message", "message": {
        "role": "toolResult", "toolCallId": "shared-call-1", "toolName": "bash", "isError": false,
        "content": [{"type": "text", "text": "run: run-old (queued)\n"}],
        "timestamp": session.ms(10),
    }}));
    let branch1_tip = session.assistant(vec![text("branch1 done")], "stop");

    // Warm the cached SessionIndex on branch 1.
    let warm_before = with_index(&session.path, |view| view.review_requests()).unwrap();
    assert_eq!(warm_before.len(), 1);
    assert_eq!(warm_before[0].run_id, "run-old");

    // Append a sibling branch (parent = root) with a second toolResult for the
    // SAME toolCallId, then append one more message back on branch 1 so branch 1
    // remains the active branch.
    session.last = Some(root);
    let _sibling_r2 = session.push(json!({"type": "message", "message": {
        "role": "toolResult", "toolCallId": "shared-call-1", "toolName": "bash", "isError": false,
        "content": [{"type": "text", "text": "overwritten sibling result"}],
        "timestamp": session.ms(20),
    }}));
    session.last = Some(branch1_tip);
    let _ = aid;
    session.assistant(vec![text("branch1 continued")], "stop");

    let warm_after = with_index(&session.path, |view| view.review_requests()).unwrap();
    let fresh_after = with_fresh_index(&session.path, |view| view.review_requests()).unwrap();
    assert_eq!(
        warm_after, fresh_after,
        "warm review_requests must match fresh index when a sibling branch overwrites result_for"
    );
    assert_eq!(
        warm_after.len(),
        1,
        "off-branch sibling toolResult for same toolCallId must NOT erase active-branch review request"
    );
    assert_eq!(warm_after[0].run_id, "run-old");
}

#[test]
fn history_recap_cache_detects_in_place_backup_restore_preserving_inode() {
    use std::io::Write as _;

    let mut session = Fixture::in_agent_dir("history-recap-inplace-restore");
    session.user("question");
    let turn = session.assistant(vec![text("answer")], "stop");
    let db = session.dir.join("history.db");
    let bak = session.dir.join("history.db.bak");
    let recap_ts = (T0_MS / 1000) as i64 + 600;

    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=DELETE;
             CREATE TABLE session_recaps (id INTEGER PRIMARY KEY, session_id TEXT, recap TEXT, created_at INTEGER);",
        )
        .unwrap();
    }
    // Fork a backup copy at the same base schema, then apply 1 write to each so
    // both files have the exact same SQLite file-change counter (offset 24..28)
    // and size, but different recap contents.
    std::fs::copy(&db, &bak).unwrap();
    {
        let conn = rusqlite::Connection::open(&bak).unwrap();
        conn.execute(
            "INSERT INTO session_recaps (session_id, recap, created_at) VALUES ('sess-1', 'restored recap', ?1)",
            [recap_ts],
        )
        .unwrap();
    }
    let bak_bytes = std::fs::read(&bak).unwrap();

    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute(
            "INSERT INTO session_recaps (session_id, recap, created_at) VALUES ('sess-1', 'newer live!!..', ?1)",
            [recap_ts + 10],
        )
        .unwrap();
    }

    // Warm the cached history_recap reader.
    let before = session.newest();
    assert_eq!(
        before.recap,
        Some(TranscriptRecap {
            turn_id: turn.clone(),
            text: "newer live!!..".into(),
        })
    );

    // Restore backup IN PLACE over `history.db` (truncating & writing to the same inode!).
    #[cfg(unix)]
    let ino_before = {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(&db).unwrap().ino()
    };
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&db)
            .unwrap();
        f.write_all(&bak_bytes).unwrap();
        f.sync_all().unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        assert_eq!(
            std::fs::metadata(&db).unwrap().ino(),
            ino_before,
            "in-place restore must preserve inode"
        );
    }

    // Next warm poll must immediately see the restored recap!
    let after = session.newest();
    assert_eq!(
        after.recap,
        Some(TranscriptRecap {
            turn_id: turn,
            text: "restored recap".into(),
        }),
        "in-place backup restore over history.db must not return stale cached recap"
    );
}

#[test]
fn session_index_resets_on_same_length_in_place_rewrite_preserving_last_id() {
    let mut session = Fixture::new("same-len-in-place-rewrite");
    session.user("user-AAAA");
    session.assistant(vec![text("reply-1111")], "stop");

    let prompts = vec![BrokeredPrompt {
        submitted_unix_ms: session.ms(0).saturating_sub(100),
        sha256: origin::text_digest("user-BBBB"),
        origin: crate::terminal::TurnOrigin::Mine,
    }];

    // Warm SessionIndex and user_turn_cache.
    let before = with_index(&session.path, |view| view.marked_user_turns(&prompts)).unwrap();
    assert!(before.is_empty());

    // Rewrite the JSONL file IN PLACE (same inode, same exact byte length, same
    // last record ID) changing "user-AAAA" -> "user-BBBB" and bumping mtime.
    let original = std::fs::read_to_string(&session.path).unwrap();
    let rewritten = original.replacen("user-AAAA", "user-BBBB", 1);
    assert_eq!(original.len(), rewritten.len());
    {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&session.path)
            .unwrap();
        f.write_all(rewritten.as_bytes()).unwrap();
        f.sync_all().unwrap();
        let future = std::time::SystemTime::now() + std::time::Duration::from_secs(5);
        f.set_modified(future).unwrap();
    }

    let after_warm = with_index(&session.path, |view| view.marked_user_turns(&prompts)).unwrap();
    let after_fresh =
        with_fresh_index(&session.path, |view| view.marked_user_turns(&prompts)).unwrap();
    assert_eq!(after_fresh.len(), 1);
    assert_eq!(
        after_warm, after_fresh,
        "same-length in-place JSONL rewrite preserving last record ID must reset SessionIndex caches"
    );
}

/// omp rewrites the file when it archives. If the last entry only moves by a few
/// bytes, its id is still near the old place, which must not count as intact.
#[test]
fn session_index_resets_when_a_longer_rewrite_moves_the_last_entry_a_little() {
    let mut session = Fixture::new("rewrite-moves-last-entry");
    session.user("user-AAAA");
    session.assistant(vec![text("reply-1111")], "stop");
    let generation = || with_index(&session.path, |view| Ok(view.index.generation)).unwrap();
    let before = generation();

    let original = std::fs::read_to_string(&session.path).unwrap();
    std::fs::write(
        &session.path,
        original.replacen("user-AAAA", "user-BBBBBB", 1),
    )
    .unwrap();
    assert_ne!(before, generation(), "the index kept the old places");
}

#[test]
fn session_index_detects_same_length_rewrite_between_scan_and_final_stat() {
    use std::io::Write as _;

    let mut session = Fixture::new("same-len-rewrite-mid-scan");
    session.user("user-AAAA");
    session.assistant(vec![text("reply-1111")], "stop");

    let prompts = vec![BrokeredPrompt {
        submitted_unix_ms: session.ms(0).saturating_sub(100),
        sha256: origin::text_digest("user-BBBB"),
        origin: crate::terminal::TurnOrigin::Mine,
    }];

    // Warm SessionIndex and populate user_turn_cache with "user-AAAA".
    let mut index = SessionIndex::new(&session.path);
    {
        let file = index.refresh().unwrap();
        let warm_view = View {
            index: &index,
            branch: index.branch(),
            file: std::sync::Mutex::new(file),
            relays: &Relays::None,
            older: None,
            archived_from: Default::default(),
        };
        assert!(warm_view.marked_user_turns(&prompts).unwrap().is_empty());
    }

    // Append another line so the next refresh enters `scan()`, then inject a
    // same-length in-place rewrite ("user-AAAA" -> "user-BBBB", same inode,
    // same byte length, same last record ID, newer mtime) right between
    // `scan()` and the post-scan `fstat`.
    session.assistant(vec![text("reply-2222")], "stop");
    let original = std::fs::read_to_string(&session.path).unwrap();
    let rewritten = original.replacen("user-AAAA", "user-BBBB", 1);
    assert_eq!(original.len(), rewritten.len());

    let path_for_hook = session.path.clone();
    let rewritten_bytes = rewritten.into_bytes();
    let file = index
        .refresh_with_after_scan_hook(|| {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&path_for_hook)
                .unwrap();
            f.write_all(&rewritten_bytes).unwrap();
            f.sync_all().unwrap();
            let future = std::time::SystemTime::now() + std::time::Duration::from_secs(5);
            f.set_modified(future).unwrap();
        })
        .unwrap();

    // First view still serves the cached pre-rewrite user turn ("user-AAAA").
    let first_view = View {
        index: &index,
        branch: index.branch(),
        file: std::sync::Mutex::new(file),
        relays: &Relays::None,
        older: None,
        archived_from: Default::default(),
    };
    assert!(first_view.marked_user_turns(&prompts).unwrap().is_empty());
    drop(first_view);

    // Next refresh MUST NOT treat the newer post-rewrite mtime as matching the
    // stale indexed bytes; it must reset, rescan, and surface "user-BBBB"!
    let file2 = index.refresh().unwrap();
    let second_view = View {
        index: &index,
        branch: index.branch(),
        file: std::sync::Mutex::new(file2),
        relays: &Relays::None,
        older: None,
        archived_from: Default::default(),
    };
    let marked = second_view.marked_user_turns(&prompts).unwrap();
    assert_eq!(
        marked.len(),
        1,
        "same-length rewrite between scan and final stat must not pin newer mtime onto stale bytes"
    );
}

#[test]
fn session_index_post_scan_rewrite_followed_by_append_rebuilds_stale_prefix() {
    use std::io::Write as _;

    let mut session = Fixture::new("rewrite-mid-scan-then-append");
    // Pad the user line so swapping `"role":"user",     ` -> `"role":"assistant",`
    // keeps the exact same byte length and record IDs.
    let line1_user = format!(
        "{{\"type\":\"message\",\"id\":\"e1\",\"parentId\":null,\"message\":{{\"role\":\"user\",     \"content\":[{{\"type\":\"text\",\"text\":\"hello\"}}],\"timestamp\":{}}}}}\n",
        session.ms(0)
    );
    let line1_asst = format!(
        "{{\"type\":\"message\",\"id\":\"e1\",\"parentId\":null,\"message\":{{\"role\":\"assistant\",\"content\":[{{\"type\":\"text\",\"text\":\"hello\"}}],\"timestamp\":{}}}}}\n",
        session.ms(0)
    );
    assert_eq!(line1_user.len(), line1_asst.len());
    std::fs::write(&session.path, &line1_user).unwrap();
    session.last = Some("e1".to_owned());

    // Warm SessionIndex: record 0 is indexed as Kind::User.
    let mut index = SessionIndex::new(&session.path);
    index.refresh().unwrap();
    assert_eq!(index.records.len(), 1);
    assert_eq!(index.record(0).kind, index::Kind::User);

    // Append e2 so next refresh enters `scan()`, then inject an in-place
    // same-length rewrite of e1 (User -> Assistant) between scan and post-scan stat.
    session.assistant(vec![text("reply-2")], "stop");
    let original = std::fs::read_to_string(&session.path).unwrap();
    let rewritten = original.replacen(&line1_user, &line1_asst, 1);
    assert_eq!(original.len(), rewritten.len());
    assert_ne!(original, rewritten);

    let path_for_hook = session.path.clone();
    let rewritten_bytes = rewritten.into_bytes();
    index
        .refresh_with_after_scan_hook(|| {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&path_for_hook)
                .unwrap();
            f.write_all(&rewritten_bytes).unwrap();
            f.sync_all().unwrap();
            let future = std::time::SystemTime::now() + std::time::Duration::from_secs(5);
            f.set_modified(future).unwrap();
        })
        .unwrap();

    // Now a valid append arrives BEFORE the next refresh (growing the file past
    // `last_meta_len` so `len == last_meta_len` is false).
    session.assistant(vec![text("reply-3")], "stop");

    // Next refresh MUST still force a full rebuild and observe e1 as Assistant,
    // NOT tail e3 and pin a clean stamp over the stale User prefix!
    index.refresh().unwrap();
    assert_eq!(index.records.len(), 3);
    assert_eq!(
        index.record(0).kind,
        index::Kind::Assistant,
        "post-scan rewrite followed by an append must rebuild and observe rewritten prefix"
    );
}

#[test]
fn review_requests_cache_stores_parsed_args_not_raw_command_and_preserves_active_branch() {
    let mut session = Fixture::new("review-parsed-args-and-branch");
    let root = session.user("start");
    let big_script = format!(
        "gitmoot review request --repo acme/widget --pr 77 --head-sha deadbeef && echo '{}'",
        "x".repeat(4096)
    );
    session.assistant(
        vec![call(
            "call-review-1",
            "bash",
            Some("Review"),
            json!({"command": big_script}),
        )],
        "toolUse",
    );
    session.push(json!({"type": "message", "message": {
        "role": "toolResult", "toolCallId": "call-review-1", "toolName": "bash", "isError": false,
        "content": [{"type": "text", "text": "run: run-active-77 (queued)\n"}],
        "timestamp": session.ms(10),
    }}));
    let active_tip = session.assistant(vec![text("done")], "stop");

    // Off-branch sibling reusing the same toolCallId must not affect active branch.
    session.last = Some(root);
    session.push(json!({"type": "message", "message": {
        "role": "toolResult", "toolCallId": "call-review-1", "toolName": "bash", "isError": false,
        "content": [{"type": "text", "text": "off-branch result"}],
        "timestamp": session.ms(20),
    }}));
    session.last = Some(active_tip);
    session.assistant(
        vec![call(
            "call-review-multi",
            "bash",
            Some("Reviews"),
            json!({"command": "gitmoot review request --repo acme/widget --pr 77 --head-sha deadbeef"}),
        )],
        "toolUse",
    );
    session.push(json!({"type": "message", "message": {
        "role": "toolResult", "toolCallId": "call-review-multi", "toolName": "bash", "isError": false,
        "content": [{"type": "text", "text": "run: run-multi-1 (queued)\nrun: run-multi-2 (queued)\n"}],
        "timestamp": session.ms(30),
    }}));
    session.assistant(vec![text("still on active branch")], "stop");

    let mut index = SessionIndex::new(&session.path);
    let file = index.refresh().unwrap();
    let view = View {
        index: &index,
        branch: index.branch(),
        file: std::sync::Mutex::new(file),
        relays: &Relays::None,
        older: None,
        archived_from: Default::default(),
    };
    let reqs = view.review_requests().unwrap();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].run_id, "run-active-77");
    assert_eq!(reqs[0].args.repo.as_deref(), Some("acme/widget"));
    assert_eq!(reqs[0].args.pull_request, Some(77));
    assert_eq!(reqs[0].args.head_sha.as_deref(), Some("deadbeef"));
    // Multi-run results must not inherit command-line metadata.
    assert_eq!(reqs[1].run_id, "run-multi-1");
    assert_eq!(reqs[1].args, gitmoot_reviews::RequestArgs::default());
    assert_eq!(reqs[2].run_id, "run-multi-2");
    assert_eq!(reqs[2].args, gitmoot_reviews::RequestArgs::default());

    // Verify by_assistant stores parsed RequestArgs directly, not the raw shell command.
    let cache = index.review_cache.borrow();
    assert_eq!(cache.by_assistant.len(), 2);
    let single_entry = cache
        .by_assistant
        .values()
        .find(|entry| entry.calls.iter().any(|(id, _)| id == "call-review-1"))
        .unwrap();
    assert_eq!(single_entry.calls.len(), 1);
    assert_eq!(single_entry.calls[0].0, "call-review-1");
    let cached_args = &single_entry.calls[0].1.dispatches[0].args;
    assert_eq!(cached_args.repo.as_deref(), Some("acme/widget"));
    assert_eq!(cached_args.pull_request, Some(77));
    assert_eq!(cached_args.head_sha.as_deref(), Some("deadbeef"));
}

#[test]
fn ci_mentions_mid_scan_read_error_does_not_publish_stale_prefix() {
    let mut session = Fixture::new("ci-mid-scan-error");
    session.user("check pr");
    session.assistant(
        vec![call(
            "c1",
            "bash",
            Some("CI"),
            json!({"command": "gh pr checks 7 --repo o/r"}),
        )],
        "toolUse",
    );
    session.push(json!({"type": "message", "message": {
        "role": "toolResult", "toolCallId": "c1", "toolName": "bash", "isError": false,
        "content": [{"type": "text", "text": "https://github.com/o/r/pull/7"}],
        "timestamp": session.ms(10),
    }}));

    let mut idx = index::SessionIndex::new(&session.path);
    let file = idx.refresh().unwrap();
    let view = View {
        index: &idx,
        branch: idx.branch(),
        file: std::sync::Mutex::new(file),
        relays: &Relays::None,
        older: None,
        archived_from: Default::default(),
    };
    let (_, _, ts_before) = view.ci_mentions().unwrap();
    drop(view);

    // Append a newer non-CI assistant reply with a strictly later timestamp
    // (so only the fallible CiStampLine scan reads it).
    session.push(json!({"type": "message", "message": {
        "role": "assistant",
        "content": [text("later update")],
        "stopReason": "stop",
        "timestamp": session.ms(50),
    }}));
    let full_bytes = std::fs::read(&session.path).unwrap();
    let file = idx.refresh().unwrap();
    let last_offset = idx.records.last().unwrap().offset;

    // Truncate just before the last record so CiStampLine read fails mid-scan.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&session.path)
        .unwrap()
        .set_len(last_offset)
        .unwrap();
    let view = View {
        index: &idx,
        branch: idx.branch(),
        file: std::sync::Mutex::new(file),
        relays: &Relays::None,
        older: None,
        archived_from: Default::default(),
    };
    assert!(
        view.ci_mentions().is_err(),
        "truncated last record must cause ci_mentions to return Err"
    );
    drop(view);

    // Restore full bytes and retry on the SAME SessionIndex.
    std::fs::write(&session.path, &full_bytes).unwrap();
    let restored_file = std::fs::File::open(&session.path).unwrap();
    let view = View {
        index: &idx,
        branch: idx.branch(),
        file: std::sync::Mutex::new(restored_file),
        relays: &Relays::None,
        older: None,
        archived_from: Default::default(),
    };
    let (_, _, ts_after_retry) = view.ci_mentions().unwrap();
    drop(view);

    let (_, _, ts_fresh) = with_fresh_index(&session.path, |v| v.ci_mentions()).unwrap();
    assert!(ts_fresh > ts_before);
    assert_eq!(
        ts_after_retry, ts_fresh,
        "failed CiStampLine read must not publish BranchPrefix with stale latest_branch_ts"
    );
}

#[test]
fn subagents_mid_scan_read_error_does_not_pollute_cache_across_branches() {
    let mut session = Fixture::new("subagents-mid-scan-error");
    let root = session.user("go");
    session.assistant(
        vec![call("t1", "task", Some("Spawn"), json!({}))],
        "toolUse",
    );
    session.result(
        "t1",
        "task",
        false,
        spawn_details(&[("sub_pollute", "Work", None)]),
    );
    session.assistant(vec![call("w1", "wait", Some("Wait"), json!({}))], "toolUse");
    session.result(
        "w1",
        "wait",
        false,
        json!({
            "jobs": [{"id": "sub_pollute", "type": "task", "status": "completed", "durationMs": 50}]
        }),
    );

    let mut idx = index::SessionIndex::new(&session.path);
    let full_bytes = std::fs::read(&session.path).unwrap();
    let file = idx.refresh().unwrap();
    let last_offset = idx.records.last().unwrap().offset;

    // Truncate right before WaitResult so TaskResult succeeds and WaitResult fails.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&session.path)
        .unwrap()
        .set_len(last_offset)
        .unwrap();
    let view = View {
        index: &idx,
        branch: idx.branch(),
        file: std::sync::Mutex::new(file),
        relays: &Relays::None,
        older: None,
        archived_from: Default::default(),
    };
    assert!(
        view.current_subagents().is_err(),
        "truncated WaitResult must cause current_subagents to return Err"
    );
    drop(view);

    // Restore the file, then switch to a sibling branch with NO subagents at all.
    std::fs::write(&session.path, &full_bytes).unwrap();
    session.last = Some(root);
    session.assistant(vec![text("clean sibling branch")], "stop");
    let file2 = idx.refresh().unwrap();
    let view2 = View {
        index: &idx,
        branch: idx.branch(),
        file: std::sync::Mutex::new(file2),
        relays: &Relays::None,
        older: None,
        archived_from: Default::default(),
    };
    let subs_warm = view2.current_subagents().unwrap();
    drop(view2);
    let subs_fresh = with_fresh_index(&session.path, |v| v.current_subagents()).unwrap();
    assert_eq!(subs_fresh, None);
    assert_eq!(
        subs_warm, subs_fresh,
        "failed WaitResult read must not leave stale spawns in cache for another branch"
    );
}

#[test]
fn omp_incremental_caches_match_uncached_across_appends_branches_clears_and_property_fuzz() {
    let mut session = Fixture::new("omp-incr-fuzz");
    let mut rng: u64 = 0x5eed_cafe_1234_9876;
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let mut known_ids: Vec<String> = Vec::new();
    let mut prompts: Vec<BrokeredPrompt> = Vec::new();
    let mut open_subs: Vec<String> = Vec::new();
    let mut seq = 0u32;

    for step in 0..250u32 {
        seq += 1;
        let op = next_u64() % 100;
        let ms = session.ms(seq * 10);

        if op < 12 && !known_ids.is_empty() {
            // Branch switch / rewind: attach a new entry to an earlier parent.
            let target = (next_u64() as usize) % known_ids.len();
            session.last = Some(known_ids[target].clone());
        }

        match op % 9 {
            0 => {
                // User turn (sometimes matching a brokered prompt).
                let text_body = format!("user msg {step}");
                if step % 3 == 0 {
                    prompts.push(BrokeredPrompt {
                        submitted_unix_ms: ms.saturating_sub(100),
                        sha256: origin::text_digest(&text_body),
                        origin: crate::terminal::TurnOrigin::Mine,
                    });
                }
                let id = session.user(&text_body);
                known_ids.push(id);
            }
            1 => {
                // Assistant shell command with CI mention + tool result with PR URL.
                let pr = (next_u64() % 12) + 1;
                let call_id = format!("ci_call_{step}");
                let sha = format!("{:040x}", (next_u64() % 5) + 1);
                let cmd = if step % 2 == 0 {
                    format!("gitmoot review request --repo o/r --pr {pr} --head-sha {sha}")
                } else {
                    format!("gh pr checks {pr} --repo o/r")
                };
                let aid = session.assistant(
                    vec![call(&call_id, "bash", Some("CI"), json!({"command": cmd}))],
                    "toolUse",
                );
                known_ids.push(aid);
                let rid = session.push(json!({"type": "message", "message": {
                    "role": "toolResult", "toolCallId": call_id, "toolName": "bash", "isError": false,
                    "content": [{"type": "text", "text": format!("https://github.com/o/r/pull/{pr}\nrun: rev-{step} (queued)\n")}],
                    "timestamp": ms + 1,
                }}));
                known_ids.push(rid);
            }
            2 => {
                // Assistant gitmoot review request with multiple runs.
                let call_id = format!("rev_call_{step}");
                let pr = (next_u64() % 10) + 1;
                let aid = session.assistant(
                    vec![call(
                        &call_id,
                        "bash",
                        Some("Review"),
                        json!({"command": format!("gitmoot review request --repo o/r --pr {pr}")}),
                    )],
                    "toolUse",
                );
                known_ids.push(aid);
                let rid = session.push(json!({"type": "message", "message": {
                    "role": "toolResult", "toolCallId": call_id, "toolName": "bash", "isError": false,
                    "content": [{"type": "text", "text": format!("run: run-a-{step} (queued)\nrun: run-b-{} (queued)\n", step % 7)}],
                    "timestamp": ms + 1,
                }}));
                known_ids.push(rid);
            }
            3 => {
                // Background subagent spawn.
                let call_id = format!("task_call_{step}");
                let sub_id = format!("sub_{}", step % 15);
                open_subs.push(sub_id.clone());
                let aid = session.assistant(
                    vec![call(&call_id, "task", Some("Spawn"), json!({}))],
                    "toolUse",
                );
                known_ids.push(aid);
                let rid = session.result(
                    &call_id,
                    "task",
                    false,
                    json!({
                        "async": {"state": "running"},
                        "progress": [{"id": sub_id, "agent": "worker", "status": "running"}]
                    }),
                );
                known_ids.push(rid);
            }
            4 => {
                // AsyncResult settling a subagent.
                if let Some(sub_id) = open_subs
                    .get((next_u64() as usize) % open_subs.len().max(1))
                    .cloned()
                {
                    let nid = session.note(
                        "async-result",
                        &format!(
                            "<task-result id=\"{sub_id}\" status=\"completed\">ok</task-result>"
                        ),
                        true,
                        json!({"jobs": [{"jobId": sub_id, "type": "task", "durationMs": 42}]}),
                    );
                    known_ids.push(nid);
                }
            }
            5 => {
                // WaitResult settling a subagent.
                if let Some(sub_id) = open_subs
                    .get((next_u64() as usize) % open_subs.len().max(1))
                    .cloned()
                {
                    let call_id = format!("wait_call_{step}");
                    let aid = session.assistant(
                        vec![call(&call_id, "wait", Some("Wait"), json!({}))],
                        "toolUse",
                    );
                    known_ids.push(aid);
                    let rid = session.result(
                        &call_id,
                        "wait",
                        false,
                        json!({"jobs": [{"id": sub_id, "type": "task", "status": "completed", "durationMs": 77}]}),
                    );
                    known_ids.push(rid);
                }
            }
            6 => {
                // SessionExit (exercises SessionExit + later User turn replay!).
                let eid = session.push(json!({"type": "custom", "customType": "session_exit"}));
                known_ids.push(eid);
            }
            7 => {
                // `/clear` reset boundary occasionally.
                if next_u64() % 4 == 0 {
                    let cid = session.push(json!({"type": "reset_boundary"}));
                    known_ids.push(cid);
                } else {
                    let aid = session.assistant(vec![text(&format!("reply {step}"))], "stop");
                    known_ids.push(aid);
                }
            }
            _ => {
                // Synchronous subagent spawn + reply.
                let call_id = format!("sync_task_{step}");
                let aid = session.assistant(
                    vec![call(&call_id, "task", Some("Sync"), json!({}))],
                    "toolUse",
                );
                known_ids.push(aid);
                let rid = session.result(
                    &call_id,
                    "task",
                    false,
                    json!({
                        "progress": [{"id": format!("sync_{step}"), "agent": "worker", "status": "completed"}],
                        "results": [{"id": format!("sync_{step}"), "exitCode": 0, "durationMs": 12}]
                    }),
                );
                known_ids.push(rid);
            }
        }

        // Compare cached SessionIndex vs brand-new uncached SessionIndex!
        // Skip live GitHub / gitmoot subprocesses inside `view.page` and verify
        // `ci_mentions` and `review_requests` directly instead.
        let req = PageRequest {
            guest: true,
            review: Some("skip-live-gitmoot".into()),
            brokered_prompts: prompts.clone(),
            ..PageRequest::default()
        };
        let cached_snapshot = with_index(&session.path, |view| {
            let (mut ci, ci_prompt, ci_ms) = view.ci_mentions()?;
            ci.sort_by_key(|m| m.key.id());
            let reviews = view.review_requests()?;
            let subs = view.current_subagents()?;
            let marks = view.marked_user_turns(&req.brokered_prompts)?;
            let page = view.page(&req, 20, &req.brokered_prompts)?;
            Ok((ci, ci_prompt, ci_ms, reviews, subs, marks, page))
        })
        .unwrap();
        let fresh_snapshot = with_fresh_index(&session.path, |view| {
            let (mut ci, ci_prompt, ci_ms) = view.ci_mentions()?;
            ci.sort_by_key(|m| m.key.id());
            let reviews = view.review_requests()?;
            let subs = view.current_subagents()?;
            let marks = view.marked_user_turns(&req.brokered_prompts)?;
            let page = view.page(&req, 20, &req.brokered_prompts)?;
            Ok((ci, ci_prompt, ci_ms, reviews, subs, marks, page))
        })
        .unwrap();

        assert_eq!(
            cached_snapshot.0, fresh_snapshot.0,
            "step {step}: ci_mentions mismatch"
        );
        assert_eq!(
            (cached_snapshot.1, cached_snapshot.2),
            (fresh_snapshot.1, fresh_snapshot.2),
            "step {step}: ci_mentions metadata mismatch"
        );
        assert_eq!(
            cached_snapshot.3, fresh_snapshot.3,
            "step {step}: review_requests mismatch"
        );
        assert_eq!(
            cached_snapshot.4, fresh_snapshot.4,
            "step {step}: current_subagents mismatch"
        );
        assert_eq!(
            cached_snapshot.5, fresh_snapshot.5,
            "step {step}: marked_user_turns mismatch"
        );
        assert_eq!(
            cached_snapshot.6.entries, fresh_snapshot.6.entries,
            "step {step}: page entries mismatch"
        );
        assert_eq!(
            cached_snapshot.6.after, fresh_snapshot.6.after,
            "step {step}: page after cursor mismatch"
        );
    }
}

#[test]
#[ignore = "manual perf benchmark; run with --ignored --nocapture"]
fn bench_omp_warm_and_incremental_transcript() {
    use std::time::Instant;
    let path = match std::env::var("HERDR_BENCH_OMP_JSONL") {
        Ok(p) => PathBuf::from(p),
        Err(_) => return,
    };
    let req = PageRequest {
        guest: true,
        review: Some("skip-live-gitmoot".into()),
        ..PageRequest::default()
    };

    let t0 = Instant::now();
    let p_cold = with_index(&path, |view| {
        let _ = view.ci_mentions()?;
        let _ = view.review_requests()?;
        let _ = view.current_subagents()?;
        view.page(&req, 20, &[])
    })
    .unwrap();
    let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let after_req = PageRequest {
        after: Some(p_cold.after.clone()),
        ..req.clone()
    };
    let t1 = Instant::now();
    let _p_warm = with_index(&path, |view| {
        let _ = view.ci_mentions()?;
        let _ = view.review_requests()?;
        let _ = view.current_subagents()?;
        view.page(&after_req, 20, &[])
    })
    .unwrap();
    let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let t2 = Instant::now();
    let _p_fresh = with_fresh_index(&path, |view| {
        let _ = view.ci_mentions()?;
        let _ = view.review_requests()?;
        let _ = view.current_subagents()?;
        view.page(&after_req, 20, &[])
    })
    .unwrap();
    let fresh_ms = t2.elapsed().as_secs_f64() * 1000.0;

    eprintln!(
        "OMP REAL JSONL ({}): fresh_uncached={fresh_ms:.2}ms cold={cold_ms:.2}ms warm_after={warm_ms:.2}ms",
        path.display()
    );
}

#[test]
fn omp_moved_session_file_is_found_in_sibling_folder() {
    let mut session = Fixture::in_agent_dir("omp-moved");
    session.user("hello before move");
    session.assistant(vec![text("reply before move")], "stop");

    let old_path = session.path.clone();
    let sessions_root = old_path.parent().unwrap().parent().unwrap();
    let new_dir = sessions_root.join("--tmp-other-project--");
    std::fs::create_dir_all(&new_dir).unwrap();
    let new_path = new_dir.join(old_path.file_name().unwrap());
    std::fs::rename(&old_path, &new_path).unwrap();

    let resolved = super::omp_path::resolve_omp_session_path_or_original(&old_path);
    let page = read_page(&resolved, &PageRequest::default()).expect("moved session should be read");
    assert_eq!(user_texts(&page.entries), vec!["hello before move"]);
}

#[test]
fn omp_gone_session_file_returns_unavailable_error() {
    let mut session = Fixture::in_agent_dir("omp-gone");
    session.user("hello");
    session.assistant(vec![text("reply")], "stop");

    let old_path = session.path.clone();
    // Read once so the session is known to have had content in this process.
    let first = read_page(&old_path, &PageRequest::default()).expect("initial read");
    assert_eq!(user_texts(&first.entries), vec!["hello"]);

    // Delete everywhere: must now return transcript_unavailable ("could not be found").
    std::fs::remove_file(&old_path).unwrap();

    let err = read_page(&old_path, &PageRequest::default()).expect_err("gone file must error");
    assert_eq!(err.code(), "transcript_unavailable");
    assert!(
        err.message().contains("could not be found"),
        "unexpected error message: {}",
        err.message()
    );
}

#[test]
fn omp_new_session_in_agent_with_prior_turns_returns_empty_page_and_relocation_keeps_mark() {
    use crate::agent_resume::AgentSessionRef;
    use crate::detect::AgentState;
    use crate::terminal::TerminalState;

    let session_dir = Fixture::in_agent_dir("omp-new-after-turns");
    let old_path = session_dir.path.clone();
    let parent = old_path.parent().unwrap();
    let new_path = parent.join("2026-10-23T11-00-00-000Z_sess-new.jsonl");
    let moved_path = parent
        .parent()
        .unwrap()
        .join("--tmp-relocated--")
        .join(old_path.file_name().unwrap());

    let mut terminal =
        TerminalState::new(crate::terminal::TerminalId::alloc(), parent.to_path_buf());
    terminal.set_detected_state(Some(crate::detect::Agent::Omp), AgentState::Idle);
    let old_ref = AgentSessionRef::path(old_path.display().to_string()).unwrap();

    // The server takes work reports only for a session the agent has named.
    terminal.set_agent_session_ref_for_session_start(
        "herdr:omp".into(),
        "omp".into(),
        Some(old_ref.clone()),
        Some(1),
        Some("startup".into()),
    );

    // Agent runs a turn on old_path, then `/move` relocates old_path -> moved_path.
    assert!(terminal
        .set_hook_authority_with_session_ref(
            "herdr:omp".into(),
            "omp".into(),
            AgentState::Working,
            None,
            Some(old_ref.clone()),
            Some(2),
        )
        .is_some());
    assert!(terminal
        .set_hook_authority_with_session_ref(
            "herdr:omp".into(),
            "omp".into(),
            AgentState::Idle,
            None,
            Some(old_ref),
            Some(3),
        )
        .is_some());

    assert!(terminal.update_relocated_omp_session_path(&old_path, &moved_path));

    // `/new` switches the same agent to a brand-new session path whose file does not exist yet:
    // reading the new path returns an empty page (no error).
    let new_ref = AgentSessionRef::path(new_path.display().to_string()).unwrap();
    terminal.set_agent_session_ref_for_session_start(
        "herdr:omp".into(),
        "omp".into(),
        Some(new_ref),
        Some(4),
        Some("new".into()),
    );

    let page = read_page(&new_path, &PageRequest::default())
        .expect("/new session before first turn must be an empty page");
    assert!(page.entries.is_empty());
    assert_eq!(page.session_id, "sess-new");
}

#[test]
fn omp_live_after_cursor_continues_across_move() {
    let mut session = Fixture::in_agent_dir("omp-live-move");
    session.user("turn one");
    session.assistant(vec![text("reply one")], "stop");

    let old_path = session.path.clone();
    let before_move =
        read_page(&old_path, &PageRequest::default()).expect("initial page before move");
    assert_eq!(user_texts(&before_move.entries), vec!["turn one"]);

    // Simulate omp's `/move`: relocate to sibling folder and rewrite header cwd.
    let sessions_root = old_path.parent().unwrap().parent().unwrap();
    let new_dir = sessions_root.join("--tmp-moved-project--");
    std::fs::create_dir_all(&new_dir).unwrap();
    let new_path = new_dir.join(old_path.file_name().unwrap());
    let rewritten = std::fs::read_to_string(&old_path)
        .unwrap()
        .replace("/tmp/project", "/tmp/moved-project");
    std::fs::remove_file(&old_path).unwrap();
    std::fs::write(&new_path, rewritten).unwrap();
    session.path = new_path.clone();

    // Live poll resolving the old reported path at the boundary and using the pre-move `after` cursor succeeds.
    let resolved = super::omp_path::resolve_omp_session_path_or_original(&old_path);
    let after_move = read_page(
        &resolved,
        &PageRequest {
            after: Some(before_move.after.clone()),
            ..PageRequest::default()
        },
    )
    .expect("live poll right after move should continue");
    assert!(after_move.entries.is_empty());

    // Subsequent turn written to the new path appears on the next poll via old_path resolved at the boundary.
    session.user("turn two");
    session.assistant(vec![text("reply two")], "stop");
    let resolved = super::omp_path::resolve_omp_session_path_or_original(&old_path);
    let next = read_page(
        &resolved,
        &PageRequest {
            after: Some(after_move.after.clone()),
            ..PageRequest::default()
        },
    )
    .expect("live poll after new turn should deliver new entries");
    assert_eq!(user_texts(&next.entries), vec!["turn two"]);
}

#[test]
fn omp_unwritten_topic_returns_empty_page_after_root_session_is_read() {
    let mut session = Fixture::in_agent_dir("omp-unwritten-topic");
    session.user("root prompt");
    session.assistant(vec![text("root reply")], "stop");
    session.push(json!({
        "type": "custom",
        "customType": "vibe-session-lifecycle",
        "data": {
            "version": 1,
            "id": "Plan",
            "ownerId": "owner",
            "parentSessionId": "sess-1",
            "scope": "topics",
            "action": "spawn",
            "cli": "good",
            "agent": "task",
            "childSessionFile": "Plan.jsonl",
            "createdAt": 1_000,
            "title": "Plan"
        }
    }));

    // Create the topics directory, but do NOT create Plan.jsonl yet.
    let topic_path = super::subagents::child_path(&session.path, "Plan").unwrap();
    std::fs::create_dir_all(topic_path.parent().unwrap()).unwrap();
    assert!(!topic_path.exists());

    // Reading the root session remembers that the root session has content.
    let root = read_page(&session.path, &PageRequest::default()).expect("root read");
    assert_eq!(user_texts(&root.entries), vec!["root prompt"]);

    // Requesting the unwritten topic must return an empty page, never SessionNotFound.
    let topic_page = read_page(
        &session.path,
        &PageRequest {
            topic: Some("Plan".into()),
            ..PageRequest::default()
        },
    )
    .expect("unwritten topic must be an empty page even after root was read");
    assert!(topic_page.entries.is_empty());

    let image_ref = contains_reply_image(
        &session.path,
        &ImageScope {
            topic: Some("Plan".into()),
            ..ImageScope::default()
        },
        &ReplyImage::Local("/tmp/nonexistent.png".into()),
    )
    .expect("unwritten topic image check must return Ok(false), not SessionNotFound");
    assert!(!image_ref);
}

#[test]
fn transcript_functions_take_already_resolved_paths_without_rescanning() {
    let mut session = Fixture::in_agent_dir("omp-no-double-resolve");
    session.user("hello");
    session.assistant(vec![text("world")], "stop");

    let old_path = session.path.clone();
    let initial = read_page(&old_path, &PageRequest::default()).expect("initial read");
    assert_eq!(user_texts(&initial.entries), vec!["hello"]);

    // Move the session file to a sibling folder.
    let sessions_root = old_path.parent().unwrap().parent().unwrap();
    let new_dir = sessions_root.join("--tmp-moved-once--");
    std::fs::create_dir_all(&new_dir).unwrap();
    let new_path = new_dir.join(old_path.file_name().unwrap());
    std::fs::rename(&old_path, &new_path).unwrap();

    // Calling read_page directly on the unresolved old_path must NOT rescan sibling folders;
    // resolution belongs solely at the worker boundary.
    let err = read_page(&old_path, &PageRequest::default())
        .expect_err("read_page must not resolve moved paths itself");
    assert_eq!(err.code(), "transcript_unavailable");

    // Resolving once at the boundary finds new_path, and read_page reads it cleanly.
    let resolved = super::omp_path::resolve_omp_session_path_or_original(&old_path);
    assert_eq!(
        std::fs::canonicalize(&resolved).unwrap(),
        std::fs::canonicalize(&new_path).unwrap()
    );
    let page = read_page(&resolved, &PageRequest::default()).expect("resolved read");
    assert_eq!(user_texts(&page.entries), vec!["hello"]);
}

fn step_messages_sent(
    entries: &[TranscriptEntry],
) -> Vec<Vec<crate::api::schema::TranscriptSentMessage>> {
    entries
        .iter()
        .filter_map(|entry| match entry {
            TranscriptEntry::Step { messages_sent, .. } => Some(messages_sent.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn bash_step_extracts_literal_gitmoot_reply() {
    use crate::api::schema::TranscriptSentMessage;

    let mut session = Fixture::new("sent-literal-reply");
    session.user("Reply to peer");
    session.assistant(
        vec![call(
            "c1",
            "bash",
            Some("Send reply"),
            json!({"command": r#"export GITMOOT_ORG_ROLE=alpha; cd /work && gitmoot message reply 700100 "Patch is ready for review." --urgent"#}),
        )],
        "toolUse",
    );
    session.result_text(
        "c1",
        "bash",
        false,
        "saved message 700101 from alpha to beta; notification=queued; no acknowledgment required\n",
        json!({}),
    );

    let page = session.newest();
    assert_eq!(
        step_messages_sent(&page.entries),
        vec![vec![TranscriptSentMessage {
            id: "700101".into(),
            to: "beta".into(),
            reply_to: Some("700100".into()),
            text: Some("Patch is ready for review.".into()),
            text_truncated: false,
        }]]
    );

    // Wire JSON omits false booleans.
    let step_json = serde_json::to_value(&page.entries[1]).unwrap();
    let msg_json = &step_json["messages_sent"][0];
    assert!(msg_json.get("text_truncated").is_none());
}

#[test]
fn bash_step_pairs_multiple_messages_with_one_refused_and_fyi() {
    use crate::api::schema::TranscriptSentMessage;

    let mut session = Fixture::new("sent-multi-refused");
    session.user("Send batch");
    session.assistant(
        vec![call(
            "c1",
            "bash",
            Some("Send three messages"),
            json!({"command": r#"gitmoot message reply 8001 "First reply"; gitmoot message reply 8002 "Refused reply"; gitmoot message send gamma "Heads up status" --fyi --role alpha"#}),
        )],
        "toolUse",
    );
    session.result_text(
        "c1",
        "bash",
        false,
        concat!(
            "saved message 9001 from alpha to beta; notification=queued; no acknowledgment required\n",
            "message reply: refusing duplicate reply to 8002\n",
            "saved message 9002 from alpha to gamma; notification=waits, no answer needed; no acknowledgment required\n",
        ),
        json!({}),
    );

    let page = session.newest();
    assert_eq!(
        step_messages_sent(&page.entries),
        vec![vec![
            TranscriptSentMessage {
                id: "9001".into(),
                to: "beta".into(),
                reply_to: Some("8001".into()),
                text: Some("First reply".into()),
                text_truncated: false,
            },
            TranscriptSentMessage {
                id: "9002".into(),
                to: "gamma".into(),
                reply_to: None,
                text: Some("Heads up status".into()),
                text_truncated: false,
            },
        ]]
    );
}

#[test]
fn bash_step_command_substitution_keeps_receipt_without_text() {
    use crate::api::schema::TranscriptSentMessage;

    let mut session = Fixture::new("sent-cmd-subst");
    session.user("Send file");
    session.assistant(
        vec![call(
            "c1",
            "bash",
            Some("Send message from file"),
            json!({"command": r#"gitmoot message reply 8100 "$(cat /tmp/draft.txt)""#}),
        )],
        "toolUse",
    );
    session.result_text(
        "c1",
        "bash",
        false,
        "saved message 8101 from alpha to beta; notification=queued; no acknowledgment required\n",
        json!({}),
    );

    let page = session.newest();
    assert_eq!(
        step_messages_sent(&page.entries),
        vec![vec![TranscriptSentMessage {
            id: "8101".into(),
            to: "beta".into(),
            reply_to: Some("8100".into()),
            text: None,
            text_truncated: false,
        }]]
    );
}

#[test]
fn bash_step_handles_quotes_and_escaped_quotes_in_literal_text() {
    use crate::api::schema::TranscriptSentMessage;

    let mut session = Fixture::new("sent-quotes");
    session.user("Quoted replies");
    session.assistant(
        vec![call(
            "c1",
            "bash",
            Some("Send quoted messages"),
            json!({"command": r#"gitmoot message reply 8200 "He said \"done\" and 'ok' for \$5"; gitmoot message send delta 'Single "quoted" $literal `raw`'"#}),
        )],
        "toolUse",
    );
    session.result_text(
        "c1",
        "bash",
        false,
        concat!(
            "saved message 8201 from alpha to beta; notification=queued; no acknowledgment required\n",
            "saved message 8202 from alpha to delta; notification=queued; no acknowledgment required\n",
        ),
        json!({}),
    );

    let page = session.newest();
    assert_eq!(
        step_messages_sent(&page.entries),
        vec![vec![
            TranscriptSentMessage {
                id: "8201".into(),
                to: "beta".into(),
                reply_to: Some("8200".into()),
                text: Some("He said \"done\" and 'ok' for $5".into()),
                text_truncated: false,
            },
            TranscriptSentMessage {
                id: "8202".into(),
                to: "delta".into(),
                reply_to: None,
                text: Some("Single \"quoted\" $literal `raw`".into()),
                text_truncated: false,
            },
        ]]
    );
}

#[test]
fn bash_step_grep_or_echo_printing_receipt_produces_nothing() {
    let mut session = Fixture::new("sent-grep-echo");
    session.user("Inspect logs");
    session.assistant(
        vec![
            call(
                "c1",
                "bash",
                Some("Search log"),
                json!({"command": "grep 'saved message' /tmp/activity.log"}),
            ),
            call(
                "c2",
                "bash",
                Some("Echo example"),
                json!({"command": r#"echo 'gitmoot message reply 1 "hi"' && echo 'saved message 8301 from alpha to beta; notification=queued; no acknowledgment required'"#}),
            ),
        ],
        "toolUse",
    );
    session.result_text(
        "c1",
        "bash",
        false,
        "saved message 8300 from alpha to beta; notification=queued; no acknowledgment required\n",
        json!({}),
    );
    session.result_text(
        "c2",
        "bash",
        false,
        "gitmoot message reply 1 \"hi\"\nsaved message 8301 from alpha to beta; notification=queued; no acknowledgment required\n",
        json!({}),
    );

    let page = session.newest();
    assert_eq!(step_messages_sent(&page.entries), vec![vec![], vec![]]);
    let step_json = serde_json::to_value(&page.entries[1]).unwrap();
    assert!(step_json.get("messages_sent").is_none());
}

#[test]
fn bash_step_truncates_long_sent_text_on_char_boundary() {
    let mut session = Fixture::new("sent-long-text");
    session.user("Send long reply");
    let long_body = format!("{}é{}", "a".repeat(3999), "b".repeat(50));
    let cmd = format!("gitmoot message reply 8400 '{long_body}'");
    session.assistant(
        vec![call(
            "c1",
            "bash",
            Some("Send long"),
            json!({"command": cmd}),
        )],
        "toolUse",
    );
    session.result_text(
        "c1",
        "bash",
        false,
        "saved message 8401 from alpha to beta; notification=queued; no acknowledgment required\n",
        json!({}),
    );

    let page = session.newest();
    let sent = &step_messages_sent(&page.entries)[0];
    assert_eq!(sent.len(), 1);
    let expected = format!("{}é", "a".repeat(3999));
    assert_eq!(sent[0].text.as_deref(), Some(expected.as_str()));
    assert_eq!(sent[0].text.as_ref().unwrap().chars().count(), 4000);
    assert!(sent[0].text_truncated);
}

#[test]
fn bash_step_after_page_resends_messages_sent_once_result_arrives() {
    use crate::api::schema::TranscriptSentMessage;

    let mut session = Fixture::new("sent-after-resend");
    session.user("Reply now");
    session.assistant(
        vec![call(
            "c1",
            "bash",
            Some("Send reply"),
            json!({"command": r#"gitmoot message reply 8500 "Arrived""#}),
        )],
        "toolUse",
    );

    let initial = session.newest();
    assert_eq!(step_messages_sent(&initial.entries), vec![vec![]]);

    session.result_text(
        "c1",
        "bash",
        false,
        "saved message 8501 from alpha to beta; notification=queued; no acknowledgment required\n",
        json!({}),
    );

    let poll = session.page(None, Some(&initial.after), None);
    assert_eq!(
        step_messages_sent(&poll.entries),
        vec![vec![TranscriptSentMessage {
            id: "8501".into(),
            to: "beta".into(),
            reply_to: Some("8500".into()),
            text: Some("Arrived".into()),
            text_truncated: false,
        }]]
    );
    assert!(poll.resent.as_ref().is_some_and(|ids| ids.len() == 1));
}

#[test]
fn bash_step_never_guesses_on_mismatched_recipient_or_count() {
    use crate::api::schema::TranscriptSentMessage;

    let mut session = Fixture::new("sent-mismatch");
    session.user("Ambiguous sends");
    session.assistant(
        vec![
            call(
                "c1",
                "bash",
                Some("Wrong recipient"),
                json!({"command": r#"gitmoot message send beta "Text for beta""#}),
            ),
            call(
                "c2",
                "bash",
                Some("Mismatched count"),
                json!({"command": r#"gitmoot message reply 8600 "One"; gitmoot message reply 8601 "Two""#}),
            ),
        ],
        "toolUse",
    );
    session.result_text(
        "c1",
        "bash",
        false,
        "saved message 8610 from alpha to gamma; notification=queued; no acknowledgment required\n",
        json!({}),
    );
    session.result_text(
        "c2",
        "bash",
        false,
        "saved message 8611 from alpha to beta; notification=queued; no acknowledgment required\n",
        json!({}),
    );

    let page = session.newest();
    assert_eq!(
        step_messages_sent(&page.entries),
        vec![
            vec![TranscriptSentMessage {
                id: "8610".into(),
                to: "gamma".into(),
                reply_to: None,
                text: None,
                text_truncated: false,
            }],
            vec![TranscriptSentMessage {
                id: "8611".into(),
                to: "beta".into(),
                reply_to: None,
                text: None,
                text_truncated: false,
            }],
        ]
    );
}

#[test]
fn guest_read_page_omits_messages_sent() {
    let mut session = Fixture::new("sent-guest-page");
    session.user("Reply");
    session.assistant(
        vec![call(
            "c1",
            "bash",
            Some("Send reply"),
            json!({"command": r#"gitmoot message reply 8700 "Secret reply""#}),
        )],
        "toolUse",
    );
    session.result_text(
        "c1",
        "bash",
        false,
        "saved message 8701 from alpha to beta; notification=queued; no acknowledgment required\n",
        json!({}),
    );

    let owner = read_page(&session.path, &PageRequest::default()).unwrap();
    assert_eq!(step_messages_sent(&owner.entries)[0].len(), 1);

    let guest = read_page(
        &session.path,
        &PageRequest {
            guest: true,
            ..PageRequest::default()
        },
    )
    .unwrap();
    assert_eq!(step_messages_sent(&guest.entries), vec![vec![]]);
}

#[test]
fn guest_page_max_bytes_does_not_count_omitted_messages_sent() {
    let mut session = Fixture::new("sent-guest-max-bytes");
    let body = "x".repeat(3000);
    for turn in 0..12 {
        session.user(&format!("Turn {turn}"));
        let call_id = format!("c{turn}");
        let reply_to = 9000 + turn;
        let saved_id = 9100 + turn;
        session.assistant(
            vec![call(
                &call_id,
                "bash",
                Some("Send reply"),
                json!({"command": format!("gitmoot message reply {reply_to} '{body}'")}),
            )],
            "toolUse",
        );
        session.result_text(
            &call_id,
            "bash",
            false,
            &format!(
                "saved message {saved_id} from alpha to beta; notification=queued; no acknowledgment required\n"
            ),
            json!({}),
        );
    }

    let owner = read_page(
        &session.path,
        &PageRequest {
            max_bytes: Some(8192),
            ..PageRequest::default()
        },
    )
    .unwrap();
    assert!(
        owner.before.is_some(),
        "owner page should hit max_bytes budget with 3000-char messages_sent"
    );
    assert!(
        owner.entries.len() < 24,
        "owner page should be truncated by messages_sent payload"
    );

    let guest = read_page(
        &session.path,
        &PageRequest {
            guest: true,
            max_bytes: Some(8192),
            ..PageRequest::default()
        },
    )
    .unwrap();
    assert_eq!(guest.entries.len(), 24, "guest page must fit all 12 turns");
    assert!(
        guest.before.is_none(),
        "guest page must not paginate early due to omitted messages_sent"
    );
    assert!(
        step_messages_sent(&guest.entries).iter().all(Vec::is_empty),
        "guest page must never carry messages_sent"
    );
}

#[test]
fn bash_step_does_not_pair_multiple_background_replies_but_pairs_and_and_2_to_1() {
    use crate::api::schema::TranscriptSentMessage;

    let mut session = Fixture::new("sent-background-vs-sequential");
    session.user("Background and sequential replies");
    session.assistant(
        vec![
            call(
                "c1",
                "bash",
                Some("Two background replies"),
                json!({"command": r#"gitmoot message reply 8801 "First bg" & gitmoot message reply 8802 "Second bg" & wait"#}),
            ),
            call(
                "c2",
                "bash",
                Some("Two sequential replies"),
                json!({"command": r#"gitmoot message reply 8801 "First seq" && gitmoot message reply 8802 "Second seq""#}),
            ),
            call(
                "c3",
                "bash",
                Some("Single reply with stderr dup"),
                json!({"command": r#"gitmoot message reply 8803 "With stderr dup" 2>&1"#}),
            ),
        ],
        "toolUse",
    );
    // Receipts for c1 arrive in swapped order.
    session.result_text(
        "c1",
        "bash",
        false,
        concat!(
            "saved message 8812 from alpha to gamma; notification=queued; no acknowledgment required\n",
            "saved message 8811 from alpha to beta; notification=queued; no acknowledgment required\n",
        ),
        json!({}),
    );
    session.result_text(
        "c2",
        "bash",
        false,
        concat!(
            "saved message 8821 from alpha to beta; notification=queued; no acknowledgment required\n",
            "saved message 8822 from alpha to gamma; notification=queued; no acknowledgment required\n",
        ),
        json!({}),
    );
    session.result_text(
        "c3",
        "bash",
        false,
        "saved message 8823 from alpha to delta; notification=queued; no acknowledgment required\n",
        json!({}),
    );

    let page = session.newest();
    assert_eq!(
        step_messages_sent(&page.entries),
        vec![
            vec![
                TranscriptSentMessage {
                    id: "8812".into(),
                    to: "gamma".into(),
                    reply_to: None,
                    text: None,
                    text_truncated: false,
                },
                TranscriptSentMessage {
                    id: "8811".into(),
                    to: "beta".into(),
                    reply_to: None,
                    text: None,
                    text_truncated: false,
                },
            ],
            vec![
                TranscriptSentMessage {
                    id: "8821".into(),
                    to: "beta".into(),
                    reply_to: Some("8801".into()),
                    text: Some("First seq".into()),
                    text_truncated: false,
                },
                TranscriptSentMessage {
                    id: "8822".into(),
                    to: "gamma".into(),
                    reply_to: Some("8802".into()),
                    text: Some("Second seq".into()),
                    text_truncated: false,
                },
            ],
            vec![TranscriptSentMessage {
                id: "8823".into(),
                to: "delta".into(),
                reply_to: Some("8803".into()),
                text: Some("With stderr dup".into()),
                text_truncated: false,
            }],
        ]
    );
}
