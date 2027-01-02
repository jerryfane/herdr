//! The gitmoot reviews an omp agent requested, and their conversations.
//!
//! An agent requests a review by running `gitmoot review request …` with its
//! `bash` tool; gitmoot answers with a `run: <id> (queued)` line. The session
//! file records nothing more: where the run stands comes from `gitmoot run
//! show <id> --json`, and its conversation from `gitmoot run transcript <id>
//! --export jsonl`, whose `message_end` events carry each message in the shape
//! of an omp session file's `message` entry.
//!
//! gitmoot takes seconds to answer, so a page never waits on it: each run's
//! answer is cached process-wide and refreshed behind the page (a finished
//! run's answer is kept). Before gitmoot first answers, a review shows what
//! the request's command line says. A review's conversation is written once
//! per export to an omp-shaped session file under the state directory and
//! paged like a subagent's.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash as _, Hasher as _};
use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::schema::{
    TranscriptEntry, TranscriptReview, TranscriptReviewLocation, TranscriptReviewStatus,
    TranscriptSentMessage,
};

use super::background_work::Tally;
use super::index::Kind;
use super::inline_images::ReplyImage;
use super::normalize::{self, AssistantLine, NoteLine, ResultLine};
use super::{with_index, Page, PageRequest, TranscriptError, View};
/// Reviews one page lists at most.
const MAX_REVIEWS: usize = 10;
/// How long before the conversation's newest record a review from an
/// earlier turn may have been requested and still be shown while its status
/// is not in hand. Reviews finish within hours; an older one whose answer the
/// cache let go, or that gitmoot never answered, would otherwise show as
/// pending for good. An older one is asked about instead (`ASKED_BEHIND`)
/// and shows once gitmoot confirms it is not finished (blocked, queued,
/// running), however old.
const UNHELD_LISTED_FOR_MS: u64 = 24 * 60 * 60 * 1000;
/// Earlier reviews whose status is not in hand that one pass asks gitmoot
/// about without showing them: a review still blocked since days ago comes
/// back once its answer does, and the work stays bounded. Its own budget:
/// how many cards a page shows does not change this load.
const ASKED_BEHIND: usize = 10;
/// Earlier-turn runs remembered as finished apart from the answer cache, so
/// looking through older history does not ask about (nor show as pending) a
/// run whose final answer the cache let go. A review the page shows, or one
/// opened directly, is still asked about when its slot is gone.
const KNOWN_FINISHED: usize = 4096;
/// How old an unfinished run's answer may get before it is asked again.
const STATUS_REFRESH: Duration = Duration::from_secs(15);
/// How old a running review's exported conversation may get before it is
/// exported again while a viewer is watching it.
const TRANSCRIPT_REFRESH: Duration = Duration::from_secs(5);
/// Upper bound on the re-export interval for a watched running review whose
/// exported conversation has not changed.
const MAX_TRANSCRIPT_REFRESH: Duration = Duration::from_secs(30);
/// Empty-but-written exports (`messages == 0`) observed for a finished review
/// before retries slow to `MAX_TRANSCRIPT_REFRESH`.
const MAX_EMPTY_FINISHED_EXPORTS: u32 = 3;
const SHOW_TIMEOUT: Duration = Duration::from_secs(30);
const EXPORT_TIMEOUT: Duration = Duration::from_secs(120);
/// Runs whose answer is remembered. More than the open chats list together (`MAX_REVIEWS` each):
/// past it, chats push each other's finished runs out and every page asks about them again.
const CACHED_RUNS: usize = 1024;
/// `gitmoot run show` calls in flight at most; the other due runs wait for
/// a worker, so one page gets every run it lists answered.
const MAX_FETCHES: usize = 4;
/// Of those, lookups for history no page shows (`Pick::Ask`): history waiting
/// takes the next free worker while fewer are asking about it, and never
/// more; the rest stay free for the reviews pages show and open, which take
/// all of them while no history waits. Neither can starve the other.
const HISTORY_FETCHES: usize = 1;
/// How long after a page lists a run its status is kept fresh: longer than
/// the slowest client poll (30 s), so a listed review never goes stale.
const WANTED_FOR: Duration = Duration::from_secs(60);
/// How old an unfinished run's answer may get before it is no longer shown
/// as current: above `STATUS_REFRESH` plus `SHOW_TIMEOUT`, so only a run the
/// pages stopped listing reaches it.
const STALE_ANSWER: Duration = Duration::from_secs(60);
/// Exported conversations kept on disk (bounded LRU).
const CACHED_EXPORTS: usize = 64;
/// Exported conversations a previous process left behind are removed once
/// they are this old.
const STALE_EXPORT: Duration = Duration::from_secs(24 * 60 * 60);

static GITMOOT: LazyLock<Arc<Gitmoot>> = LazyLock::new(|| {
    Arc::new(Gitmoot::new(
        Box::new(Cli(PathBuf::from("gitmoot"))),
        crate::config::state_dir().join("gitmoot-reviews"),
        crate::platform::hostname(),
        true,
    ))
});

pub(super) fn default_gitmoot() -> &'static Arc<Gitmoot> {
    &GITMOOT
}

/// Process-wide `message_id -> pane_id` cache for `gitmoot.message.show`.
const MESSAGE_PANE_CAPACITY: usize = 4096;
/// Environment variable that overrides `HERDR_PANE_ID` role resolution in gitmoot.
pub(crate) const GITMOOT_ORG_ROLE_ENV_VAR: &str = "GITMOOT_ORG_ROLE";

static MESSAGE_PANES: LazyLock<Mutex<MessagePanes>> =
    LazyLock::new(|| Mutex::new(MessagePanes::default()));

/// One entry in [`MessagePanes`].
struct MessagePaneEntry {
    pane_id: String,
    seq: u64,
    /// True when the pane was recorded from a received `Note` rather than a
    /// sender's `Step`, so recipient panes take precedence over sender panes.
    from_note: bool,
}

/// Bounded LRU map from gitmoot message ID to the Herdr pane ID whose
/// transcript referenced that message. Received `Note` entries take precedence
/// over sender `Step` entries regardless of load order.
struct MessagePanes {
    capacity: usize,
    seq: u64,
    entries: HashMap<String, MessagePaneEntry>,
    order: std::collections::VecDeque<(String, u64)>,
}

impl Default for MessagePanes {
    fn default() -> Self {
        Self::with_capacity(MESSAGE_PANE_CAPACITY)
    }
}

impl MessagePanes {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            seq: 0,
            entries: HashMap::new(),
            order: std::collections::VecDeque::new(),
        }
    }

    fn insert(&mut self, message_id: &str, pane_id: &str, from_note: bool) {
        if self.capacity == 0 || message_id.is_empty() || pane_id.is_empty() {
            return;
        }
        if !from_note
            && self
                .entries
                .get(message_id)
                .is_some_and(|entry| entry.from_note)
        {
            return;
        }
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        self.entries.insert(
            message_id.to_owned(),
            MessagePaneEntry {
                pane_id: pane_id.to_owned(),
                seq,
                from_note,
            },
        );
        self.order.push_back((message_id.to_owned(), seq));
        while self.entries.len() > self.capacity {
            let Some((old_id, old_seq)) = self.order.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&old_id)
                .is_some_and(|entry| entry.seq == old_seq)
            {
                self.entries.remove(&old_id);
            }
        }
        if self.order.len() > self.capacity.saturating_mul(2) {
            self.order
                .retain(|(id, seq)| self.entries.get(id).is_some_and(|entry| entry.seq == *seq));
        }
    }

    fn get(&self, message_id: &str) -> Option<String> {
        self.entries
            .get(message_id)
            .map(|entry| entry.pane_id.clone())
    }

    fn remember_entries(&mut self, pane_id: &str, entries: &[TranscriptEntry]) {
        if pane_id.is_empty() {
            return;
        }
        for entry in entries {
            match entry {
                TranscriptEntry::Note { message_ids, .. } => {
                    for id in message_ids {
                        if normalize::is_message_id(id) {
                            self.insert(id, pane_id, true);
                        }
                    }
                }
                TranscriptEntry::Step { messages_sent, .. } => {
                    for sent in messages_sent {
                        if normalize::is_message_id(&sent.id) {
                            self.insert(&sent.id, pane_id, false);
                        }
                        if let Some(reply_to) = sent.reply_to.as_deref() {
                            if normalize::is_message_id(reply_to) {
                                self.insert(reply_to, pane_id, false);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// Records `message_id -> pane_id` for any gitmoot notes or sent messages
/// emitted in a pane's transcript page so `gitmoot.message.show` can resolve
/// that pane's role.
pub(crate) fn remember_message_panes(pane_id: &str, entries: &[TranscriptEntry]) {
    if pane_id.is_empty()
        || !entries.iter().any(|entry| match entry {
            TranscriptEntry::Note { message_ids, .. } => !message_ids.is_empty(),
            TranscriptEntry::Step { messages_sent, .. } => !messages_sent.is_empty(),
            _ => false,
        })
    {
        return;
    }
    lock(&MESSAGE_PANES).remember_entries(pane_id, entries);
}

#[cfg(test)]
pub(crate) fn message_pane_for_test(id: &str) -> Option<String> {
    lock(&MESSAGE_PANES).get(id)
}

/// Environment overrides and removals for a single `gitmoot` invocation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RunEnv<'a> {
    pub(crate) set: &'a [(&'a str, &'a str)],
    pub(crate) remove: &'a [&'a str],
}

/// Runs gitmoot.
pub(super) trait Runner: Send + Sync {
    /// The stdout of `gitmoot <args>`; `NotFound` when gitmoot is not
    /// installed.
    fn run(&self, args: &[&str], timeout: Duration) -> io::Result<Vec<u8>>;

    /// Like [`Self::run`], applying environment overrides and removals.
    fn run_with_env(
        &self,
        args: &[&str],
        timeout: Duration,
        _env: RunEnv<'_>,
    ) -> io::Result<Vec<u8>> {
        self.run(args, timeout)
    }
}

/// The `gitmoot` it names (on `PATH` unless a path).
pub(crate) struct Cli(pub(crate) PathBuf);

impl Runner for Cli {
    fn run(&self, args: &[&str], timeout: Duration) -> io::Result<Vec<u8>> {
        self.run_with_env(args, timeout, RunEnv::default())
    }

    fn run_with_env(
        &self,
        args: &[&str],
        timeout: Duration,
        env: RunEnv<'_>,
    ) -> io::Result<Vec<u8>> {
        self.call(args, timeout, env, None)
    }
}

impl Cli {
    /// The stdout of one call, with `input` on its stdin.
    pub(crate) fn call(
        &self,
        args: &[&str],
        timeout: Duration,
        env: RunEnv<'_>,
        input: Option<Vec<u8>>,
    ) -> io::Result<Vec<u8>> {
        let mut command = crate::noninteractive_process::command(&self.0);
        command
            .args(args)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for key in env.remove {
            command.env_remove(key);
        }
        for (key, value) in env.set {
            command.env(key, value);
        }
        // Its own process group (a kill-on-close job on Windows), ended when
        // this call returns: a helper gitmoot started that still holds a pipe
        // open is killed with it, so no reader thread stays blocked behind it.
        crate::platform::configure_status_command(&mut command);
        let mut child = command.spawn()?;
        let mut group = match crate::platform::StatusCommandGuard::from_std(&child) {
            Ok(group) => group,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        };
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("gitmoot output was not captured"));
        };
        if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
            // Apart, so that the deadline below also bounds a gitmoot that does
            // not read: ending it closes the pipe and with it this thread.
            let writer = crate::thread_spawn::spawn_named("gitmoot-input", move || {
                let _ = stdin.write_all(&input);
            });
            if let Err(error) = writer {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
        let (drained, errors) = match drain(stdout).and_then(|out| Ok((out, drain(stderr)?))) {
            Ok(pipes) => pipes,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        };
        // The deadline bounds the drain too, on platforms without process
        // groups: a helper the child started can hold the pipe open after it
        // exits.
        let deadline = Instant::now() + timeout;
        let timed_out = || {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("gitmoot did not answer within {}s", timeout.as_secs()),
            )
        };
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(timed_out());
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        // gitmoot is done and what it wrote stays in the pipes; ending its
        // group now closes any helper's copy, so the drain sees the end at once.
        group.terminate();
        let left = || deadline.saturating_duration_since(Instant::now());
        if !status.success() {
            let stderr = errors
                .recv_timeout(left())
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();
            let stderr_text = String::from_utf8_lossy(&stderr);
            if stderr_text.contains(NO_TRANSCRIPT) {
                return Err(io::Error::other(NoTranscript));
            }
            if is_message_not_found_text(&stderr_text) {
                return Err(io::Error::other(MessageNotFound));
            }
            if let Some(first_line) = first_non_empty_line(&stderr_text) {
                return Err(io::Error::other(first_line));
            }
            return Err(io::Error::other(format!("gitmoot exited with {status}")));
        }
        let out = match drained.recv_timeout(left()) {
            Ok(out) => out?,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => return Err(timed_out()),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("the gitmoot output reader panicked"));
            }
        };
        if out.iter().all(|b| b.is_ascii_whitespace()) {
            let stderr = errors
                .recv_timeout(left())
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();
            let stderr_text = String::from_utf8_lossy(&stderr);
            if is_message_not_found_text(&stderr_text) {
                return Err(io::Error::other(MessageNotFound));
            }
        }
        Ok(out)
    }
}

/// What `gitmoot run transcript` says on stderr for a run that never wrote a
/// conversation (cancelled while queued, say).
const NO_TRANSCRIPT: &str = "transcript log unavailable";

/// gitmoot confirmed the run has no conversation, as opposed to failing to
/// export one.
#[derive(Debug)]
struct NoTranscript;

impl std::fmt::Display for NoTranscript {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("gitmoot has no conversation for this run")
    }
}

impl std::error::Error for NoTranscript {}

/// What `gitmoot message show` says when the message does not exist or is not
/// visible to the resolved role.
const MESSAGE_NOT_FOUND: &str = "message not found";
const MESSAGE_NOT_VISIBLE: &str = "not visible";

fn is_message_not_found_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains(MESSAGE_NOT_FOUND) || lower.contains(MESSAGE_NOT_VISIBLE)
}

fn first_non_empty_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| truncate_utf8_bytes(line.to_owned(), 512))
}

/// gitmoot confirmed the requested message was not found.
#[derive(Debug)]
struct MessageNotFound;

impl std::fmt::Display for MessageNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("gitmoot message not found")
    }
}

impl std::error::Error for MessageNotFound {}

/// Maximum message body size returned by `gitmoot.message.show` (256 KiB).
const MAX_MESSAGE_BYTES: usize = 256 * 1024;

/// A single gitmoot message returned by `gitmoot message show <id> --json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GitmootMessage {
    pub(crate) id: String,
    pub(crate) thread_id: Option<String>,
    pub(crate) reply_to: Option<String>,
    pub(crate) from: String,
    pub(crate) to: String,
    pub(crate) message: String,
    pub(crate) created_at: String,
    pub(crate) kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GitmootMessageError {
    InvalidId(String),
    Unavailable(String),
    Missing(String),
    NotFound(String),
    Failed(String),
}

impl GitmootMessageError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::InvalidId(_) => "invalid_params",
            Self::Unavailable(_) => "gitmoot_message_unavailable",
            Self::Missing(_) => "gitmoot_missing",
            Self::NotFound(_) => "gitmoot_message_not_found",
            Self::Failed(_) => "gitmoot_failed",
        }
    }
}

impl std::fmt::Display for GitmootMessageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidId(msg)
            | Self::Unavailable(msg)
            | Self::Missing(msg)
            | Self::NotFound(msg)
            | Self::Failed(msg) => f.write_str(msg),
        }
    }
}

#[derive(Deserialize)]
struct RawGitmootMessage {
    #[serde(default)]
    id: Option<Value>,
    #[serde(default)]
    thread_id: Option<Value>,
    #[serde(default)]
    reply_to: Option<Value>,
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    created_at: String,
    #[serde(default)]
    kind: String,
}

fn json_message_id(value: Option<Value>) -> Option<String> {
    match value? {
        Value::Number(n) => n.as_u64().filter(|&v| v > 0).map(|v| v.to_string()),
        Value::String(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty() && trimmed != "0").then(|| trimmed.to_owned())
        }
        _ => None,
    }
}

fn truncate_utf8_bytes(mut s: String, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s
}

/// Reads message `id` as the agent whose transcript page showed it. No page
/// since this server started did: as the agent in `chat_pane`, the chat the
/// caller has open.
pub(crate) fn show_message(
    id: &str,
    chat_pane: impl FnOnce() -> Option<String>,
) -> Result<GitmootMessage, GitmootMessageError> {
    let shown_in = lock(&MESSAGE_PANES).get(id);
    let pane_id = shown_in.or_else(chat_pane);
    show_message_with(default_gitmoot().runner.as_ref(), pane_id.as_deref(), id)
}

fn show_message_with(
    runner: &dyn Runner,
    pane_id: Option<&str>,
    id: &str,
) -> Result<GitmootMessage, GitmootMessageError> {
    if !normalize::is_message_id(id) {
        return Err(GitmootMessageError::InvalidId(
            "message id must be 1 to 20 digits".into(),
        ));
    }
    let Some(pane_id) = pane_id.filter(|pane_id| !pane_id.is_empty()) else {
        return Err(GitmootMessageError::Unavailable(format!(
            "gitmoot message {id} is not associated with an open chat; open the agent's chat again"
        )));
    };
    let env = RunEnv {
        set: &[(crate::integration::HERDR_PANE_ID_ENV_VAR, pane_id)],
        remove: &[GITMOOT_ORG_ROLE_ENV_VAR],
    };
    let stdout = runner
        .run_with_env(&["message", "show", id, "--json"], SHOW_TIMEOUT, env)
        .map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                GitmootMessageError::Missing("gitmoot is not installed or not on PATH".into())
            } else if err
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<MessageNotFound>())
                .is_some()
            {
                GitmootMessageError::NotFound(format!("gitmoot message {id} not found"))
            } else {
                GitmootMessageError::Failed(err.to_string())
            }
        })?;
    let raw: RawGitmootMessage = serde_json::from_slice(&stdout).map_err(|err| {
        let text = String::from_utf8_lossy(&stdout);
        if is_message_not_found_text(&text) {
            GitmootMessageError::NotFound(format!("gitmoot message {id} not found"))
        } else {
            GitmootMessageError::Failed(format!("failed to parse gitmoot message JSON: {err}"))
        }
    })?;
    let msg_id = json_message_id(raw.id)
        .ok_or_else(|| GitmootMessageError::Failed("gitmoot message JSON missing id".into()))?;
    Ok(GitmootMessage {
        id: msg_id,
        thread_id: json_message_id(raw.thread_id),
        reply_to: json_message_id(raw.reply_to),
        from: raw.from,
        to: raw.to,
        message: truncate_utf8_bytes(raw.message, MAX_MESSAGE_BYTES),
        created_at: raw.created_at,
        kind: raw.kind,
    })
}

/// Reads `pipe` to its end on its own thread, so a full pipe never stalls
/// the child while the caller waits for its exit.
fn drain(
    mut pipe: impl Read + Send + 'static,
) -> io::Result<std::sync::mpsc::Receiver<io::Result<Vec<u8>>>> {
    let (sender, drained) = std::sync::mpsc::channel();
    crate::thread_spawn::spawn_named("herdr-gitmoot-read", move || {
        let mut out = Vec::new();
        let _ = sender.send(pipe.read_to_end(&mut out).map(|_| out));
    })?;
    Ok(drained)
}

/// What the run cache holds of a review's status, for choosing what to list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// gitmoot answered that the run reached a final state.
    Finished,
    /// gitmoot answered recently (within `STALE_ANSWER`) that it has not.
    Current,
    /// Not asked yet, never answered, gitmoot missing, or the answer went
    /// stale; or the cache let the run go.
    Unknown,
}

/// What a page does with a candidate review, given what is held of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pick {
    /// List it (and keep its status fresh).
    Show,
    /// Ask gitmoot about it, within `ASKED_BEHIND` a pass, without listing it.
    Ask,
    Skip,
}

/// Run ids gitmoot answered as finished, the oldest forgotten past
/// `KNOWN_FINISHED`.
#[derive(Default)]
struct KnownFinished {
    ids: std::collections::HashSet<String>,
    order: std::collections::VecDeque<String>,
}

impl KnownFinished {
    fn contains(&self, id: &str) -> bool {
        self.ids.contains(id)
    }

    fn insert(&mut self, id: &str) {
        if !self.ids.insert(id.to_owned()) {
            return;
        }
        self.order.push_back(id.to_owned());
        if self.order.len() > KNOWN_FINISHED {
            if let Some(oldest) = self.order.pop_front() {
                self.ids.remove(&oldest);
            }
        }
    }
}

/// Any record's clocks: its message's, else its entry's.
#[derive(Deserialize)]
struct StampLine {
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    message: Option<StampMessage>,
}

#[derive(Deserialize)]
struct StampMessage {
    #[serde(default)]
    timestamp: Option<u64>,
}

/// What gitmoot said about a run.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    /// Not asked yet, or never answered.
    Pending,
    /// gitmoot is not installed.
    Missing,
    Run(RunInfo),
}

impl Answer {
    fn finished(&self) -> bool {
        matches!(self, Answer::Run(info) if info.finished)
    }

    fn updated_ms(&self) -> Option<u64> {
        match self {
            Answer::Run(info) => info.updated_ms,
            Answer::Pending | Answer::Missing => None,
        }
    }
}

/// `gitmoot run show <id> --json`, reduced.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RunInfo {
    status: TranscriptReviewStatus,
    /// The run reached a final state: its answer no longer changes.
    finished: bool,
    location: TranscriptReviewLocation,
    sandbox: Option<String>,
    repo: Option<String>,
    pull_request: Option<u64>,
    head_sha: Option<String>,
    reviewer: Option<String>,
    model: Option<String>,
    updated_ms: Option<u64>,
    summary: Option<String>,
    findings: Option<u32>,
}

#[derive(Deserialize)]
struct Show {
    run: ShowRun,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ShowRun {
    #[serde(default)]
    state: String,
    #[serde(default)]
    payload: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    reviewer: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
}

/// A run's status from its gitmoot `State` and its verdict's `decision`, and
/// whether that state is final.
fn run_status(state: &str, decision: Option<&str>) -> (TranscriptReviewStatus, bool) {
    match state {
        "queued" | "dispatched" | "pending" => (TranscriptReviewStatus::Queued, false),
        "running" => (TranscriptReviewStatus::Running, false),
        "succeeded" => (
            match decision {
                Some("approved") => TranscriptReviewStatus::Approved,
                Some("changes_requested") => TranscriptReviewStatus::ChangesRequested,
                Some("blocked") => TranscriptReviewStatus::Blocked,
                _ => TranscriptReviewStatus::Unknown,
            },
            true,
        ),
        "failed" | "killed" | "errored" => (TranscriptReviewStatus::Failed, true),
        // Gitmoot blocks a run its preflight can't serve (a missing
        // toolchain, a permission guard) and may resume it: blocked, not
        // final (gitmoot internal/cli/daemon_worker.go, herdr #700).
        "blocked" => (TranscriptReviewStatus::Blocked, false),
        "cancelled" | "superseded" => (TranscriptReviewStatus::Cancelled, true),
        _ => (TranscriptReviewStatus::Unknown, false),
    }
}

/// A non-empty string field of `value`.
fn text_field(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

fn non_empty(text: Option<String>) -> Option<String> {
    text.filter(|text| !text.is_empty())
}

/// gitmoot's `YYYY-MM-DD HH:MM:SS` (UTC) to epoch milliseconds.
fn gitmoot_time_ms(stamp: &str) -> Option<u64> {
    let iso = stamp.replacen(' ', "T", 1);
    if iso.ends_with('Z') {
        normalize::parse_iso8601_ms(&iso)
    } else {
        normalize::parse_iso8601_ms(&format!("{iso}Z"))
    }
}

fn parse_run_show(out: &[u8]) -> Option<RunInfo> {
    let show: Show = serde_json::from_slice(out).ok()?;
    let run = show.run;
    let payload = run
        .payload
        .as_deref()
        .and_then(|payload| serde_json::from_str::<Value>(payload).ok())
        .unwrap_or(Value::Null);
    let result = payload.get("result").unwrap_or(&Value::Null);
    let decision = result.get("decision").and_then(Value::as_str);
    let (status, finished) = run_status(&run.state, decision);
    let backend = payload.get("exec_backend").and_then(Value::as_str);
    let location = match backend {
        None | Some("local") => TranscriptReviewLocation::Local,
        Some("remote") => TranscriptReviewLocation::Remote,
        Some(_) => TranscriptReviewLocation::Unknown,
    };
    let findings = match result.get("findings") {
        Some(Value::Array(findings)) => u32::try_from(findings.len()).ok(),
        Some(count) => count.as_u64().and_then(|count| u32::try_from(count).ok()),
        None => None,
    };
    Some(RunInfo {
        status,
        finished,
        location,
        sandbox: text_field(&payload, "exec_template"),
        repo: text_field(&payload, "repo"),
        pull_request: payload.get("pull_request").and_then(Value::as_u64),
        head_sha: text_field(&payload, "head_sha"),
        reviewer: non_empty(run.reviewer),
        model: non_empty(run.model),
        updated_ms: run.updated_at.as_deref().and_then(gitmoot_time_ms),
        summary: text_field(result, "summary"),
        findings,
    })
}

struct RunSlot {
    answer: Answer,
    /// When gitmoot was last asked about the run, answered or not: when it
    /// is due again.
    attempted: Option<Instant>,
    /// When gitmoot last answered: how current `answer` is. A failed ask
    /// does not move it.
    observed: Option<Instant>,
    fetching: bool,
    used: Instant,
    /// When a page last listed the run: its status is kept fresh until
    /// `WANTED_FOR` after.
    wanted: Instant,
    /// When a page last showed the run, or it was opened directly; a run
    /// only asked about behind the page has none.
    shown: Option<Instant>,
}

/// A review the page lists: its place among the candidates, what gitmoot
/// last said about it, and whether that no longer holds.
struct Listed {
    index: usize,
    answer: Answer,
    stale: bool,
}

impl RunSlot {
    fn new(now: Instant) -> Self {
        Self {
            answer: Answer::Pending,
            attempted: None,
            observed: None,
            fetching: false,
            used: now,
            wanted: now,
            shown: None,
        }
    }

    /// Due a `gitmoot run show`: unfinished, askable, and either never asked
    /// (a listed run is asked at least once, however long the workers take
    /// to reach it) or listed lately.
    fn due(&self, now: Instant) -> bool {
        !self.answer.finished()
            && self.askable(now)
            && (self.attempted.is_none() || now.duration_since(self.wanted) < WANTED_FOR)
    }

    /// A page shows the run, or opened it, lately; else it is history
    /// (`HISTORY_FETCHES`).
    fn visible(&self, now: Instant) -> bool {
        self.shown
            .is_some_and(|at| now.duration_since(at) < WANTED_FOR)
    }

    /// Asking about it again would start a lookup: not being asked, and not
    /// asked within `STATUS_REFRESH`.
    fn askable(&self, now: Instant) -> bool {
        !self.fetching
            && self
                .attempted
                .is_none_or(|at| now.duration_since(at) >= STATUS_REFRESH)
    }

    /// The answer is current: final, or given by gitmoot within
    /// `STALE_ANSWER`. A run the pages stopped listing is not refreshed, and
    /// a failing gitmoot answers nothing new, so an old answer may no longer
    /// hold.
    fn current(&self, now: Instant) -> bool {
        self.answer.finished()
            || self
                .observed
                .is_some_and(|at| now.duration_since(at) < STALE_ANSWER)
    }

    /// Whether what gitmoot last said about the run no longer holds: it
    /// keeps the run's details (repo, PR, reviewer, where it runs) and what
    /// that answer showed of a conversation, but shows its status unknown
    /// until gitmoot answers again.
    fn stale(&self, now: Instant) -> bool {
        matches!(self.answer, Answer::Run(_)) && !self.current(now)
    }

    /// What this slot holds of the run's status, for choosing what to list.
    fn held(&self, now: Instant) -> Held {
        match &self.answer {
            Answer::Run(info) if info.finished => Held::Finished,
            Answer::Run(_) if self.current(now) => Held::Current,
            _ => Held::Unknown,
        }
    }

    /// When the run was last used, for eviction; `None` keeps it. A run that
    /// is being asked about, or has never been asked, stays: the workers
    /// reach it soon, then it ages like the rest. So does an unfinished run
    /// a page or background count still wants: a count tallies every running
    /// review it keeps, so the cache bound applies only to runs nobody
    /// follows (or that finished).
    fn evictable(&self, now: Instant) -> Option<Instant> {
        let followed =
            !self.answer.finished() && now.saturating_duration_since(self.wanted) < WANTED_FOR;
        (!self.fetching && self.attempted.is_some() && !followed).then_some(self.used)
    }

    /// Ends an ask at `now`; `None` (gitmoot failed) keeps the previous
    /// answer and how current it is.
    fn settle(&mut self, answer: Option<Answer>, now: Instant) {
        self.fetching = false;
        self.attempted = Some(now);
        if let Some(answer) = answer {
            self.answer = answer;
            self.observed = Some(now);
        }
    }
}

/// What a viewer is told about an export that failed. Guests read it too, so
/// the cause (gitmoot's own words, a path on this host) goes to the log only.
const EXPORT_FAILED: &str = "it could not be loaded";

/// What a run's last export found.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Exported {
    /// Its first export is still running.
    Pending,
    /// The session file holds `messages` messages; its content hashes to
    /// `digest`.
    Written { messages: usize, digest: u64 },
    /// gitmoot confirmed the run has no conversation.
    Absent,
    /// gitmoot could not export it (a timeout, an error): tried again. No
    /// file unless an earlier export wrote one. Holds what viewers are told.
    Failed(&'static str),
}

/// One run's export. `Pending` always runs with `exporting` set.
struct ExportSlot {
    exported: Exported,
    /// The run had finished before the export that `exported` records began.
    run_finished: bool,
    /// The run had finished when the most recent export attempt ran (succeeded
    /// or failed), used to detect genuine state changes in `refresh_due`.
    attempted_finished: bool,
    /// `RunInfo::updated_ms` seen when the most recent export attempt ran
    /// (succeeded or failed), so a status/timestamp change in `gitmoot run
    /// show` refreshes immediately while watched without spinning on failures.
    attempted_updated_ms: Option<u64>,
    /// When the last export ended.
    at: Instant,
    exporting: bool,
    used: Instant,
    /// Consecutive watched re-exports whose output digest did not change
    /// (including failed re-exports that kept an earlier file or repeated failures).
    unchanged_streak: u32,
    /// Consecutive empty-but-written exports (`messages == 0`) observed after
    /// the run had finished, used to slow retries to `MAX_TRANSCRIPT_REFRESH`.
    finished_empty_attempts: u32,
}

impl ExportSlot {
    /// Final: the run had finished, and either its export held the
    /// conversation or gitmoot confirmed it has none.
    fn complete(&self) -> bool {
        self.run_finished
            && match self.exported {
                Exported::Written { messages, .. } => messages > 0,
                Exported::Absent => true,
                Exported::Pending | Exported::Failed(_) => false,
            }
    }

    /// gitmoot confirmed that this finished run has no conversation.
    fn confirmed_absent(&self) -> bool {
        self.run_finished && matches!(self.exported, Exported::Absent)
    }

    /// The run had finished, and its written export holds zero messages.
    /// Provisional (retries slowly after `MAX_EMPTY_FINISHED_EXPORTS`, and
    /// immediately on a new `updated_ms`), and never hides the review card.
    fn empty_finished(&self) -> bool {
        self.run_finished && matches!(self.exported, Exported::Written { messages: 0, .. })
    }

    /// Interval before re-exporting an actively watched running review,
    /// backing off up to `MAX_TRANSCRIPT_REFRESH` while the transcript is unchanged.
    fn refresh_interval(&self) -> Duration {
        if self.finished_empty_attempts >= MAX_EMPTY_FINISHED_EXPORTS {
            return MAX_TRANSCRIPT_REFRESH;
        }
        let shift = self.unchanged_streak.min(3);
        TRANSCRIPT_REFRESH
            .saturating_mul(1u32 << shift)
            .min(MAX_TRANSCRIPT_REFRESH)
    }

    /// Not final, not exporting, and either gitmoot's run state changed since
    /// the last export attempt or the (backed-off) refresh interval has elapsed.
    fn refresh_due(&self, now: Instant, finished: bool, run_updated_ms: Option<u64>) -> bool {
        if self.complete() || self.exporting {
            return false;
        }
        let state_changed = (finished && !self.attempted_finished)
            || (run_updated_ms.is_some() && run_updated_ms != self.attempted_updated_ms);
        if state_changed {
            return true;
        }
        now.duration_since(self.at) >= self.refresh_interval()
    }
}

/// Exported review conversations and the single in-flight export slot.
#[derive(Default)]
struct Exports {
    slots: HashMap<String, ExportSlot>,
    /// The run currently executing `gitmoot run transcript`, if any.
    /// Structural invariant: at most one export process runs at a time.
    in_flight: Option<String>,
}

/// Ensures an export slot is always released even if the export unwinds.
struct ExportGuard<'a> {
    gitmoot: &'a Gitmoot,
    id: String,
    finished: bool,
    run_updated_ms: Option<u64>,
    settled: bool,
}

impl Drop for ExportGuard<'_> {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        let now = Instant::now();
        let mut exports = lock(&self.gitmoot.exports);
        if exports.in_flight.as_deref() == Some(self.id.as_str()) {
            exports.in_flight = None;
        }
        if let Some(slot) = exports.slots.get_mut(&self.id) {
            if slot.exported == Exported::Pending {
                slot.exported = Exported::Failed(EXPORT_FAILED);
            }
            slot.attempted_finished = self.finished;
            slot.attempted_updated_ms = self.run_updated_ms;
            slot.exporting = false;
            slot.at = now;
        }
        drop(exports);
        self.gitmoot.export_done.notify_all();
    }
}

/// gitmoot, its answers and its exported conversations.
pub(super) struct Gitmoot {
    runner: Box<dyn Runner>,
    /// Where exported conversations are written.
    dir: PathBuf,
    /// This host's name, for the reviews run on it.
    host: Option<String>,
    /// Refresh behind the page; off, a refresh runs before the page reads.
    background: bool,
    runs: Mutex<Runs>,
    exports: Mutex<Exports>,
    /// Signalled when an export ends, for the pages waiting on the single slot.
    export_done: Condvar,
    swept: AtomicBool,
}

/// What gitmoot said about each run, and the workers asking it again.
#[derive(Default)]
struct Runs {
    slots: HashMap<String, RunSlot>,
    /// Runs gitmoot answered as finished, kept past their slots.
    finished: KnownFinished,
    /// Workers asking gitmoot about due runs (`RunSlot::due`).
    workers: usize,
    /// Of those, the ones asking about runs no page shows.
    history_fetching: usize,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A run id safe to pass as an argument and to name a file with.
fn is_run_id(id: &str) -> bool {
    id.bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && id.len() <= 200
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

impl Gitmoot {
    pub(super) fn new(
        runner: Box<dyn Runner>,
        dir: PathBuf,
        host: Option<String>,
        background: bool,
    ) -> Self {
        Self {
            runner,
            dir,
            host,
            background,
            runs: Mutex::new(Runs::default()),
            exports: Mutex::new(Exports::default()),
            export_done: Condvar::new(),
            swept: AtomicBool::new(false),
        }
    }

    /// The page's reviews, each with its snapshot: the first `MAX_REVIEWS`
    /// of `candidates` (newest first) that `pick` shows, given what the
    /// cache holds of each one's status; the ones it asks about are asked
    /// behind the page. The answers known so far pick the runs to ask about
    /// (only those, not the history behind them); the list is then picked
    /// again, from one snapshot, with what gitmoot has answered since: a
    /// review that just finished in an earlier turn leaves, and the next
    /// candidate takes its place. That replacement is asked about behind
    /// the page. Also the tally of the ones `pick` shows past `MAX_REVIEWS`.
    fn select(
        self: &Arc<Self>,
        candidates: Vec<Request>,
        pick: impl Fn(&Request, Held) -> Pick,
    ) -> (impl Iterator<Item = (Request, Listed)>, Tally) {
        self.list(&candidates, &pick, false);
        self.refresh();
        let (listed, beyond) = self.list(&candidates, &pick, true);
        self.refresh();
        // `list` walks the candidates in order: its snapshot's indices rise.
        let count = listed.len();
        let mut listed = listed.into_iter().peekable();
        let listed = candidates
            .into_iter()
            .enumerate()
            .filter_map(move |(index, request)| {
                listed
                    .next_if(|listed| listed.index == index)
                    .map(|listed| (request, listed))
            })
            .take(count);
        (listed, beyond)
    }

    /// One pass of `select` under one lock: marks each listed run, each one
    /// `pick` shows past `MAX_REVIEWS` (counted, not listed), and up to
    /// `ASKED_BEHIND` asked ones, wanted, and every answer consulted as
    /// used. With `snapshot`, returns the listed ones in order and the tally
    /// of those past `MAX_REVIEWS`.
    fn list(
        &self,
        candidates: &[Request],
        pick: impl Fn(&Request, Held) -> Pick,
        snapshot: bool,
    ) -> (Vec<Listed>, Tally) {
        let now = Instant::now();
        let mut runs = lock(&self.runs);
        let mut kept = 0;
        let mut asked = 0;
        let mut listed = Vec::new();
        let mut beyond = Tally::default();
        for (index, request) in candidates.iter().enumerate() {
            let full = kept == MAX_REVIEWS;
            let slot_held = runs.slots.get_mut(&request.run_id).map(|slot| {
                slot.used = now;
                (slot.held(now), slot.askable(now))
            });
            let held = if runs.finished.contains(&request.run_id) {
                Held::Finished
            } else {
                slot_held.map_or(Held::Unknown, |(held, _)| held)
            };
            // One still cooling down from its last ask, or being asked, takes
            // no room: the batch moves on to older history.
            let askable = slot_held.is_none_or(|(_, askable)| askable);
            let show = match pick(request, held) {
                Pick::Show => true,
                Pick::Ask if !full && asked < ASKED_BEHIND && askable => false,
                Pick::Ask | Pick::Skip => continue,
            };
            let slot = runs
                .slots
                .entry(request.run_id.clone())
                .or_insert_with(|| RunSlot::new(now));
            slot.used = now;
            slot.wanted = now;
            if !show {
                asked += 1;
                continue;
            }
            if full {
                if snapshot {
                    note_review(&mut beyond, &slot.answer, slot.stale(now));
                }
                continue;
            }
            // Only a card the page actually shows takes the visible runs'
            // priority; one counted past the cap is merely wanted.
            slot.shown = Some(now);
            kept += 1;
            if snapshot {
                listed.push(Listed {
                    index,
                    answer: slot.answer.clone(),
                    stale: slot.stale(now),
                });
            }
        }
        evict(&mut runs.slots, CACHED_RUNS, "", |slot| slot.evictable(now));
        (listed, beyond)
    }

    /// What gitmoot says about run `id`, asking it again when that is due:
    /// behind the page, or before it reads when not in the background.
    fn answer(self: &Arc<Self>, id: &str) -> Answer {
        {
            let now = Instant::now();
            let mut runs = lock(&self.runs);
            let slot = runs
                .slots
                .entry(id.to_owned())
                .or_insert_with(|| RunSlot::new(now));
            slot.used = now;
            slot.wanted = now;
            slot.shown = Some(now);
            evict(&mut runs.slots, CACHED_RUNS, id, |slot| slot.evictable(now));
        }
        self.refresh();
        lock(&self.runs)
            .slots
            .get(id)
            .map_or(Answer::Pending, |slot| slot.answer.clone())
    }

    /// Asks gitmoot about every due run: before returning when not in the
    /// background, else by up to `MAX_FETCHES` workers, in `drain`'s order.
    fn refresh(self: &Arc<Self>) {
        if !self.background {
            self.drain(false);
            return;
        }
        let start = {
            let now = Instant::now();
            let mut runs = lock(&self.runs);
            let (visible, history) = runs.slots.values().filter(|slot| slot.due(now)).fold(
                (0, 0),
                |(visible, history), slot| {
                    if slot.visible(now) {
                        (visible + 1, history)
                    } else {
                        (visible, history + 1)
                    }
                },
            );
            let room = HISTORY_FETCHES.saturating_sub(runs.history_fetching);
            let due = visible + history.min(room);
            let start = due.min(MAX_FETCHES.saturating_sub(runs.workers));
            runs.workers += start;
            start
        };
        for _ in 0..start {
            let this = Arc::clone(self);
            if let Err(error) =
                crate::thread_spawn::spawn_named("herdr-gitmoot-show", move || this.drain(true))
            {
                tracing::debug!(%error, "gitmoot review: could not start the status reader");
                // The runs stay due; a later page starts a worker for them.
                lock(&self.runs).workers -= 1;
            }
        }
    }

    /// Asks gitmoot about due runs until none is left: waiting history first
    /// while fewer than `HISTORY_FETCHES` lookups ask about it, then the runs
    /// pages show, oldest answer first. A `worker` leaves the count in the
    /// same step that finds nothing it may take, so a page that saw it
    /// counted cannot leave a due run without one (history over the limit
    /// waits for the worker asking about history, which takes it next).
    fn drain(&self, worker: bool) {
        loop {
            let next = {
                let now = Instant::now();
                let mut runs = lock(&self.runs);
                let history_room = runs.history_fetching < HISTORY_FETCHES;
                let next = runs
                    .slots
                    .iter_mut()
                    .filter(|(_, slot)| slot.due(now) && (history_room || slot.visible(now)))
                    .min_by_key(|(_, slot)| (slot.visible(now), slot.attempted))
                    .map(|(id, slot)| {
                        slot.fetching = true;
                        (id.clone(), !slot.visible(now))
                    });
                match next {
                    Some((_, true)) => runs.history_fetching += 1,
                    None if worker => runs.workers -= 1,
                    _ => {}
                }
                next
            };
            let Some((id, history)) = next else {
                return;
            };
            self.fetch(&id);
            if history {
                lock(&self.runs).history_fetching -= 1;
            }
        }
    }

    fn fetch(&self, id: &str) {
        let answer = match self
            .runner
            .run(&["run", "show", id, "--json"], SHOW_TIMEOUT)
        {
            Ok(out) => {
                let info = parse_run_show(&out);
                if info.is_none() {
                    tracing::debug!(run = id, "gitmoot review: unreadable run show");
                }
                info.map(Answer::Run)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Some(Answer::Missing),
            Err(error) => {
                tracing::debug!(run = id, %error, "gitmoot review: run show failed");
                None
            }
        };
        let mut runs = lock(&self.runs);
        if let Some(slot) = runs.slots.get_mut(id) {
            slot.settle(answer, Instant::now());
            if slot.answer.finished() {
                runs.finished.insert(id);
            }
        }
        // Runs kept over the bound while they waited for their first ask
        // can go now, unless they still run and are followed.
        let now = Instant::now();
        evict(&mut runs.slots, CACHED_RUNS, "", |slot| slot.evictable(now));
    }

    fn export_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.jsonl"))
    }

    #[cfg(test)]
    fn age_export_for_test(&self, id: &str, by: Duration) {
        if let Some(slot) = lock(&self.exports).slots.get_mut(id) {
            slot.at -= by;
        }
    }

    /// The omp-shaped session file of run `id`'s conversation, exported on
    /// demand when a viewer opens it. At most one `gitmoot run transcript`
    /// process runs at a time: concurrent viewers of the same run share its
    /// export, and concurrent viewers of different runs wait in turn for the
    /// single export slot. Warm cached exports return without waiting, and
    /// watched running reviews refresh behind the page when due.
    fn session_file(
        self: &Arc<Self>,
        id: &str,
        finished: bool,
        run_updated_ms: Option<u64>,
    ) -> Result<PathBuf, TranscriptError> {
        let path = self.export_path(id);
        let wait_deadline = Instant::now() + EXPORT_TIMEOUT + Duration::from_secs(5);
        let mut exports = lock(&self.exports);
        let mut exported_here = false;

        loop {
            let now = Instant::now();
            let waiting_on_this_run = exports.slots.get(id).is_some_and(|slot| {
                slot.exporting
                    && (matches!(slot.exported, Exported::Pending | Exported::Failed(_))
                        || ((finished || slot.run_finished)
                            && matches!(slot.exported, Exported::Written { messages: 0, .. }))
                        || (matches!(slot.exported, Exported::Written { .. })
                            && !slot.empty_finished()
                            && !path.is_file()))
            });
            if waiting_on_this_run {
                // Another viewer is already running a blocking export/retry for `id`.
                let Some(left) = wait_deadline.checked_duration_since(now) else {
                    break;
                };
                let (guard, timeout) = self
                    .export_done
                    .wait_timeout(exports, left)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                exports = guard;
                if timeout.timed_out() {
                    break;
                }
                continue;
            }

            let (needs_sync_export, file_missing) = match exports.slots.get(id) {
                None => (true, false),
                // Its file was removed underneath (a sweep, a person), or a
                // prior failed or provisional empty export is due to retry now
                // that a viewer asked.
                Some(slot) => {
                    let file_missing = matches!(slot.exported, Exported::Written { .. })
                        && !slot.empty_finished()
                        && !path.is_file();
                    let retry_due = (matches!(slot.exported, Exported::Failed(_))
                        || (finished
                            && matches!(slot.exported, Exported::Written { messages: 0, .. })))
                        && slot.refresh_due(now, finished, run_updated_ms);
                    (file_missing || retry_due, file_missing)
                }
            };
            if !needs_sync_export {
                break;
            }

            if exports.in_flight.is_some() {
                // Serialize through the single export slot so at most one
                // `gitmoot run transcript` process runs at a time.
                let Some(left) = wait_deadline.checked_duration_since(now) else {
                    return Err(TranscriptError::ReviewUnavailable(
                        "other review conversations are loading; try again shortly",
                    ));
                };
                let (guard, timeout) = self
                    .export_done
                    .wait_timeout(exports, left)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                exports = guard;
                if timeout.timed_out() {
                    return Err(TranscriptError::ReviewUnavailable(
                        "other review conversations are loading; try again shortly",
                    ));
                }
                continue;
            }

            exports.in_flight = Some(id.to_owned());
            if let Some(slot) = exports.slots.get_mut(id) {
                if file_missing {
                    slot.exported = Exported::Pending;
                }
                slot.exporting = true;
                slot.used = now;
            } else {
                exports.slots.insert(
                    id.to_owned(),
                    ExportSlot {
                        exported: Exported::Pending,
                        run_finished: finished,
                        attempted_finished: finished,
                        attempted_updated_ms: run_updated_ms,
                        at: now,
                        exporting: true,
                        used: now,
                        unchanged_streak: 0,
                        finished_empty_attempts: 0,
                    },
                );
            }
            drop(exports);
            self.export(id, finished, run_updated_ms);
            exported_here = true;
            exports = lock(&self.exports);
            break;
        }

        let now = Instant::now();
        let busy = exports.in_flight.is_some();
        let Some(slot) = exports.slots.get_mut(id) else {
            return Err(TranscriptError::ReviewUnavailable(
                "the review's conversation was dropped; try again",
            ));
        };
        slot.used = now;
        let outcome = match &slot.exported {
            Exported::Pending => Err("the review's conversation is still loading"),
            Exported::Failed(reason) => Err(*reason),
            Exported::Absent => Err("this review has no conversation"),
            Exported::Written { .. } if slot.empty_finished() => {
                Err("this review ended without a conversation")
            }
            Exported::Written { .. } if !path.is_file() => {
                Err("the review's conversation file is missing; try again")
            }
            Exported::Written { .. } => Ok(path),
        };
        let due = !exported_here && !busy && slot.refresh_due(now, finished, run_updated_ms);
        if due {
            slot.exporting = true;
            exports.in_flight = Some(id.to_owned());
        }
        drop(exports);
        if due {
            self.refresh_export(id, finished, run_updated_ms);
        }
        outcome.map_err(TranscriptError::ReviewUnavailable)
    }

    /// Exports run `id` again: behind the page, or in line when refreshes
    /// run before the page reads.
    fn refresh_export(self: &Arc<Self>, id: &str, finished: bool, run_updated_ms: Option<u64>) {
        if !self.background {
            self.export(id, finished, run_updated_ms);
            return;
        }
        let this = Arc::clone(self);
        let run = id.to_owned();
        let spawned = crate::thread_spawn::spawn_named("herdr-gitmoot-export", move || {
            this.export(&run, finished, run_updated_ms);
        });
        if let Err(error) = spawned {
            tracing::warn!(run = id, %error, "gitmoot review: could not start the exporter");
            let mut exports = lock(&self.exports);
            if exports.in_flight.as_deref() == Some(id) {
                exports.in_flight = None;
            }
            if let Some(slot) = exports.slots.get_mut(id) {
                if slot.exported == Exported::Pending {
                    slot.exported = Exported::Failed(EXPORT_FAILED);
                }
                slot.attempted_finished = finished;
                slot.attempted_updated_ms = run_updated_ms;
                slot.exporting = false;
                slot.at = Instant::now();
            }
            drop(exports);
            self.export_done.notify_all();
        }
    }

    /// What the exports showed of run `id`'s conversation: `Some(true)` one
    /// was exported, `Some(false)` gitmoot confirmed the finished run has
    /// none, `None` not known yet (including provisional empty exports).
    fn conversation(&self, id: &str) -> Option<bool> {
        let exports = lock(&self.exports);
        let slot = exports.slots.get(id)?;
        match slot.exported {
            Exported::Written { messages, .. } if messages > 0 => Some(true),
            _ if slot.confirmed_absent() => Some(false),
            _ => None,
        }
    }

    /// Exports run `id`'s conversation to its session file and records what
    /// it found. `finished`: the run had finished before the export began. A
    /// failed export keeps the file an earlier one wrote.
    fn export(&self, id: &str, finished: bool, run_updated_ms: Option<u64>) {
        let mut guard = ExportGuard {
            gitmoot: self,
            id: id.to_owned(),
            finished,
            run_updated_ms,
            settled: false,
        };
        let exported = match self.runner.run(
            &["run", "transcript", id, "--export", "jsonl"],
            EXPORT_TIMEOUT,
        ) {
            Ok(out) => self.write_session(id, &out),
            Err(error)
                if error
                    .get_ref()
                    .is_some_and(|inner| inner.is::<NoTranscript>()) =>
            {
                Exported::Absent
            }
            Err(error) => {
                tracing::warn!(run = id, %error, "gitmoot review: export failed");
                Exported::Failed(if error.kind() == io::ErrorKind::NotFound {
                    "gitmoot is not installed"
                } else {
                    EXPORT_FAILED
                })
            }
        };
        let now = Instant::now();
        let mut exports = lock(&self.exports);
        let slot = exports.slots.entry(id.to_owned()).or_insert(ExportSlot {
            exported: Exported::Pending,
            run_finished: finished,
            attempted_finished: finished,
            attempted_updated_ms: run_updated_ms,
            at: now,
            exporting: false,
            used: now,
            unchanged_streak: 0,
            finished_empty_attempts: 0,
        });
        let keeps_file = matches!(exported, Exported::Failed(_))
            && matches!(slot.exported, Exported::Written { .. })
            && self.export_path(id).is_file();
        if keeps_file {
            slot.unchanged_streak = slot.unchanged_streak.saturating_add(1);
        } else {
            let unchanged = (matches!(exported, Exported::Written { .. })
                && slot.exported == exported)
                || (matches!(exported, Exported::Failed(_))
                    && matches!(slot.exported, Exported::Failed(_)));
            slot.unchanged_streak = if unchanged {
                slot.unchanged_streak.saturating_add(1)
            } else {
                0
            };
            slot.finished_empty_attempts =
                if finished && matches!(exported, Exported::Written { messages: 0, .. }) {
                    slot.finished_empty_attempts.saturating_add(1)
                } else {
                    0
                };
            slot.exported = exported;
            slot.run_finished = finished;
        }
        slot.attempted_finished = finished;
        slot.attempted_updated_ms = run_updated_ms;
        slot.exporting = false;
        slot.at = now;
        if exports.in_flight.as_deref() == Some(id) {
            exports.in_flight = None;
        }
        for evicted in evict(&mut exports.slots, CACHED_EXPORTS, id, |slot| {
            (!slot.exporting).then_some(slot.used)
        }) {
            let _ = std::fs::remove_file(self.export_path(&evicted));
        }
        guard.settled = true;
        drop(exports);
        self.export_done.notify_all();
    }

    /// Writes run `id`'s session file from export `out`, unless the file
    /// already holds exactly that conversation.
    fn write_session(&self, id: &str, out: &[u8]) -> Exported {
        let (content, messages) = session_lines(id, out);
        let mut hasher = std::hash::DefaultHasher::new();
        content.hash(&mut hasher);
        let written = Exported::Written {
            messages,
            digest: hasher.finish(),
        };
        let path = self.export_path(id);
        let unchanged = path.is_file()
            && lock(&self.exports)
                .slots
                .get(id)
                .is_some_and(|slot| slot.exported == written);
        if !unchanged {
            if let Err(error) = self.write_export(&path, &content) {
                tracing::warn!(
                    run = id,
                    path = %path.display(),
                    %error,
                    "gitmoot review: could not write the conversation"
                );
                return Exported::Failed(EXPORT_FAILED);
            }
        }
        written
    }

    fn write_export(&self, path: &Path, content: &str) -> io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        if !self.swept.swap(true, Ordering::Relaxed) {
            self.sweep();
        }
        static TEMP: AtomicU64 = AtomicU64::new(0);
        let temp = path.with_extension(format!(
            "{}-{}.tmp",
            std::process::id(),
            TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        // Owner-only from creation: the conversation is the owner's, so no
        // other account reads it, whatever the umask and the directory allow.
        let written = crate::platform::create_private_file(&temp)
            .and_then(|mut file| file.write_all(content.as_bytes()));
        if let Err(error) = written {
            let _ = std::fs::remove_file(&temp);
            return Err(error);
        }
        // Replaced whole, so a cached index of the old file starts over.
        crate::platform::replace_file(&temp, path).inspect_err(|_| {
            let _ = std::fs::remove_file(&temp);
        })
    }

    /// Removes the exports earlier processes left behind and no longer use.
    fn sweep(&self) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        let now = SystemTime::now();
        for entry in entries.flatten() {
            let stale = entry
                .metadata()
                .and_then(|meta| meta.modified())
                .is_ok_and(|modified| {
                    now.duration_since(modified)
                        .is_ok_and(|age| age >= STALE_EXPORT)
                });
            if stale {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

/// Trims the entries `used` allows dropping (never `keep`) to `bound`, least
/// recently used first; returns the dropped keys. Entries `used` keeps do not
/// count against `bound`: a cache full of them still keeps the newest others.
fn evict<T>(
    map: &mut HashMap<String, T>,
    bound: usize,
    keep: &str,
    used: impl Fn(&T) -> Option<Instant>,
) -> Vec<String> {
    let evictable = map.values().filter(|slot| used(slot).is_some()).count();
    if evictable <= bound {
        return Vec::new();
    }
    let mut oldest: Vec<(Instant, &String)> = map
        .iter()
        .filter(|(id, _)| id.as_str() != keep)
        .filter_map(|(id, slot)| used(slot).map(|at| (at, id)))
        .collect();
    let excess = (evictable - bound).min(oldest.len());
    if excess == 0 {
        return Vec::new();
    }
    oldest.select_nth_unstable(excess - 1);
    let dropped: Vec<String> = oldest[..excess]
        .iter()
        .map(|(_, id)| (*id).clone())
        .collect();
    for id in &dropped {
        map.remove(id);
    }
    dropped
}

/// One line of `gitmoot run transcript --export jsonl`.
#[derive(Deserialize)]
struct ExportLine {
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    text: Option<String>,
}

/// An omp `--mode=json` event.
#[derive(Deserialize)]
struct Event {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    message: Option<Value>,
}

/// The messages of a gitmoot export: every `raw` line's omp `message_end`.
fn export_messages(export: &[u8]) -> Vec<Value> {
    export
        .split(|&byte| byte == b'\n')
        .filter_map(|line| serde_json::from_slice::<ExportLine>(line).ok())
        .filter(|line| line.kind.as_deref() == Some("raw"))
        .filter_map(|line| serde_json::from_str::<Event>(line.text.as_deref()?).ok())
        .filter(|event| event.kind.as_deref() == Some("message_end"))
        .filter_map(|event| event.message.filter(Value::is_object))
        .collect()
}

fn iso8601(ms: u64) -> Option<String> {
    let nanos = i128::from(ms).checked_mul(1_000_000)?;
    time::OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()?
        .format(&time::format_description::well_known::Rfc3339)
        .ok()
}

/// A gitmoot export as an omp session file (a header, then each message
/// parented to the one before, the way omp writes them), and its message
/// count. omp keeps an extension's `custom` message as a `custom_message`
/// entry, so it is written as one.
fn session_lines(run_id: &str, export: &[u8]) -> (String, usize) {
    let messages = export_messages(export);
    let first = messages
        .first()
        .and_then(|message| message.get("timestamp"))
        .and_then(Value::as_u64);
    let mut out = format!(
        "{}\n",
        json!({"type": "session", "version": 3, "id": run_id, "timestamp": first.and_then(iso8601)})
    );
    let mut parent = Value::Null;
    for (n, message) in messages.iter().enumerate() {
        let id = format!("{:08x}", n + 1);
        let timestamp = message
            .get("timestamp")
            .and_then(Value::as_u64)
            .and_then(iso8601);
        let entry = if message.get("role").and_then(Value::as_str) == Some("custom") {
            json!({
                "type": "custom_message", "id": id, "parentId": parent, "timestamp": timestamp,
                "customType": message.get("customType"), "content": message.get("content"),
                "display": message.get("display"), "details": message.get("details"),
            })
        } else {
            json!({
                "type": "message", "id": id, "parentId": parent, "timestamp": timestamp,
                "message": message,
            })
        };
        out.push_str(&entry.to_string());
        out.push('\n');
        parent = Value::String(id);
    }
    (out, messages.len())
}

/// Strips ANSI CSI/OSC escape sequences from a single line when ESC is present.
fn strip_ansi_line(line: &str) -> std::borrow::Cow<'_, str> {
    if !line.as_bytes().contains(&0x1b) {
        return std::borrow::Cow::Borrowed(line);
    }
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            i += 1;
            if i >= bytes.len() {
                break;
            }
            match bytes[i] {
                b'[' => {
                    i += 1;
                    while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                }
                b']' => {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                _ => {
                    let step = line[i..].chars().next().map_or(1, char::len_utf8);
                    i += step;
                }
            }
            continue;
        }
        if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Extracts `<id>` from a gitmoot watch command string such as
/// `gitmoot run watch <id> [--home ...]` or `gitmoot review watch <id>`.
fn run_id_from_watch_command(cmd: &str) -> Option<&str> {
    let mut words = cmd.split_whitespace();
    let bin = words.next()?.trim_matches(|c| c == '\'' || c == '"');
    let bin_name = bin.rsplit('/').next().unwrap_or(bin);
    if bin_name != "gitmoot" {
        return None;
    }
    let group = words.next()?;
    if !matches!(group, "run" | "review") {
        return None;
    }
    if words.next()? != "watch" {
        return None;
    }
    while let Some(word) = words.next() {
        if word.starts_with("--") {
            if !word.contains('=')
                && matches!(
                    word,
                    "--home" | "--poll" | "--log-path" | "--runtime" | "--timeout"
                )
            {
                let _ = words.next();
            }
            continue;
        }
        if word.starts_with('-') {
            continue;
        }
        let id = word.trim_matches(|c| c == '\'' || c == '"');
        return is_run_id(id).then_some(id);
    }
    None
}

fn push_unique_run(runs: &mut Vec<String>, id: &str) {
    if is_run_id(id) && !runs.iter().any(|run| run == id) {
        runs.push(id.to_owned());
    }
}

/// Output format requested by a single `gitmoot review request` invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DispatchFormat {
    Plain,
    Json,
}

/// One parsed `gitmoot review request` invocation within a shell command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RequestDispatch {
    pub(super) args: RequestArgs,
    pub(super) format: DispatchFormat,
    /// True when this invocation appears inside a shell loop (`for`/`while`/`until`
    /// `do ... done`), so one textual command site may legitimately emit multiple
    /// receipts.
    pub(super) in_loop: bool,
    /// Enclosing non-loop `if`/`elif`/`else` `(group_id, branch_idx)` tags so
    /// receipts cannot be attributed to two mutually exclusive branches of the
    /// same conditional.
    pub(super) branch_tags: Vec<(usize, usize)>,
}

/// A validated `--json` dispatch receipt extracted from stdout, carrying its
/// run id and any optional target metadata emitted by gitmoot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct JsonDispatchReceipt {
    pub(super) run_id: String,
    pub(super) repo: Option<String>,
    pub(super) pull_request: Option<u64>,
    pub(super) head_sha: Option<String>,
}

/// Run ids extracted separately from plain-text dispatch lines and `--json`
/// response objects, so callers only admit receipts that match the
/// originating `gitmoot review request` dispatch(es).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct ExtractedRuns {
    pub(super) plain: Vec<String>,
    pub(super) json: Vec<JsonDispatchReceipt>,
}

fn push_unique_json_receipt(receipts: &mut Vec<JsonDispatchReceipt>, receipt: JsonDispatchReceipt) {
    if !is_run_id(&receipt.run_id) {
        return;
    }
    if let Some(existing) = receipts.iter_mut().find(|r| r.run_id == receipt.run_id) {
        if existing.repo.is_none() {
            existing.repo = receipt.repo;
        }
        if existing.pull_request.is_none() {
            existing.pull_request = receipt.pull_request;
        }
        if existing.head_sha.is_none() {
            existing.head_sha = receipt.head_sha;
        }
        return;
    }
    receipts.push(receipt);
}

fn json_receipt_matches_dispatch(
    receipt: &JsonDispatchReceipt,
    dispatch: &RequestDispatch,
) -> bool {
    if let (Some(d_repo), Some(r_repo)) = (&dispatch.args.repo, &receipt.repo) {
        if !d_repo.eq_ignore_ascii_case(r_repo) {
            return false;
        }
    }
    if let (Some(d_pr), Some(r_pr)) = (dispatch.args.pull_request, receipt.pull_request) {
        if d_pr != r_pr {
            return false;
        }
    }
    if let (Some(d_sha), Some(r_sha)) = (&dispatch.args.head_sha, &receipt.head_sha) {
        let d_lo = d_sha.to_ascii_lowercase();
        let r_lo = r_sha.to_ascii_lowercase();
        if !(d_lo.starts_with(&r_lo) || r_lo.starts_with(&d_lo)) {
            return false;
        }
    }
    true
}

fn merge_dispatch_args(dispatch: &RequestArgs, receipt: &JsonDispatchReceipt) -> RequestArgs {
    RequestArgs {
        repo: dispatch.repo.clone().or_else(|| receipt.repo.clone()),
        pull_request: dispatch.pull_request.or(receipt.pull_request),
        head_sha: dispatch
            .head_sha
            .clone()
            .or_else(|| receipt.head_sha.clone()),
    }
}

fn receipt_only_args(receipt: &JsonDispatchReceipt) -> RequestArgs {
    RequestArgs {
        repo: receipt.repo.clone(),
        pull_request: receipt.pull_request,
        head_sha: receipt.head_sha.clone(),
    }
}

/// Checks whether every receipt in `compat_edges` can be assigned to a
/// distinct compatible dispatch (maximum bipartite matching covers all left
/// vertices). Used to fail closed when combined stdout holds more receipts for
/// a subset of dispatches than that subset could have produced.
fn has_distinct_dispatch_assignment(compat_edges: &[Vec<usize>], num_dispatches: usize) -> bool {
    fn try_match(
        left: usize,
        compat_edges: &[Vec<usize>],
        right_owner: &mut [Option<usize>],
        visited: &mut [bool],
    ) -> bool {
        for &right in &compat_edges[left] {
            if visited[right] {
                continue;
            }
            visited[right] = true;
            if right_owner[right].is_none()
                || right_owner[right]
                    .is_some_and(|prev| try_match(prev, compat_edges, right_owner, visited))
            {
                right_owner[right] = Some(left);
                return true;
            }
        }
        false
    }

    if compat_edges.len() > num_dispatches {
        return false;
    }
    let mut right_owner = vec![None; num_dispatches];
    for left in 0..compat_edges.len() {
        let mut visited = vec![false; num_dispatches];
        if !try_match(left, compat_edges, &mut right_owner, &mut visited) {
            return false;
        }
    }
    true
}

/// Checks whether every receipt in a non-loop connected component can be
/// assigned to a distinct compatible dispatch without activating two mutually
/// exclusive branches of the same `if`/`elif`/`else` conditional.
fn component_has_valid_dispatch_assignment(
    comp_lefts: &[usize],
    comp_rights: &[usize],
    compatible: &[(&JsonDispatchReceipt, Vec<usize>)],
    json_dispatches: &[&RequestDispatch],
) -> bool {
    if comp_lefts.len() > comp_rights.len() {
        return false;
    }

    // Collect any non-loop `if` groups that appear with >1 distinct branch in
    // this component; at most one branch per group can execute in a single run.
    let mut group_branches: Vec<(usize, Vec<usize>)> = Vec::new();
    for &right in comp_rights {
        for &(group_id, branch_idx) in &json_dispatches[right].branch_tags {
            if let Some((_, branches)) = group_branches.iter_mut().find(|(g, _)| *g == group_id) {
                if !branches.contains(&branch_idx) {
                    branches.push(branch_idx);
                }
            } else {
                group_branches.push((group_id, vec![branch_idx]));
            }
        }
    }
    group_branches.retain(|(_, branches)| branches.len() > 1);

    let check_with_active_rights = |active_rights: &[usize]| -> bool {
        if comp_lefts.len() > active_rights.len() {
            return false;
        }
        let edges: Vec<Vec<usize>> = comp_lefts
            .iter()
            .map(|&left| {
                compatible[left]
                    .1
                    .iter()
                    .filter_map(|right| active_rights.iter().position(|r| r == right))
                    .collect()
            })
            .collect();
        has_distinct_dispatch_assignment(&edges, active_rights.len())
    };

    if group_branches.is_empty() {
        return check_with_active_rights(comp_rights);
    }

    let combinations = group_branches
        .iter()
        .try_fold(1usize, |acc, (_, branches)| acc.checked_mul(branches.len()));
    let Some(total_combos) = combinations.filter(|&c| c <= 64) else {
        return false;
    };

    let mut chosen: Vec<(usize, usize)> = Vec::with_capacity(group_branches.len());
    for mut combo in 0..total_combos {
        chosen.clear();
        for (group_id, branches) in &group_branches {
            let pick = branches[combo % branches.len()];
            combo /= branches.len();
            chosen.push((*group_id, pick));
        }
        let active_rights: Vec<usize> = comp_rights
            .iter()
            .copied()
            .filter(|&right| {
                json_dispatches[right].branch_tags.iter().all(|&(g, b)| {
                    chosen
                        .iter()
                        .find(|(cg, _)| *cg == g)
                        .is_none_or(|&(_, cb)| cb == b)
                })
            })
            .collect();
        if check_with_active_rights(&active_rights) {
            return true;
        }
    }
    false
}

impl ExtractedRuns {
    pub(super) fn is_empty(&self) -> bool {
        self.plain.is_empty() && self.json.is_empty()
    }

    /// Selects run ids and fallback command metadata matching `command`'s
    /// stdout-producing dispatches, enforcing format matching and per-component
    /// JSON dispatch-to-receipt provenance (admitting shell-loop multi-receipts
    /// and rejecting only ambiguous components instead of dropping unrelated
    /// valid receipts).
    pub(super) fn select(&self, command: &RequestCommand) -> Vec<(String, RequestArgs)> {
        let plain_dispatches: Vec<&RequestDispatch> = command
            .dispatches
            .iter()
            .filter(|d| d.format == DispatchFormat::Plain)
            .collect();
        let json_dispatches: Vec<&RequestDispatch> = command
            .dispatches
            .iter()
            .filter(|d| d.format == DispatchFormat::Json)
            .collect();

        let mut selected: Vec<(String, RequestArgs)> = Vec::new();
        let mut push_selected = |run_id: String, args: RequestArgs| {
            if is_run_id(&run_id) && !selected.iter().any(|(existing, _)| existing == &run_id) {
                selected.push((run_id, args));
            }
        };

        if !plain_dispatches.is_empty() && !self.plain.is_empty() {
            // The command line fills in what gitmoot has not said yet, but
            // when a shell call emits more than one plain run or invokes more
            // than one plain request, which run matches which CLI is unknown.
            let parsed_args = if self.plain.len() == 1 && plain_dispatches.len() == 1 {
                plain_dispatches[0].args.clone()
            } else {
                RequestArgs::default()
            };
            for id in &self.plain {
                push_selected(id.clone(), parsed_args.clone());
            }
        }

        if !json_dispatches.is_empty() && !self.json.is_empty() {
            let compatible: Vec<(&JsonDispatchReceipt, Vec<usize>)> = self
                .json
                .iter()
                .filter_map(|receipt| {
                    let matching: Vec<usize> = json_dispatches
                        .iter()
                        .enumerate()
                        .filter_map(|(idx, dispatch)| {
                            json_receipt_matches_dispatch(receipt, dispatch).then_some(idx)
                        })
                        .collect();
                    (!matching.is_empty()).then_some((receipt, matching))
                })
                .collect();

            if !compatible.is_empty() {
                // Partition the receipt-to-dispatch compatibility graph into
                // connected components so an ambiguous target never drops an
                // independently attributable receipt in the same shell call.
                let num_left = compatible.len();
                let num_right = json_dispatches.len();
                let mut right_to_lefts: Vec<Vec<usize>> = vec![Vec::new(); num_right];
                for (left, (_, matching)) in compatible.iter().enumerate() {
                    for &right in matching {
                        right_to_lefts[right].push(left);
                    }
                }
                let mut group_to_rights: HashMap<usize, Vec<usize>> = HashMap::new();
                for (right, dispatch) in json_dispatches.iter().enumerate() {
                    if !dispatch.in_loop {
                        for &(group_id, _) in &dispatch.branch_tags {
                            group_to_rights.entry(group_id).or_default().push(right);
                        }
                    }
                }

                let mut visited_left = vec![false; num_left];
                let mut visited_right = vec![false; num_right];
                let mut admitted_left = vec![false; num_left];

                for start_left in 0..num_left {
                    if visited_left[start_left] {
                        continue;
                    }
                    let mut comp_lefts = Vec::new();
                    let mut comp_rights = Vec::new();
                    let mut stack_left = vec![start_left];
                    visited_left[start_left] = true;
                    while let Some(left) = stack_left.pop() {
                        comp_lefts.push(left);
                        for &right in &compatible[left].1 {
                            if !visited_right[right] {
                                visited_right[right] = true;
                                comp_rights.push(right);
                                for &other_left in &right_to_lefts[right] {
                                    if !visited_left[other_left] {
                                        visited_left[other_left] = true;
                                        stack_left.push(other_left);
                                    }
                                }
                                if !json_dispatches[right].in_loop {
                                    for &(group_id, _) in &json_dispatches[right].branch_tags {
                                        if let Some(peers) = group_to_rights.get(&group_id) {
                                            for &peer_right in peers {
                                                if !visited_right[peer_right] {
                                                    visited_right[peer_right] = true;
                                                    comp_rights.push(peer_right);
                                                    for &other_left in &right_to_lefts[peer_right] {
                                                        if !visited_left[other_left] {
                                                            visited_left[other_left] = true;
                                                            stack_left.push(other_left);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    let has_loop_dispatch = comp_rights
                        .iter()
                        .any(|&right| json_dispatches[right].in_loop);
                    let admitted = if has_loop_dispatch {
                        true
                    } else {
                        component_has_valid_dispatch_assignment(
                            &comp_lefts,
                            &comp_rights,
                            &compatible,
                            &json_dispatches,
                        )
                    };
                    if admitted {
                        for left in comp_lefts {
                            admitted_left[left] = true;
                        }
                    }
                }

                for (left, (receipt, matching)) in compatible.into_iter().enumerate() {
                    if !admitted_left[left] {
                        continue;
                    }
                    let args = if matching.len() == 1 {
                        merge_dispatch_args(&json_dispatches[matching[0]].args, receipt)
                    } else {
                        receipt_only_args(receipt)
                    };
                    push_selected(receipt.run_id.clone(), args);
                }
            }
        }

        selected
    }
}

fn json_field_str<'a>(map: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    let lookup = |obj: &'a serde_json::Map<String, Value>| {
        keys.iter().find_map(|key| {
            obj.get(*key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
    };
    lookup(map).or_else(|| {
        map.get("payload")
            .and_then(Value::as_object)
            .and_then(lookup)
    })
}

fn json_field_u64(map: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<u64> {
    let lookup = |obj: &serde_json::Map<String, Value>| {
        keys.iter().find_map(|key| {
            let v = obj.get(*key)?;
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
        })
    };
    lookup(map).or_else(|| {
        map.get("payload")
            .and_then(Value::as_object)
            .and_then(lookup)
    })
}

/// Validates that a JSON object matches a `gitmoot review request --json`
/// dispatch response and returns its run id and optional target metadata.
fn extract_json_dispatch_receipt(
    map: &serde_json::Map<String, Value>,
) -> Option<JsonDispatchReceipt> {
    if let Some(kind) = map.get("type").and_then(Value::as_str) {
        if kind != "review" {
            return None;
        }
    }
    if map.get("ok").and_then(Value::as_bool) == Some(false) {
        return None;
    }
    if map
        .get("error")
        .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
    {
        return None;
    }
    let run_id = match map.get("run_id") {
        Some(v) => {
            let id = v.as_str()?;
            if !is_run_id(id) {
                return None;
            }
            Some(id)
        }
        None => None,
    };
    let watch_id = match map.get("watch_command") {
        Some(v) => {
            let cmd = v.as_str()?;
            Some(run_id_from_watch_command(cmd)?)
        }
        None => None,
    };
    if let (Some(rid), Some(wid)) = (run_id, watch_id) {
        if rid != wid {
            return None;
        }
    }
    let id = run_id.or(watch_id)?;
    let repo = json_field_str(map, &["repo"]).map(str::to_owned);
    let pull_request = json_field_u64(map, &["pull_request", "pr"]);
    let head_sha = json_field_str(map, &["head_sha", "head"])
        .filter(|sha| sha.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_owned);
    Some(JsonDispatchReceipt {
        run_id: id.to_owned(),
        repo,
        pull_request,
        head_sha,
    })
}

/// Extracts candidate run ids from a shell command's output, separating
/// plain-text dispatch lines (`run:`, `watch:`, `next:`) from `--json`
/// response objects (`"run_id"` / `"watch_command"`).
///
/// Callers must filter via [`ExtractedRuns::select`] using the originating
/// [`RequestCommand`] so unrelated output printed earlier in the same shell
/// call cannot be misattributed to this session.
pub(super) fn extract_requested_runs(output: &str) -> ExtractedRuns {
    let mut plain: Vec<String> = Vec::new();
    for raw_line in output.lines() {
        let stripped = strip_ansi_line(raw_line);
        let line = stripped.trim();
        if let Some(id) = line
            .strip_prefix("run: ")
            .and_then(|rest| rest.split_whitespace().next())
        {
            push_unique_run(&mut plain, id);
            continue;
        }
        if let Some(cmd) = line
            .strip_prefix("watch: ")
            .or_else(|| line.strip_prefix("next: "))
        {
            if let Some(id) = run_id_from_watch_command(cmd) {
                push_unique_run(&mut plain, id);
            }
        }
    }

    let mut json: Vec<JsonDispatchReceipt> = Vec::new();
    if output.contains("\"run_id\"") || output.contains("\"watch_command\"") {
        let bytes = output.as_bytes();
        let mut cursor = 0usize;
        let mut attempts = 0usize;
        while cursor < bytes.len() && attempts < 64 {
            let line_end = bytes[cursor..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(bytes.len(), |rel| cursor + rel);
            let trimmed_start = output[cursor..line_end]
                .bytes()
                .position(|b| !b.is_ascii_whitespace())
                .map(|rel| cursor + rel);
            if let Some(start) = trimmed_start {
                if bytes[start] == b'{' {
                    attempts += 1;
                    let mut stream =
                        serde_json::Deserializer::from_str(&output[start..]).into_iter::<Value>();
                    if let Some(Ok(Value::Object(map))) = stream.next() {
                        if let Some(receipt) = extract_json_dispatch_receipt(&map) {
                            push_unique_json_receipt(&mut json, receipt);
                        }
                        let advanced = stream.byte_offset();
                        if advanced > 0 {
                            cursor = start + advanced;
                            continue;
                        }
                    }
                }
            }
            cursor = (line_end + 1).min(bytes.len());
        }
    }
    ExtractedRuns { plain, json }
}

#[derive(Debug, Clone)]
struct ShellWord {
    text: String,
    /// True when the word has no unquoted/un-escaped shell expansions (`$`,
    /// `` ` ``, unquoted globs `*`/`?`/`[`/`]`, unquoted `{`/`}`, unquoted
    /// leading `~`, or unterminated quotes).
    literal: bool,
}

#[derive(Debug, Clone)]
struct ShellSegment {
    words: Vec<ShellWord>,
    stdout_redirected: bool,
    /// Its errors go to a file or `/dev/null`.
    stderr_redirected: bool,
    /// Inside a `$( )`: its output goes into a word, not to the terminal.
    captured: bool,
    has_heredoc: bool,
    in_loop: bool,
    branch_tags: Vec<(usize, usize)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingRedir {
    SkipOnly,
    StdoutDup,
    StderrDup,
}

#[derive(Debug, Clone, Copy)]
enum CompoundBlock {
    Loop {
        start_seg: usize,
    },
    If {
        start_seg: usize,
        group_id: usize,
        branch_idx: usize,
        in_condition: bool,
    },
    Group {
        start_seg: usize,
        /// A `$( )` rather than a subshell or `{ }`.
        captured: bool,
    },
}

#[derive(Default)]
struct ShellLexer {
    segments: Vec<ShellSegment>,
    words: Vec<ShellWord>,
    current: String,
    current_has_expansion: bool,
    saw_quote: bool,
    pending_redir: Option<PendingRedir>,
    pending_heredoc_delim: Option<bool>,
    pending_heredocs: std::collections::VecDeque<(String, bool)>,
    segment_has_heredoc: bool,
    stdout_redirected: bool,
    stdout_to_stderr: bool,
    stderr_redirected: bool,
    block_stack: Vec<CompoundBlock>,
    next_if_group: usize,
    pending_close_paren: bool,
    pipeline_start: Option<usize>,
    has_background: bool,
}

impl ShellLexer {
    fn flush_word(&mut self) {
        if self.current.is_empty() && !self.saw_quote {
            return;
        }
        let word = std::mem::take(&mut self.current);
        let quoted = std::mem::replace(&mut self.saw_quote, false);
        let has_expansion = std::mem::replace(&mut self.current_has_expansion, false);
        if let Some(strip_tabs) = self.pending_heredoc_delim.take() {
            if !word.is_empty() {
                self.pending_heredocs.push_back((word, strip_tabs));
            }
            self.segment_has_heredoc = true;
            return;
        }
        if let Some(redir) = self.pending_redir.take() {
            match redir {
                PendingRedir::SkipOnly => {}
                PendingRedir::StdoutDup => {
                    if word == "2" {
                        self.stdout_to_stderr = true;
                    } else if word != "1" {
                        self.stdout_redirected = true;
                    }
                }
                PendingRedir::StderrDup => {
                    if word != "1" && word != "2" {
                        self.stderr_redirected = true;
                    }
                }
            }
            return;
        }
        if self.words.is_empty() && !quoted {
            match word.as_str() {
                "if" => {
                    self.block_stack.push(CompoundBlock::If {
                        start_seg: self.segments.len(),
                        group_id: self.next_if_group,
                        branch_idx: 0,
                        in_condition: true,
                    });
                    self.next_if_group += 1;
                    return;
                }
                "then" => {
                    if let Some(CompoundBlock::If { in_condition, .. }) = self
                        .block_stack
                        .iter_mut()
                        .rev()
                        .find(|b| matches!(b, CompoundBlock::If { .. }))
                    {
                        *in_condition = false;
                    }
                    return;
                }
                "elif" => {
                    if let Some(CompoundBlock::If {
                        branch_idx,
                        in_condition,
                        ..
                    }) = self
                        .block_stack
                        .iter_mut()
                        .rev()
                        .find(|b| matches!(b, CompoundBlock::If { .. }))
                    {
                        *branch_idx += 1;
                        *in_condition = true;
                    }
                    return;
                }
                "else" => {
                    if let Some(CompoundBlock::If {
                        branch_idx,
                        in_condition,
                        ..
                    }) = self
                        .block_stack
                        .iter_mut()
                        .rev()
                        .find(|b| matches!(b, CompoundBlock::If { .. }))
                    {
                        *branch_idx += 1;
                        *in_condition = false;
                    }
                    return;
                }
                "do" => {
                    self.block_stack.push(CompoundBlock::Loop {
                        start_seg: self.segments.len(),
                    });
                    return;
                }
                "{" => {
                    self.block_stack.push(CompoundBlock::Group {
                        start_seg: self.segments.len(),
                        captured: false,
                    });
                    return;
                }
                "while" | "until" | "!" => {
                    return;
                }
                _ => {}
            }
        }
        self.words.push(ShellWord {
            text: word,
            literal: !has_expansion,
        });
    }

    fn flush_segment(&mut self, continues_pipeline: bool) {
        self.flush_word();
        self.pending_redir = None;
        self.pending_heredoc_delim = None;
        let has_heredoc = std::mem::replace(&mut self.segment_has_heredoc, false);
        let eff_stdout_redir =
            self.stdout_redirected || (self.stdout_to_stderr && self.stderr_redirected);
        let stderr_redirected = self.stderr_redirected;
        self.stdout_redirected = false;
        self.stdout_to_stderr = false;
        self.stderr_redirected = false;

        if self.pending_close_paren {
            self.pending_close_paren = false;
            if let Some(pos) = self
                .block_stack
                .iter()
                .rposition(|b| matches!(b, CompoundBlock::Group { .. }))
            {
                if let CompoundBlock::Group { start_seg, .. } = self.block_stack.remove(pos) {
                    if eff_stdout_redir {
                        for seg in &mut self.segments[start_seg..] {
                            seg.stdout_redirected = true;
                        }
                    }
                }
            }
        }

        let closing_block = match self.words.as_slice() {
            [w] if w.text == "done" => self
                .block_stack
                .iter()
                .rposition(|b| matches!(b, CompoundBlock::Loop { .. })),
            [w] if w.text == "fi" => self
                .block_stack
                .iter()
                .rposition(|b| matches!(b, CompoundBlock::If { .. })),
            [w] if w.text == "}" => self
                .block_stack
                .iter()
                .rposition(|b| matches!(b, CompoundBlock::Group { .. })),
            _ => None,
        };
        if let Some(pos) = closing_block {
            let start_seg = match self.block_stack.remove(pos) {
                CompoundBlock::Loop { start_seg }
                | CompoundBlock::If { start_seg, .. }
                | CompoundBlock::Group { start_seg, .. } => start_seg,
            };
            if eff_stdout_redir {
                for seg in &mut self.segments[start_seg..] {
                    seg.stdout_redirected = true;
                }
            }
            self.words.clear();
            if !continues_pipeline {
                self.pipeline_start = None;
            }
            return;
        }

        if !self.words.is_empty() {
            let in_loop = self
                .block_stack
                .iter()
                .any(|b| matches!(b, CompoundBlock::Loop { .. }));
            let branch_tags = if in_loop {
                Vec::new()
            } else {
                self.block_stack
                    .iter()
                    .filter_map(|b| match *b {
                        CompoundBlock::If {
                            group_id,
                            branch_idx,
                            in_condition: false,
                            ..
                        } => Some((group_id, branch_idx)),
                        _ => None,
                    })
                    .collect()
            };
            let captured = self
                .block_stack
                .iter()
                .any(|b| matches!(b, CompoundBlock::Group { captured: true, .. }));
            let pushed_idx = self.segments.len();
            self.segments.push(ShellSegment {
                words: std::mem::take(&mut self.words),
                stdout_redirected: eff_stdout_redir,
                stderr_redirected,
                captured,
                has_heredoc,
                in_loop,
                branch_tags,
            });
            if continues_pipeline {
                if self.pipeline_start.is_none() {
                    self.pipeline_start = Some(pushed_idx);
                }
            } else if let Some(p_start) = self.pipeline_start.take() {
                if eff_stdout_redir {
                    for seg in &mut self.segments[p_start..] {
                        seg.stdout_redirected = true;
                    }
                }
            }
        } else if !continues_pipeline {
            if let Some(p_start) = self.pipeline_start.take() {
                if eff_stdout_redir {
                    for seg in &mut self.segments[p_start..] {
                        seg.stdout_redirected = true;
                    }
                }
            }
        }
    }
}

fn consume_pending_heredocs(
    lexer: &mut ShellLexer,
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
) {
    while let Some((delim, strip_tabs)) = lexer.pending_heredocs.pop_front() {
        let mut line = String::new();
        for c in chars.by_ref() {
            if c == '\n' {
                let candidate = line.strip_suffix('\r').unwrap_or(&line);
                let candidate = if strip_tabs {
                    candidate.trim_start_matches('\t')
                } else {
                    candidate
                };
                if candidate == delim {
                    break;
                }
                line.clear();
            } else {
                line.push(c);
            }
        }
    }
}

/// Tokenizes a shell command string into statement segments split on unquoted
/// separators (`;`, `&&`, `||`, `|`, `|&`, `\n`, `(`, `)`, standalone `&`),
/// stripping unquoted `#` shell comments, arithmetic `((...))` / `$((...))`
/// bodies, redirection operators and their target words (`>`, `>>`, `<`,
/// `2>&1`, `&>`, etc.), heredoc bodies, and leading shell control keywords
/// (`if`, `then`, `elif`, `else`, `do`, `while`, `until`, `!`, `{`), while
/// preserving empty quoted arguments (`''`, `""`) so value-taking flags cannot
/// swallow the following flag, and recording redirection, `$( )` capture,
/// heredocs, loop nesting, and enclosing `if`/`elif`/`else` branch groups.
/// The flag tells whether a statement runs in the background.
fn tokenize_shell_segments_with_meta(command: &str) -> (Vec<ShellSegment>, bool) {
    let mut lexer = ShellLexer::default();
    let mut in_single = false;
    let mut in_double = false;
    let mut arith_paren_depth: Option<usize> = None;
    let mut chars = command.chars().peekable();

    while let Some(ch) = chars.next() {
        if !in_single && ch == '\\' {
            if let Some(next) = chars.next() {
                if next == '\n' {
                    continue;
                }
                if next == '\r' && chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                    continue;
                }
                if arith_paren_depth.is_some() {
                    continue;
                }
                if in_double && !matches!(next, '"' | '\\' | '$' | '`') {
                    lexer.current.push('\\');
                }
                lexer.current.push(next);
                lexer.saw_quote = true;
            }
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            if arith_paren_depth.is_none() {
                lexer.saw_quote = true;
            }
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
            if arith_paren_depth.is_none() {
                lexer.saw_quote = true;
            }
            continue;
        }
        if in_double {
            if arith_paren_depth.is_none() {
                if matches!(ch, '$' | '`') {
                    lexer.current_has_expansion = true;
                }
                lexer.current.push(ch);
            }
            continue;
        }
        if !in_single {
            if let Some(paren_depth) = arith_paren_depth.as_mut() {
                if ch == '(' {
                    *paren_depth += 1;
                } else if ch == ')' {
                    if *paren_depth > 0 {
                        *paren_depth -= 1;
                    } else if chars.peek() == Some(&')') {
                        let _ = chars.next();
                        arith_paren_depth = None;
                    }
                }
                continue;
            }
            if ch == '(' && chars.peek() == Some(&'(') {
                let _ = chars.next();
                if lexer.current.ends_with('$') {
                    lexer.current_has_expansion = true;
                } else {
                    lexer.flush_word();
                }
                arith_paren_depth = Some(0);
                continue;
            }
            if ch == '#' && lexer.current.is_empty() && !lexer.saw_quote {
                for c in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
                lexer.flush_segment(false);
                consume_pending_heredocs(&mut lexer, &mut chars);
                continue;
            }
            if matches!(ch, ';' | '|' | '\n' | '(' | ')') {
                let mut continues_pipeline = false;
                if ch == '|' {
                    match chars.peek() {
                        Some(&'|') => {
                            let _ = chars.next();
                        }
                        Some(&'&') => {
                            let _ = chars.next();
                            continues_pipeline = true;
                        }
                        _ => {
                            continues_pipeline = true;
                        }
                    }
                }
                let captured = ch == '(' && lexer.current.ends_with('$');
                lexer.flush_segment(continues_pipeline);
                if ch == '\n' {
                    consume_pending_heredocs(&mut lexer, &mut chars);
                } else if ch == '(' {
                    lexer.block_stack.push(CompoundBlock::Group {
                        start_seg: lexer.segments.len(),
                        captured,
                    });
                } else if ch == ')' {
                    lexer.pending_close_paren = true;
                }
                continue;
            }
            if ch == '&' {
                if chars.peek() == Some(&'&') {
                    let _ = chars.next();
                    lexer.flush_segment(false);
                    continue;
                }
                if chars.peek() == Some(&'>') {
                    lexer.flush_word();
                    let _ = chars.next();
                    if chars.peek() == Some(&'>') {
                        let _ = chars.next();
                    }
                    lexer.stdout_redirected = true;
                    lexer.stderr_redirected = true;
                    lexer.pending_redir = Some(PendingRedir::SkipOnly);
                    continue;
                }
                lexer.has_background = true;
                lexer.flush_segment(false);
                continue;
            }
            if matches!(ch, '<' | '>') {
                let mut fd: Option<u32> = None;
                if lexer.pending_redir.is_some() || lexer.pending_heredoc_delim.is_some() {
                    lexer.flush_word();
                } else if !lexer.current.is_empty()
                    && !lexer.saw_quote
                    && lexer.current.bytes().all(|b| b.is_ascii_digit())
                {
                    fd = lexer.current.parse().ok();
                    lexer.current.clear();
                } else {
                    lexer.flush_word();
                }
                match (ch, chars.peek().copied()) {
                    ('>', Some('>' | '|')) => {
                        let _ = chars.next();
                        match fd.unwrap_or(1) {
                            1 => lexer.stdout_redirected = true,
                            2 => lexer.stderr_redirected = true,
                            _ => {}
                        }
                        lexer.pending_redir = Some(PendingRedir::SkipOnly);
                    }
                    ('>', Some('&')) => {
                        let _ = chars.next();
                        lexer.pending_redir = match fd.unwrap_or(1) {
                            1 => Some(PendingRedir::StdoutDup),
                            2 => Some(PendingRedir::StderrDup),
                            _ => Some(PendingRedir::SkipOnly),
                        };
                    }
                    ('>', _) => {
                        match fd.unwrap_or(1) {
                            1 => lexer.stdout_redirected = true,
                            2 => lexer.stderr_redirected = true,
                            _ => {}
                        }
                        lexer.pending_redir = Some(PendingRedir::SkipOnly);
                    }
                    ('<', Some('>')) => {
                        let _ = chars.next();
                        if fd == Some(1) {
                            lexer.stdout_redirected = true;
                        } else if fd == Some(2) {
                            lexer.stderr_redirected = true;
                        }
                        lexer.pending_redir = Some(PendingRedir::SkipOnly);
                    }
                    ('<', Some('&')) => {
                        let _ = chars.next();
                        lexer.pending_redir = Some(PendingRedir::SkipOnly);
                    }
                    ('<', Some('<')) => {
                        let _ = chars.next();
                        match chars.peek().copied() {
                            Some('<') => {
                                let _ = chars.next();
                                lexer.segment_has_heredoc = true;
                                lexer.pending_redir = Some(PendingRedir::SkipOnly);
                            }
                            Some('-') => {
                                let _ = chars.next();
                                lexer.pending_heredoc_delim = Some(true);
                            }
                            _ => {
                                lexer.pending_heredoc_delim = Some(false);
                            }
                        }
                    }
                    _ => {
                        lexer.pending_redir = Some(PendingRedir::SkipOnly);
                    }
                }
                continue;
            }
            if ch.is_whitespace() {
                lexer.flush_word();
                continue;
            }
            if matches!(ch, '$' | '`' | '*' | '?' | '[' | ']' | '{' | '}')
                || (ch == '~' && lexer.current.is_empty() && !lexer.saw_quote)
            {
                lexer.current_has_expansion = true;
            }
        }
        if arith_paren_depth.is_none() {
            lexer.current.push(ch);
        }
    }
    if in_single || in_double {
        lexer.current_has_expansion = true;
    }
    lexer.flush_segment(false);
    (lexer.segments, lexer.has_background)
}

fn tokenize_shell_segments(command: &str) -> Vec<ShellSegment> {
    tokenize_shell_segments_with_meta(command).0
}

fn is_env_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Index of the invoked command in `words`, skipping leading env assignments
/// and transparent command wrappers.
fn command_start_index(words: &[ShellWord]) -> usize {
    let mut i = 0;
    while i < words.len() {
        if is_env_assignment(&words[i].text) {
            i += 1;
            continue;
        }
        match words[i].text.as_str() {
            "command" | "exec" | "nohup" | "time" => {
                i += 1;
                while i < words.len() && words[i].text.starts_with('-') {
                    i += 1;
                }
            }
            "env" => {
                i += 1;
                while i < words.len()
                    && (words[i].text.starts_with('-') || is_env_assignment(&words[i].text))
                {
                    i += 1;
                }
            }
            "nice" => {
                i += 1;
                if words.get(i).map(|w| w.text.as_str()) == Some("-n") {
                    i += 2;
                } else if words.get(i).is_some_and(|w| w.text.starts_with('-')) {
                    i += 1;
                }
            }
            "timeout" => {
                i += 1;
                while i < words.len() && words[i].text.starts_with('-') {
                    let takes_val = matches!(
                        words[i].text.as_str(),
                        "-k" | "-s" | "--kill-after" | "--signal"
                    );
                    i += if takes_val { 2 } else { 1 };
                }
                // Skip duration positional argument.
                if i < words.len() {
                    i += 1;
                }
            }
            "stdbuf" => {
                i += 1;
                while i < words.len() && words[i].text.starts_with('-') {
                    i += 1;
                }
            }
            _ => break,
        }
    }
    i
}

/// Returns the slice of CLI tokens following `gitmoot review request` when
/// `words` invokes `gitmoot review request` in command position (skipping
/// leading env assignments and transparent command wrappers).
fn review_request_arg_slice(words: &[ShellWord]) -> Option<&[ShellWord]> {
    let i = command_start_index(words);
    if i + 2 >= words.len() {
        return None;
    }
    let bin = words[i].text.rsplit('/').next().unwrap_or(&words[i].text);
    if bin == "gitmoot" && words[i + 1].text == "review" && words[i + 2].text == "request" {
        Some(&words[i + 3..])
    } else {
        None
    }
}

/// Maximum number of sent gitmoot messages attached to a single step entry.
const MAX_SENT_MESSAGES: usize = 16;
/// Maximum character length of `TranscriptSentMessage::text`.
const SENT_MESSAGE_TEXT_MAX_CHARS: usize = 4000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MessageKind {
    Reply,
    Send,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MessageDispatch {
    kind: MessageKind,
    reply_to: Option<String>,
    send_to: Option<String>,
    text: Option<String>,
    stdout_redirected: bool,
    /// Whether the output shows this send's receipt or its error, once and in
    /// the order of the command. Without that, a receipt read from a file or
    /// printed later can stand in its place.
    outcome_shown: bool,
}

/// Parsed `gitmoot message reply|send` invocations in a single `bash` command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct SentMessageCommand {
    dispatches: Vec<MessageDispatch>,
    has_background: bool,
}

fn may_send_gitmoot_message(command: &str) -> bool {
    command.contains("gitmoot")
        && command.contains("message")
        && (command.contains("reply") || command.contains("send"))
}

fn message_command_args(words: &[ShellWord]) -> Option<(MessageKind, &[ShellWord])> {
    let i = command_start_index(words);
    if i + 2 >= words.len() {
        return None;
    }
    if !words[i].literal || !words[i + 1].literal || !words[i + 2].literal {
        return None;
    }
    let bin = words[i].text.rsplit('/').next().unwrap_or(&words[i].text);
    if bin != "gitmoot" || words[i + 1].text != "message" {
        return None;
    }
    let kind = match words[i + 2].text.as_str() {
        "reply" => MessageKind::Reply,
        "send" => MessageKind::Send,
        _ => return None,
    };
    Some((kind, &words[i + 3..]))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MessageOutcome {
    Saved { id: String, to: String },
    Failed { kind: MessageKind },
}

fn parse_saved_receipt(raw_line: &str) -> Option<MessageOutcome> {
    let line = raw_line.trim();
    if !line.starts_with("saved message ") {
        return None;
    }
    let header = line.split_once(';').map_or(line, |(header, _)| header);
    let mut parts = header.split_ascii_whitespace();
    if parts.next()? != "saved" || parts.next()? != "message" {
        return None;
    }
    let id = parts.next()?;
    if !normalize::is_message_id(id) {
        return None;
    }
    if parts.next()? != "from" {
        return None;
    }
    let from = parts.next()?;
    if from.is_empty() {
        return None;
    }
    if parts.next()? != "to" {
        return None;
    }
    let to = parts.next()?;
    if to.is_empty() || parts.next().is_some() {
        return None;
    }
    Some(MessageOutcome::Saved {
        id: id.to_owned(),
        to: to.to_owned(),
    })
}

fn parse_error_line(raw_line: &str) -> Option<MessageOutcome> {
    let line = raw_line.trim();
    if line.starts_with("message reply: ") || line.contains(": message reply: ") {
        return Some(MessageOutcome::Failed {
            kind: MessageKind::Reply,
        });
    }
    if line.starts_with("message send: ") || line.contains(": message send: ") {
        return Some(MessageOutcome::Failed {
            kind: MessageKind::Send,
        });
    }
    None
}

fn truncate_sent_text(text: &str) -> (String, bool) {
    match text.char_indices().nth(SENT_MESSAGE_TEXT_MAX_CHARS) {
        Some((cut, _)) => (text[..cut].to_owned(), true),
        None => (text.to_owned(), false),
    }
}

impl SentMessageCommand {
    /// Parses `gitmoot message reply|send` invocations in `command`. Returns
    /// `None` when there are none or the output of all of them is redirected.
    pub(super) fn parse(command: &str) -> Option<Self> {
        if !may_send_gitmoot_message(command) {
            return None;
        }
        let mut dispatches = Vec::new();
        let (segments, has_background) = tokenize_shell_segments_with_meta(command);
        for segment in segments {
            let Some((kind, arg_words)) = message_command_args(&segment.words) else {
                continue;
            };
            let mut after_double_dash = false;
            let mut is_help = false;
            let mut unknown_flag_before_text = false;
            let mut positionals: Vec<&ShellWord> = Vec::new();
            let mut idx = 0;
            while idx < arg_words.len() {
                let w = &arg_words[idx];
                idx += 1;
                if !after_double_dash && w.literal && w.text == "--" {
                    after_double_dash = true;
                    continue;
                }
                if !after_double_dash && w.literal && w.text.starts_with('-') && w.text.len() > 1 {
                    let (raw_flag, inline) = match w.text.split_once('=') {
                        Some((flag, val)) => (flag, Some(val)),
                        None => (w.text.as_str(), None),
                    };
                    let flag = raw_flag
                        .strip_prefix("--")
                        .or_else(|| raw_flag.strip_prefix('-'))
                        .unwrap_or(raw_flag);
                    if matches!(flag, "h" | "help") {
                        is_help = true;
                        break;
                    }
                    if matches!(flag, "urgent" | "fyi" | "json") {
                        continue;
                    }
                    if matches!(flag, "role" | "org-role" | "home" | "campaign") {
                        if inline.is_none() && idx < arg_words.len() {
                            idx += 1;
                        }
                        continue;
                    }
                    if positionals.len() < 2 {
                        unknown_flag_before_text = true;
                    }
                    continue;
                }
                positionals.push(w);
            }
            if is_help {
                continue;
            }
            let (reply_to, send_to, text) = if !unknown_flag_before_text && positionals.len() == 2 {
                let target = positionals[0];
                let body = positionals[1];
                let reply_to = (kind == MessageKind::Reply
                    && target.literal
                    && normalize::is_message_id(&target.text))
                .then(|| target.text.clone());
                let send_to =
                    (kind == MessageKind::Send && target.literal && !target.text.is_empty())
                        .then(|| target.text.clone());
                let text = (!segment.has_heredoc && body.literal && !body.text.is_empty())
                    .then(|| body.text.clone());
                (reply_to, send_to, text)
            } else {
                (None, None, None)
            };
            dispatches.push(MessageDispatch {
                kind,
                reply_to,
                send_to,
                text,
                stdout_redirected: segment.stdout_redirected,
                outcome_shown: !segment.stdout_redirected
                    && !segment.stderr_redirected
                    && !segment.captured
                    && !segment.in_loop
                    && segment.branch_tags.is_empty(),
            });
        }
        (!dispatches.iter().all(|d| d.stdout_redirected)).then_some(Self {
            dispatches,
            has_background,
        })
    }

    /// Extracts sent-message entries from the `bash` tool result `output`.
    /// Only receipts (`saved message ...`) produce items; `reply_to` and `text`
    /// are attached only when the output shows the outcome of every dispatch
    /// and those pair with the dispatches in order and count.
    pub(super) fn extract_sent(&self, output: &str) -> Vec<TranscriptSentMessage> {
        if !output.contains("saved message ") {
            return Vec::new();
        }
        let mut outcomes = Vec::new();
        let mut has_saved = false;
        for line in output.lines() {
            if let Some(outcome) = parse_saved_receipt(line) {
                has_saved = true;
                outcomes.push(outcome);
            } else if let Some(outcome) = parse_error_line(line) {
                outcomes.push(outcome);
            }
        }
        if !has_saved {
            return Vec::new();
        }
        let can_pair = self.dispatches.len() == outcomes.len()
            && !(self.has_background && self.dispatches.len() > 1)
            && self.dispatches.iter().all(|d| d.outcome_shown)
            && self.dispatches.iter().zip(outcomes.iter()).all(
                |(dispatch, outcome)| match outcome {
                    MessageOutcome::Failed { kind } => dispatch.kind == *kind,
                    MessageOutcome::Saved { to, .. } => match dispatch.kind {
                        MessageKind::Reply => true,
                        MessageKind::Send => dispatch
                            .send_to
                            .as_deref()
                            .is_none_or(|expected| expected == to),
                    },
                },
            );
        let mut sent = Vec::new();
        for (idx, outcome) in outcomes.into_iter().enumerate() {
            let MessageOutcome::Saved { id, to } = outcome else {
                continue;
            };
            if sent.len() >= MAX_SENT_MESSAGES {
                break;
            }
            if can_pair {
                let dispatch = &self.dispatches[idx];
                let (text, text_truncated) = match dispatch.text.as_deref() {
                    Some(raw) => {
                        let (cut, truncated) = truncate_sent_text(raw);
                        (Some(cut), truncated)
                    }
                    None => (None, false),
                };
                sent.push(TranscriptSentMessage {
                    id,
                    to,
                    reply_to: dispatch.reply_to.clone(),
                    text,
                    text_truncated,
                });
            } else {
                sent.push(TranscriptSentMessage {
                    id,
                    to,
                    reply_to: None,
                    text: None,
                    text_truncated: false,
                });
            }
        }
        sent
    }
}

/// What a `gitmoot review request` command line names, for a review gitmoot
/// has not described yet. Values the shell expands (`$H`) are left out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct RequestArgs {
    pub(super) repo: Option<String>,
    pub(super) pull_request: Option<u64>,
    pub(super) head_sha: Option<String>,
}

/// Parsed `gitmoot review request` invocations within a single shell command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct RequestCommand {
    pub(super) dispatches: Vec<RequestDispatch>,
}

impl RequestCommand {
    /// Parses all `gitmoot review request` invocations in `command`. Returns
    /// `None` if no segment actually invokes `gitmoot review request`.
    pub(super) fn parse(command: &str) -> Option<Self> {
        let mut dispatches = Vec::new();

        for segment in tokenize_shell_segments(command) {
            if segment.stdout_redirected {
                continue;
            }
            let Some(arg_words) = review_request_arg_slice(&segment.words) else {
                continue;
            };
            let mut args = RequestArgs::default();
            let mut is_json = false;
            let mut iter = arg_words.iter();
            while let Some(word) = iter.next() {
                let word = word.text.as_str();
                if word == "--" {
                    break;
                }
                if !word.starts_with('-') {
                    continue;
                }
                let (raw_flag, inline) = match word.split_once('=') {
                    Some((flag, value)) => (flag, Some(value)),
                    None => (word, None),
                };
                let flag = raw_flag
                    .strip_prefix("--")
                    .or_else(|| raw_flag.strip_prefix('-'))
                    .unwrap_or(raw_flag);
                if matches!(
                    flag,
                    "message"
                        | "m"
                        | "reviewer"
                        | "org-role"
                        | "role"
                        | "model"
                        | "purpose"
                        | "branch"
                        | "ttl"
                        | "home"
                        | "campaign"
                        | "effort"
                        | "evidence-manifest"
                        | "exec-backend"
                        | "exec-provider"
                        | "part"
                        | "reason"
                        | "related-pr"
                        | "runtime"
                        | "session"
                        | "beyond-round-ceiling"
                ) {
                    if inline.is_none() {
                        let _ = iter.next();
                    }
                    continue;
                }
                if flag == "json" {
                    is_json = match inline {
                        None => true,
                        Some(v) => {
                            matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "t" | "yes")
                        }
                    };
                    continue;
                }
                if !matches!(flag, "repo" | "pr" | "head-sha" | "head") {
                    continue;
                }
                let Some(value) = inline.or_else(|| iter.next().map(|w| w.text.as_str())) else {
                    break;
                };
                let value = value.trim_matches(|c| c == '"' || c == '\'');
                if value.is_empty() || value.contains('$') || value.contains('`') {
                    continue;
                }
                match flag {
                    "repo" => args.repo = Some(value.to_owned()),
                    "pr" => args.pull_request = value.parse().ok(),
                    _ if value.bytes().all(|byte| byte.is_ascii_hexdigit()) => {
                        args.head_sha = Some(value.to_owned());
                    }
                    _ => {}
                }
            }
            dispatches.push(RequestDispatch {
                args,
                format: if is_json {
                    DispatchFormat::Json
                } else {
                    DispatchFormat::Plain
                },
                in_loop: segment.in_loop,
                branch_tags: segment.branch_tags,
            });
        }

        (!dispatches.is_empty()).then_some(Self { dispatches })
    }
}

impl RequestArgs {
    #[cfg(test)]
    pub(super) fn parse(command: &str) -> Self {
        RequestCommand::parse(command)
            .and_then(|cmd| cmd.dispatches.into_iter().next().map(|d| d.args))
            .unwrap_or_default()
    }
}

/// A review request found in the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Request {
    pub(super) run_id: String,
    pub(super) args: RequestArgs,
    pub(super) requested_ms: u64,
    /// Its tool result's position in the visible branch.
    pub(super) position: usize,
}

/// The status `answer` gives a review; unknown when the answer no longer
/// holds (`stale`), since then it says nothing about where the run stands.
fn review_status(answer: &Answer, stale: bool) -> TranscriptReviewStatus {
    match answer {
        Answer::Run(info) if !stale => info.status,
        _ => TranscriptReviewStatus::Unknown,
    }
}

/// Counts the review `answer` describes into `tally`: unresolved while its
/// status is unknown and gitmoot may still answer.
fn note_review(tally: &mut Tally, answer: &Answer, stale: bool) {
    tally.note_review(
        review_status(answer, stale),
        matches!(answer, Answer::Missing),
    );
}

/// `request` as gitmoot's `answer` describes it, the command line filling in
/// what gitmoot has not said; `stale`: that answer no longer holds, so its
/// status shows unknown. `conversation`: what exports showed of its
/// conversation (`Gitmoot::conversation`).
fn review(
    request: Request,
    answer: &Answer,
    stale: bool,
    host: Option<&str>,
    conversation: Option<bool>,
) -> TranscriptReview {
    let info = match answer {
        Answer::Run(info) => Some(info),
        Answer::Pending | Answer::Missing => None,
    };
    let location = info.map_or(TranscriptReviewLocation::Unknown, |info| info.location);
    let finished = info.filter(|info| info.finished);
    let status = review_status(answer, stale);
    TranscriptReview {
        run_id: request.run_id,
        repo: info
            .and_then(|info| info.repo.clone())
            .or(request.args.repo),
        pull_request: info
            .and_then(|info| info.pull_request)
            .or(request.args.pull_request),
        head_sha: info
            .and_then(|info| info.head_sha.clone())
            .or(request.args.head_sha),
        reviewer: info.and_then(|info| info.reviewer.clone()),
        model: info.and_then(|info| info.model.clone()),
        status,
        location,
        machine: (location == TranscriptReviewLocation::Local)
            .then(|| host.map(str::to_owned))
            .flatten(),
        sandbox: (location == TranscriptReviewLocation::Remote)
            .then(|| info.and_then(|info| info.sandbox.clone()))
            .flatten(),
        requested_ms: request.requested_ms,
        finished_ms: finished.and_then(|info| info.updated_ms),
        summary: info.and_then(|info| info.summary.clone()),
        findings: finished.and_then(|info| info.findings),
        // A conversation is offered when an export already found one, or when
        // gitmoot currently reports the reviewer is running or finished
        // (exported on demand when opened, unless an earlier export already
        // confirmed there is no conversation). Queued, preflight-blocked,
        // unknown, or stale unfinished runs offer none until an export proves
        // otherwise.
        has_transcript: *answer != Answer::Missing
            && (conversation == Some(true)
                || (conversation != Some(false)
                    && (status == TranscriptReviewStatus::Running || finished.is_some()))),
    }
}

struct AsyncReviewJob {
    job_id: String,
    kind: Option<String>,
}

fn extract_async_bash_job_id(details: Option<&Value>, text: &str) -> Option<String> {
    if let Some(async_obj) = details.and_then(|d| d.get("async")) {
        let kind = async_obj.get("type").and_then(Value::as_str);
        if kind.is_none() || kind == Some("bash") {
            if let Some(id) = async_obj
                .get("jobId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(id.to_owned());
            }
        }
    }
    extract_backgrounded_job_id_from_text(text)
}

fn extract_async_result_jobs(details: Option<&Value>) -> Vec<AsyncReviewJob> {
    details
        .and_then(|d| d.get("jobs"))
        .and_then(Value::as_array)
        .map(|jobs| {
            jobs.iter()
                .filter_map(|job| {
                    let job_id = job.get("jobId").and_then(Value::as_str)?.to_owned();
                    let kind = job.get("type").and_then(Value::as_str).map(str::to_owned);
                    Some(AsyncReviewJob { job_id, kind })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn extract_backgrounded_job_id_from_text(text: &str) -> Option<String> {
    let marker = "[backgrounded as ";
    let pos = text.find(marker)?;
    let rest = &text[pos + marker.len()..];
    let id = rest
        .split(|c: char| c.is_whitespace() || c == ',' || c == ']')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some(id.to_owned())
}

/// Splits an omp `async-result` note into per-bash-job `(job_id, output_body)`
/// sections, ignoring non-bash (`task`) subagent completions and stripping the
/// echoed command headers so command text is never parsed as stdout.
fn parse_async_job_sections(text: &str, details_jobs: &[AsyncReviewJob]) -> Vec<(String, String)> {
    let mut body = text.trim();
    if let Some(rest) = body.strip_prefix("<system-notice>") {
        body = rest;
    }
    if let Some(rest) = body.strip_suffix("</system-notice>") {
        body = rest;
    }
    let body = body.trim_matches(|c| c == '\r' || c == '\n');

    let has_details = !details_jobs.is_empty();
    let bash_job_ids: Vec<&str> = details_jobs
        .iter()
        .filter(|job| job.kind.is_none() || job.kind.as_deref() == Some("bash"))
        .map(|job| job.job_id.as_str())
        .filter(|id| !id.is_empty())
        .collect();
    if has_details && bash_job_ids.is_empty() {
        return Vec::new();
    }

    // Determine single-job vs multi-job batch from the outer envelope FIRST,
    // before scanning stdout body, so a single-job completion whose stdout
    // happens to include a saved `── Job <id>` batch log is never misparsed as
    // a batch.
    let mut lines = body.lines();
    if let Some(first) = lines.next() {
        if let Some(rest) = first.strip_prefix("Background job ") {
            if let Some(id) = rest
                .split(|c: char| c.is_whitespace() || c == '(')
                .find(|part| !part.is_empty())
            {
                if !has_details || bash_job_ids.contains(&id) {
                    let mut rest_lines: Vec<&str> = lines.collect();
                    if rest_lines
                        .first()
                        .is_some_and(|l| l.starts_with("Resume your work using the result below."))
                    {
                        rest_lines.remove(0);
                    }
                    return vec![(id.to_owned(), rest_lines.join("\n"))];
                }
                return Vec::new();
            }
        }
    }

    // Single bash job without a boilerplate header: outer `details.jobs`
    // confirms this is a single-job completion, so do not split stdout on
    // embedded `── Job` markers.
    if details_jobs.len() == 1 && bash_job_ids.len() == 1 {
        return vec![(bash_job_ids[0].to_owned(), body.to_owned())];
    }

    // Multi-job batch format: `── Job <jobId> (...) ──` sections. Any
    // `── Job <id>` header ends the preceding job's section so a saved batch
    // log printed inside a job's stdout cannot attach old receipts beneath an
    // uncorrelated header to the preceding job. When `details_jobs` is present,
    // only listed (and not yet seen) job IDs open a new section.
    let mut sections: Vec<(String, String)> = Vec::new();
    let mut seen_jobs: HashSet<String> = HashSet::new();
    let mut current_job: Option<String> = None;
    let mut current_buf = String::new();
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("── Job ") {
            let id = rest
                .split(|c: char| c.is_whitespace() || c == '(' || c == '─')
                .find(|part| !part.is_empty());
            if let Some(id) = id {
                if let Some(job_id) = current_job.take() {
                    sections.push((job_id, std::mem::take(&mut current_buf)));
                }
                let allowed = !has_details || details_jobs.iter().any(|job| job.job_id == id);
                if allowed && seen_jobs.insert(id.to_owned()) {
                    current_job = Some(id.to_owned());
                }
                continue;
            }
        }
        if current_job.is_some() {
            if !current_buf.is_empty() {
                current_buf.push('\n');
            }
            current_buf.push_str(line);
        }
    }
    if let Some(job_id) = current_job {
        sections.push((job_id, current_buf));
    }
    if has_details {
        sections.retain(|(id, _)| bash_job_ids.contains(&id.as_str()));
    }
    sections
}

impl View<'_> {
    /// The reviews requested on the visible branch (after the newest
    /// `/clear`), oldest first; a run requested twice counts once, where it
    /// was last requested.
    pub(super) fn review_requests(&self) -> Result<Vec<Request>, TranscriptError> {
        let (need_reset, start, mut last_assistant) = {
            let cache = self.index.review_cache.borrow();
            if cache.prefix.matches(self.branch) {
                let start = cache.prefix.scanned_len;
                if start == self.branch.len() {
                    return Ok(cache.requests.clone());
                }
                (false, start, cache.last_assistant)
            } else {
                (true, 0, None)
            }
        };

        // Pre-populate immutable per-record `ReviewResult` (toolCallId + runs +
        // optional background job id) with no RefCell borrow held across disk I/O.
        let mut missing_results = Vec::new();
        {
            let cache = self.index.review_cache.borrow();
            let mut cursor_assistant = last_assistant;
            for &record in &self.branch[start..] {
                match self.index.record(record).kind {
                    Kind::Assistant => cursor_assistant = Some(record),
                    Kind::ReviewResult
                        if cursor_assistant.is_some() && !cache.by_result.contains_key(&record) =>
                    {
                        missing_results.push(record);
                    }
                    _ => {}
                }
            }
        }
        for result_record in missing_results {
            let extracted = self.extract_review_result(result_record)?;
            self.index
                .review_cache
                .borrow_mut()
                .by_result
                .insert(result_record, extracted);
        }

        // Pre-populate immutable per-record `Assistant` bash review calls only
        // for assistants paired with a `ReviewResult` that reported run ids or
        // launched a background bash job.
        let mut missing_assistants = Vec::new();
        {
            let cache = self.index.review_cache.borrow();
            let mut seen_missing = std::collections::HashSet::new();
            let mut cursor_assistant = last_assistant;
            for &record in &self.branch[start..] {
                match self.index.record(record).kind {
                    Kind::Assistant => cursor_assistant = Some(record),
                    Kind::ReviewResult => {
                        if let Some(assistant) = cursor_assistant {
                            let relevant = cache.by_result.get(&record).is_some_and(|res| {
                                !res.runs.is_empty() || res.async_job_id.is_some()
                            });
                            if relevant
                                && !cache.by_assistant.contains_key(&assistant)
                                && seen_missing.insert(assistant)
                            {
                                missing_assistants.push(assistant);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        for assistant_record in missing_assistants {
            let calls = self.extract_assistant_review_calls(assistant_record)?;
            self.index
                .review_cache
                .borrow_mut()
                .by_assistant
                .insert(assistant_record, calls);
        }

        // Fold on the active branch: match each visible `ReviewResult` directly
        // to its preceding active-branch `Assistant` `ToolCall` by `toolCallId`
        // (never consulting session-wide `result_for`, which an off-branch
        // sibling can overwrite), and decode `Kind::AsyncResult` completions
        // lazily ONLY while `pending_async_jobs` is non-empty (so historical
        // review launches that already settled never force decoding of later
        // unrelated async notices).
        let (mut pending_async_jobs, mut requests) = if need_reset {
            last_assistant = None;
            (std::collections::HashMap::new(), Vec::new())
        } else {
            let cache = self.index.review_cache.borrow();
            (cache.pending_async_jobs.clone(), cache.requests.clone())
        };

        for (offset, &record) in self.branch[start..].iter().enumerate() {
            let position = start + offset;
            match self.index.record(record).kind {
                Kind::Assistant => {
                    last_assistant = Some(record);
                }
                Kind::ReviewResult => {
                    let Some(assistant) = last_assistant else {
                        continue;
                    };
                    let matched = {
                        let cache = self.index.review_cache.borrow();
                        cache.by_result.get(&record).and_then(|res| {
                            let call_id = res.tool_call_id.as_deref()?;
                            let (requested_ms, command) =
                                cache.by_assistant.get(&assistant).and_then(|calls| {
                                    calls
                                        .calls
                                        .iter()
                                        .find(|(id, _)| id == call_id)
                                        .map(|(_, cmd)| (calls.requested_ms, cmd.clone()))
                                })?;
                            Some((
                                requested_ms,
                                command,
                                res.runs.clone(),
                                res.async_job_id.clone(),
                            ))
                        })
                    };
                    let Some((requested_ms, command, runs, async_job_id)) = matched else {
                        continue;
                    };

                    if let Some(job_id) = async_job_id {
                        pending_async_jobs.insert(
                            job_id,
                            super::index::PendingAsyncReview {
                                command: command.clone(),
                                requested_ms,
                            },
                        );
                    }

                    for (run_id, parsed_args) in runs.select(&command) {
                        requests.retain(|request| request.run_id != run_id);
                        requests.push(Request {
                            run_id,
                            args: parsed_args,
                            requested_ms,
                            position,
                        });
                    }
                }
                Kind::AsyncResult => {
                    if pending_async_jobs.is_empty() {
                        continue;
                    }
                    let cached_outputs = self
                        .index
                        .review_cache
                        .borrow()
                        .by_async_result
                        .get(&record)
                        .cloned();
                    let outputs = match cached_outputs {
                        Some(outputs) => outputs,
                        None => {
                            let decoded = self.extract_async_review_outputs(record)?;
                            self.index
                                .review_cache
                                .borrow_mut()
                                .by_async_result
                                .insert(record, decoded.clone());
                            decoded
                        }
                    };
                    for output in outputs {
                        let Some(pending) = pending_async_jobs.remove(&output.job_id) else {
                            continue;
                        };
                        for (run_id, parsed_args) in output.runs.select(&pending.command) {
                            requests.retain(|request| request.run_id != run_id);
                            requests.push(Request {
                                run_id,
                                args: parsed_args,
                                requested_ms: pending.requested_ms,
                                position,
                            });
                        }
                    }
                }
                _ => {}
            }
        }

        let mut cache = self.index.review_cache.borrow_mut();
        cache.last_assistant = last_assistant;
        cache.pending_async_jobs = pending_async_jobs;
        cache.requests = requests;
        cache.prefix = super::index::BranchPrefix::of(self.branch);
        Ok(cache.requests.clone())
    }

    fn extract_review_result(
        &self,
        result_record: u32,
    ) -> Result<super::index::CachedReviewResult, TranscriptError> {
        let Some(line) = self.parse::<ResultLine>(result_record)? else {
            return Ok(super::index::CachedReviewResult {
                tool_call_id: None,
                runs: ExtractedRuns::default(),
                async_job_id: None,
            });
        };
        let text = normalize::content_text(&line.message.content);
        let async_job_id = extract_async_bash_job_id(line.message.details.as_ref(), &text);
        Ok(super::index::CachedReviewResult {
            tool_call_id: line.message.tool_call_id,
            runs: extract_requested_runs(&text),
            async_job_id,
        })
    }

    fn extract_async_review_outputs(
        &self,
        async_record: u32,
    ) -> Result<Vec<super::index::CachedAsyncReviewOutput>, TranscriptError> {
        let Some(line) = self.parse::<NoteLine>(async_record)? else {
            return Ok(Vec::new());
        };
        let text = normalize::content_text(&line.content);
        let details_jobs = extract_async_result_jobs(line.details.as_ref());
        Ok(parse_async_job_sections(&text, &details_jobs)
            .into_iter()
            .map(|(job_id, body)| super::index::CachedAsyncReviewOutput {
                job_id,
                runs: extract_requested_runs(&body),
            })
            .collect())
    }

    /// Extract immutable `(tool_call_id, RequestCommand)` pairs for every
    /// shell call in `assistant` whose command invokes `gitmoot review request`.
    fn extract_assistant_review_calls(
        &self,
        assistant: u32,
    ) -> Result<super::index::CachedAssistantReviewCalls, TranscriptError> {
        let Some(line) = self.parse::<AssistantLine>(assistant)? else {
            return Ok(super::index::CachedAssistantReviewCalls {
                requested_ms: 0,
                calls: Vec::new(),
            });
        };
        let requested_ms = normalize::ts_ms(line.message.timestamp, line.timestamp.as_deref());
        let calls = line
            .message
            .content
            .iter()
            .filter_map(|part| {
                if part.kind != "toolCall"
                    || !part
                        .name
                        .as_deref()
                        .is_some_and(super::ci_checks::is_shell_tool)
                {
                    return None;
                }
                let call_id = part.id.as_deref()?;
                let command = part.arguments.as_ref().and_then(|args| {
                    args.get("command")
                        .or_else(|| args.get("CommandLine"))
                        .and_then(Value::as_str)
                })?;
                RequestCommand::parse(command).map(|parsed| (call_id.to_owned(), parsed))
            })
            .collect();
        Ok(super::index::CachedAssistantReviewCalls {
            requested_ms,
            calls,
        })
    }

    /// The reviews requested since the newest `/clear` that a page lists:
    /// the newest turn's whatever their status, earlier ones gitmoot confirms
    /// unfinished, and recent earlier ones whose status is not in hand;
    /// newest first, at most `MAX_REVIEWS`; and the tally of every one listed
    /// by those rules, before that cap.
    pub(super) fn current_reviews(
        &self,
    ) -> Result<(Option<Vec<TranscriptReview>>, Tally), TranscriptError> {
        self.reviews_with(&GITMOOT)
    }

    /// When the conversation's newest record was written (its message's
    /// clock, else its entry's); 0 when it has neither.
    fn newest_ms(&self) -> Result<u64, TranscriptError> {
        let Some(&record) = self.branch.last() else {
            return Ok(0);
        };
        if let Some((cached_rec, ms)) = self.index.review_cache.borrow().last_stamp {
            if cached_rec == record {
                return Ok(ms);
            }
        }
        let ms = self.parse::<StampLine>(record)?.map_or(0, |line| {
            normalize::ts_ms(
                line.message.and_then(|message| message.timestamp),
                line.timestamp.as_deref(),
            )
        });
        self.index.review_cache.borrow_mut().last_stamp = Some((record, ms));
        Ok(ms)
    }

    fn reviews_with(
        &self,
        gitmoot: &Arc<Gitmoot>,
    ) -> Result<(Option<Vec<TranscriptReview>>, Tally), TranscriptError> {
        let requests = self.review_requests()?;
        if requests.is_empty() {
            return Ok((None, Tally::default()));
        }
        let newest_prompt = self
            .branch
            .iter()
            .rposition(|&record| self.index.record(record).kind == Kind::User);
        let any_earlier = requests
            .iter()
            .any(|request| newest_prompt.is_some_and(|prompt| request.position <= prompt));
        let newest_ms = if any_earlier { self.newest_ms()? } else { 0 };
        Ok(select_reviews_with(
            gitmoot,
            requests,
            newest_prompt,
            newest_ms,
        ))
    }
}

pub(super) fn select_reviews_with(
    gitmoot: &Arc<Gitmoot>,
    requests: Vec<Request>,
    newest_prompt: Option<usize>,
    newest_record_ms: u64,
) -> (Option<Vec<TranscriptReview>>, Tally) {
    if requests.is_empty() {
        return (None, Tally::default());
    }
    let in_newest_turn =
        |request: &Request| newest_prompt.is_none_or(|prompt| request.position > prompt);
    let candidates: Vec<Request> = {
        let mut candidates: Vec<Request> = requests.into_iter().rev().collect();
        candidates.sort_by_key(|request| std::cmp::Reverse(request.requested_ms));
        candidates
    };
    // A review from the newest turn is listed whatever its status. One
    // from an earlier turn while gitmoot currently confirms it is not
    // finished; and, while its status is not in hand, only if it was
    // requested within a day of the conversation's newest record (later
    // turns age it even when they request no review). An older one whose
    // status is not in hand is asked about, not shown: it shows once
    // gitmoot confirms it unfinished, and leaves for good once finished.
    let newest_ms =
        newest_record_ms.max(candidates.first().map_or(0, |request| request.requested_ms));
    let recent =
        |request: &Request| newest_ms.saturating_sub(request.requested_ms) < UNHELD_LISTED_FOR_MS;
    let pick = |request: &Request, held: Held| {
        if in_newest_turn(request) {
            return Pick::Show;
        }
        match held {
            Held::Finished => Pick::Skip,
            Held::Current => Pick::Show,
            Held::Unknown if recent(request) => Pick::Show,
            Held::Unknown => Pick::Ask,
        }
    };
    let (listed, mut tally) = gitmoot.select(candidates, pick);
    let reviews: Vec<TranscriptReview> = listed
        .map(|(request, Listed { answer, stale, .. })| {
            note_review(&mut tally, &answer, stale);
            let conversation = gitmoot.conversation(&request.run_id);
            review(
                request,
                &answer,
                stale,
                gitmoot.host.as_deref(),
                conversation,
            )
        })
        .collect();
    ((!reviews.is_empty()).then_some(reviews), tally)
}

/// A page of the conversation of review `run_id`, one the session at `path`
/// requested.
pub(super) fn review_page(
    path: &Path,
    run_id: &str,
    request: &PageRequest,
    limit: usize,
) -> Result<Page, TranscriptError> {
    review_page_with(&GITMOOT, path, run_id, request, limit)
}

/// Shared session-ownership-checked entry point for exporting a review
/// conversation page, used by both `omp` and `agy` transcript readers.
pub(super) fn checked_review_page_with(
    gitmoot: &Arc<Gitmoot>,
    requests: &[Request],
    run_id: &str,
    request: &PageRequest,
    limit: usize,
) -> Result<Page, TranscriptError> {
    if !requests.iter().any(|req| req.run_id == run_id) {
        return Err(TranscriptError::ReviewNotFound);
    }
    export_review_page(gitmoot, run_id, request, limit)
}

fn export_review_page(
    gitmoot: &Arc<Gitmoot>,
    run_id: &str,
    request: &PageRequest,
    limit: usize,
) -> Result<Page, TranscriptError> {
    let answer = gitmoot.answer(run_id);
    if answer == Answer::Missing {
        return Err(TranscriptError::ReviewUnavailable(
            "gitmoot is not installed",
        ));
    }
    let file = gitmoot.session_file(run_id, answer.finished(), answer.updated_ms())?;
    let mut page = with_index(&file, |view| view.page(request, limit, &[]))?;
    // The reviewer's own subagents and questions are not this agent's.
    page.subagents = None;
    page.pending_ask = None;
    Ok(page)
}

fn review_page_with(
    gitmoot: &Arc<Gitmoot>,
    path: &Path,
    run_id: &str,
    request: &PageRequest,
    limit: usize,
) -> Result<Page, TranscriptError> {
    let requests = with_index(path, |view| view.review_requests())?;
    checked_review_page_with(gitmoot, &requests, run_id, request, limit)
}

pub(super) fn review_contains_reply_image(
    path: &Path,
    run_id: &str,
    image: &ReplyImage,
) -> Result<bool, TranscriptError> {
    let requests = with_index(path, |view| view.review_requests())?;
    checked_review_contains_reply_image_with(&GITMOOT, &requests, run_id, image)
}

pub(super) fn checked_review_contains_reply_image_with(
    gitmoot: &Arc<Gitmoot>,
    requests: &[Request],
    run_id: &str,
    image: &ReplyImage,
) -> Result<bool, TranscriptError> {
    if !requests.iter().any(|req| req.run_id == run_id) {
        return Err(TranscriptError::ReviewNotFound);
    }
    let answer = gitmoot.answer(run_id);
    if answer == Answer::Missing {
        return Err(TranscriptError::ReviewUnavailable(
            "gitmoot is not installed",
        ));
    }
    let file = gitmoot.session_file(run_id, answer.finished(), answer.updated_ms())?;
    with_index(&file, |view| view.contains_reply_image(image))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::super::tests::{call, text, Fixture};
    use super::*;

    /// gitmoot answering from a table, counting its calls.
    struct Fake {
        shows: HashMap<String, Value>,
        export: Vec<u8>,
        calls: Arc<AtomicUsize>,
    }

    impl Runner for Fake {
        fn run(&self, args: &[&str], _timeout: Duration) -> io::Result<Vec<u8>> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            match args {
                ["run", "show", id, "--json"] => self
                    .shows
                    .get(*id)
                    .map(|show| show.to_string().into_bytes())
                    .ok_or_else(|| io::Error::other("no such run")),
                ["run", "transcript", _, "--export", "jsonl"] => Ok(self.export.clone()),
                _ => Err(io::Error::other("unexpected call")),
            }
        }
    }

    struct Missing;

    impl Runner for Missing {
        fn run(&self, _args: &[&str], _timeout: Duration) -> io::Result<Vec<u8>> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_helper_holding_gitmoots_output_open_does_not_hold_the_answer() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir =
            std::env::temp_dir().join(format!("herdr-gitmoot-cli-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("gitmoot");
        // Exits at once, leaving a helper with its stdout still open.
        std::fs::write(&script, "#!/bin/sh\necho answer\nsleep 30 &\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let started = Instant::now();
        let out = Cli(script).run(&["run", "show"], Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(out.unwrap(), b"answer\n");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    fn show(state: &str, payload: Value) -> Value {
        json!({"run": {
            "ID": "x", "Type": "review", "State": state, "Payload": payload.to_string(),
            "Model": "m-1", "Reviewer": "rev", "CreatedAt": "2026-10-23 10:00:00",
            "UpdatedAt": "2026-10-23 10:05:00",
        }})
    }

    fn gitmoot(runner: Box<dyn Runner>, tag: &str) -> Arc<Gitmoot> {
        let dir =
            std::env::temp_dir().join(format!("herdr-gitmoot-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Arc::new(Gitmoot::new(runner, dir, Some("host-1".to_owned()), false))
    }

    fn fake(shows: &[(&str, Value)], export: &str) -> (Box<dyn Runner>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let runner = Fake {
            shows: shows
                .iter()
                .map(|(id, show)| ((*id).to_owned(), show.clone()))
                .collect(),
            export: export.as_bytes().to_vec(),
            calls: Arc::clone(&calls),
        };
        (Box::new(runner), calls)
    }

    /// An agent's `bash` call running `command`, answered with `output`.
    fn bash(session: &mut Fixture, call_id: &str, command: &str, output: &str) {
        session.assistant(
            vec![call(call_id, "bash", None, json!({"command": command}))],
            "toolUse",
        );
        let ms = session.ms(99);
        bash_result(session, call_id, output, ms);
    }

    /// The `bash` result of call `call_id`, stamped `ms`.
    fn bash_result(session: &mut Fixture, call_id: &str, output: &str, ms: u64) {
        session.push(json!({"type": "message", "message": {
            "role": "toolResult", "toolCallId": call_id, "toolName": "bash", "isError": false,
            "content": [text(output)], "timestamp": ms,
        }}));
    }

    const REQUEST_COMMAND_LINE: &str =
        "cd /w && gitmoot review request --repo o/r --pr 7 --head-sha $H --reviewer x";

    fn request_output(run: &str) -> String {
        format!("requested\nrun: {run} (queued)\nwatch: gitmoot run watch {run}\n")
    }

    fn request(session: &mut Fixture, call_id: &str, run: &str) {
        bash(session, call_id, REQUEST_COMMAND_LINE, &request_output(run));
    }

    /// `request`, its call made at `ms` (a request's time is its call's).
    fn request_at(session: &mut Fixture, call_id: &str, run: &str, ms: u64) {
        let command = json!({"command": REQUEST_COMMAND_LINE});
        session.assistant_at(vec![call(call_id, "bash", None, command)], "toolUse", ms);
        bash_result(session, call_id, &request_output(run), ms + 1000);
    }

    #[test]
    fn an_old_unanswered_review_from_an_earlier_turn_is_not_listed() {
        let mut session = Fixture::new("review-age");
        let hour = 60 * 60 * 1000;
        let t0 = session.ms(99);
        session.user("one");
        request_at(&mut session, "c1", "run-old", t0);
        request_at(&mut session, "c2", "run-recent", t0 + 23 * hour);
        session.user("two");
        request_at(&mut session, "c3", "run-new", t0 + 25 * hour);
        // gitmoot answers none of them: none is known to be finished.
        let (runner, _) = fake(&[], "");
        let gitmoot = gitmoot(runner, "age");
        let listed = reviews(&session, &gitmoot);
        // The newest turn's review and one from a day before it are listed;
        // one from more than a day before is not shown as pending for good.
        assert_eq!(ids(&listed), vec!["run-new", "run-recent"]);
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }

    /// A user's turn stamped `ms`.
    fn user_at(session: &mut Fixture, text: &str, ms: u64) {
        session.push(json!({"type": "message", "message": {
            "role": "user", "content": [{"type": "text", "text": text}],
            "attribution": "user", "timestamp": ms,
        }}));
    }

    #[test]
    fn later_turns_age_an_unanswered_review_without_another_request() {
        let mut session = Fixture::new("review-age-turns");
        let hour = 60 * 60 * 1000;
        let t0 = session.ms(99);
        session.user("friday");
        request_at(&mut session, "c1", "run-friday", t0);
        // Monday's turn requests no review.
        user_at(&mut session, "monday", t0 + 72 * hour);
        let (runner, _) = fake(&[], "");
        let gitmoot = gitmoot(runner, "age-turns");
        assert_eq!(ids(&reviews(&session, &gitmoot)), Vec::<&str>::new());
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }

    #[test]
    fn a_review_gitmoot_confirms_unfinished_stays_listed_however_old() {
        let mut session = Fixture::new("review-age-blocked");
        let hour = 60 * 60 * 1000;
        let t0 = session.ms(99);
        session.user("friday");
        request_at(&mut session, "c1", "run-blocked", t0);
        let blocked = show("blocked", json!({}));
        let (runner, _) = fake(&[("run-blocked", blocked)], "");
        let gitmoot = gitmoot(runner, "age-blocked");
        // Listed and answered while it is recent: blocked, not finished.
        assert_eq!(ids(&reviews(&session, &gitmoot)), vec!["run-blocked"]);
        // Monday another review is requested; gitmoot still says blocked.
        session.user("monday");
        request_at(&mut session, "c2", "run-monday", t0 + 72 * hour);
        assert_eq!(
            ids(&reviews(&session, &gitmoot)),
            vec!["run-monday", "run-blocked"]
        );
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }

    /// Ages what the cache holds of run `id` past `STALE_ANSWER`, as a page
    /// reopened minutes later finds it.
    fn age_answer(gitmoot: &Arc<Gitmoot>, id: &str) {
        let past = Instant::now()
            .checked_sub(STALE_ANSWER + Duration::from_secs(1))
            .unwrap();
        let mut runs = lock(&gitmoot.runs);
        let slot = runs.slots.get_mut(id).unwrap();
        slot.observed = Some(past);
        slot.attempted = Some(past);
    }

    #[test]
    fn an_old_blocked_review_is_asked_again_and_shown_once_its_answer_goes_stale() {
        let mut session = Fixture::new("review-age-stale");
        let hour = 60 * 60 * 1000;
        let t0 = session.ms(99);
        session.user("friday");
        request_at(&mut session, "c1", "run-blocked", t0);
        let blocked = show("blocked", json!({}));
        let (runner, _) = fake(&[("run-blocked", blocked)], "");
        let gitmoot = gitmoot(runner, "age-stale");
        assert_eq!(ids(&reviews(&session, &gitmoot)), vec!["run-blocked"]);
        // Monday's turn requests no review; the page is reopened later.
        user_at(&mut session, "monday", t0 + 72 * hour);
        age_answer(&gitmoot, "run-blocked");
        assert_eq!(ids(&reviews(&session, &gitmoot)), vec!["run-blocked"]);
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }

    #[test]
    fn a_cold_cache_asks_about_an_old_review_and_shows_it_while_blocked() {
        let mut session = Fixture::new("review-age-cold");
        let hour = 60 * 60 * 1000;
        let t0 = session.ms(99);
        session.user("friday");
        request_at(&mut session, "c1", "run-blocked", t0);
        user_at(&mut session, "monday", t0 + 72 * hour);
        let blocked = show("blocked", json!({}));
        let (runner, _) = fake(&[("run-blocked", blocked)], "");
        let gitmoot = gitmoot(runner, "age-cold");
        assert_eq!(ids(&reviews(&session, &gitmoot)), vec!["run-blocked"]);
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }

    #[test]
    fn old_finished_history_past_the_cache_is_asked_about_once_and_never_shown() {
        let mut session = Fixture::new("review-age-history");
        let hour = 60 * 60 * 1000;
        let t0 = session.ms(99);
        session.user("friday");
        let total = CACHED_RUNS + 20;
        let runs: Vec<String> = (0..total).map(|n| format!("run-{n:03}")).collect();
        for (n, run) in runs.iter().enumerate() {
            request_at(&mut session, &format!("c{n}"), run, t0 + n as u64);
        }
        user_at(&mut session, "monday", t0 + 72 * hour);
        let succeeded = show("succeeded", json!({}));
        let shows: Vec<(&str, Value)> = runs
            .iter()
            .map(|run| (run.as_str(), succeeded.clone()))
            .collect();
        let (runner, calls) = fake(&shows, "");
        let gitmoot = gitmoot(runner, "age-history");
        // Each page asks about a bounded batch and shows none of it.
        for _ in 0..total / ASKED_BEHIND + 2 {
            assert_eq!(ids(&reviews(&session, &gitmoot)), Vec::<&str>::new());
        }
        assert_eq!(calls.load(Ordering::Relaxed), total);
        // The cache let most answers go; none is asked about again.
        assert_eq!(ids(&reviews(&session, &gitmoot)), Vec::<&str>::new());
        assert_eq!(calls.load(Ordering::Relaxed), total);
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }

    #[test]
    fn history_lookups_cooling_down_leave_room_for_older_ones() {
        let mut session = Fixture::new("review-age-cooling");
        let hour = 60 * 60 * 1000;
        let t0 = session.ms(99);
        session.user("friday");
        request_at(&mut session, "c0", "run-blocked", t0);
        for n in 0..ASKED_BEHIND {
            let run = format!("run-gone-{n}");
            request_at(
                &mut session,
                &format!("c{}", n + 1),
                &run,
                t0 + 1 + n as u64,
            );
        }
        user_at(&mut session, "monday", t0 + 72 * hour);
        let blocked = show("blocked", json!({}));
        let (runner, _) = fake(&[("run-blocked", blocked)], "");
        let gitmoot = gitmoot(runner, "age-cooling");
        // Newer history gitmoot cannot answer takes the first batch; while it
        // cools down, the review behind it is asked about, and then shows.
        assert_eq!(ids(&reviews(&session, &gitmoot)), Vec::<&str>::new());
        assert_eq!(ids(&reviews(&session, &gitmoot)), vec!["run-blocked"]);
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }

    #[test]
    fn a_shown_review_is_asked_about_while_history_holds_its_share() {
        let running = show("running", json!({}));
        let (runner, _) = fake(&[("seen", running.clone()), ("history", running)], "");
        let gitmoot = gitmoot(runner, "history-share");
        gitmoot.list(&[request_for("history")], |_, _| Pick::Ask, false);
        gitmoot.list(&[request_for("seen")], |_, _| Pick::Show, false);
        // Other history lookups hold every worker history may take.
        lock(&gitmoot.runs).history_fetching = HISTORY_FETCHES;
        gitmoot.drain(false);
        {
            let runs = lock(&gitmoot.runs);
            assert!(matches!(runs.slots["seen"].answer, Answer::Run(_)));
            assert!(matches!(runs.slots["history"].answer, Answer::Pending));
        }
        // Once they end, the history lookup is next.
        lock(&gitmoot.runs).history_fetching = 0;
        gitmoot.drain(false);
        assert!(matches!(
            lock(&gitmoot.runs).slots["history"].answer,
            Answer::Run(_)
        ));
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }

    /// Answers every `run show` with a running review, in the order asked.
    struct Asked(Arc<Mutex<Vec<String>>>);

    impl Runner for Asked {
        fn run(&self, args: &[&str], _timeout: Duration) -> io::Result<Vec<u8>> {
            let ["run", "show", id, "--json"] = args else {
                return Err(io::Error::other("unexpected call"));
            };
            lock(&self.0).push((*id).to_owned());
            Ok(show("running", json!({})).to_string().into_bytes())
        }
    }

    #[test]
    fn waiting_history_is_asked_before_first_lookups_of_shown_runs() {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let gitmoot = gitmoot(Box::new(Asked(Arc::clone(&asked))), "history-turn");
        let seen = [request_for("seen-1"), request_for("seen-2")];
        gitmoot.list(&seen, |_, _| Pick::Show, false);
        gitmoot.list(&[request_for("history")], |_, _| Pick::Ask, false);
        gitmoot.drain(false);
        assert_eq!(lock(&asked).first().map(String::as_str), Some("history"));
        assert_eq!(lock(&asked).len(), 3);
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }

    fn reviews(session: &Fixture, gitmoot: &Arc<Gitmoot>) -> Vec<TranscriptReview> {
        with_index(&session.path, |view| view.reviews_with(gitmoot))
            .unwrap()
            .0
            .unwrap_or_default()
    }

    fn ids(reviews: &[TranscriptReview]) -> Vec<&str> {
        reviews
            .iter()
            .map(|review| review.run_id.as_str())
            .collect()
    }

    #[test]
    fn statuses_map_from_gitmoot_states() {
        use TranscriptReviewStatus as S;
        let cases = [
            ("queued", None, S::Queued, false),
            ("dispatched", None, S::Queued, false),
            ("pending", None, S::Queued, false),
            ("running", None, S::Running, false),
            ("succeeded", Some("approved"), S::Approved, true),
            (
                "succeeded",
                Some("changes_requested"),
                S::ChangesRequested,
                true,
            ),
            ("succeeded", Some("blocked"), S::Blocked, true),
            ("succeeded", Some("shrug"), S::Unknown, true),
            ("failed", None, S::Failed, true),
            ("killed", None, S::Failed, true),
            ("errored", None, S::Failed, true),
            ("cancelled", None, S::Cancelled, true),
            ("superseded", None, S::Cancelled, true),
            ("blocked", Some("blocked"), S::Blocked, false),
            ("blocked", None, S::Blocked, false),
            ("paused", None, S::Unknown, false),
        ];
        for (state, decision, status, finished) in cases {
            assert_eq!(run_status(state, decision), (status, finished), "{state}");
        }
    }

    #[test]
    fn run_show_reads_the_payload_and_verdict() {
        let out = show(
            "succeeded",
            json!({"repo": "o/r", "pull_request": 7, "head_sha": "abc", "exec_backend": "remote",
                "exec_template": "tpl", "result": {"decision": "approved", "summary": "fine",
                "findings": [{}, {}]}}),
        );
        let info = parse_run_show(out.to_string().as_bytes()).unwrap();
        assert_eq!(info.status, TranscriptReviewStatus::Approved);
        assert!(info.finished);
        assert_eq!(info.location, TranscriptReviewLocation::Remote);
        assert_eq!(info.sandbox.as_deref(), Some("tpl"));
        assert_eq!(info.findings, Some(2));
        assert_eq!(info.summary.as_deref(), Some("fine"));
        assert_eq!(info.updated_ms, Some(1_792_749_900_000));
        let local = parse_run_show(
            show("running", json!({"exec_backend": null}))
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(local.location, TranscriptReviewLocation::Local);
    }

    #[test]
    fn request_args_skip_shell_expansions() {
        assert_eq!(
            RequestArgs::parse("gitmoot review request --repo=\"o/r\" --pr 12 --head-sha $S"),
            RequestArgs {
                repo: Some("o/r".to_owned()),
                pull_request: Some(12),
                head_sha: None,
            }
        );
        assert_eq!(
            RequestArgs::parse("gitmoot review request --head-sha 0aF && echo --pr 9"),
            RequestArgs {
                head_sha: Some("0aF".to_owned()),
                ..RequestArgs::default()
            }
        );
    }

    #[test]
    fn a_request_is_listed_from_its_run_line() {
        let mut session = Fixture::new("review-request");
        session.user("review it");
        request(&mut session, "c1", "run-a");
        // No run line, or not a review request: not a review.
        bash(
            &mut session,
            "c2",
            "gitmoot review request --pr 1",
            "error: no repo",
        );
        bash(&mut session, "c3", "echo hi", "run: run-b (queued)");
        let (runner, _) = fake(&[], "");
        let listed = reviews(&session, &gitmoot(runner, "listed"));
        assert_eq!(ids(&listed), vec!["run-a"]);
        let review = &listed[0];
        assert_eq!(review.status, TranscriptReviewStatus::Unknown);
        assert_eq!(review.location, TranscriptReviewLocation::Unknown);
        assert_eq!(review.repo.as_deref(), Some("o/r"));
        assert_eq!(review.pull_request, Some(7));
        assert_eq!(review.head_sha, None);
        assert_eq!(review.requested_ms, session.ms(2));
        assert!(!review.has_transcript);
    }

    #[test]
    fn a_clear_forgets_earlier_requests() {
        let mut session = Fixture::new("review-clear");
        session.user("review it");
        request(&mut session, "c1", "run-a");
        session.push(json!({"type": "reset_boundary"}));
        session.user("again");
        let (runner, _) = fake(&[], "");
        assert!(reviews(&session, &gitmoot(runner, "clear")).is_empty());
    }

    /// gitmoot answering every `run show` with `show` once `open` is set,
    /// noting the runs asked about and the most asked at once, and each
    /// export with nothing.
    struct Gated {
        show: Value,
        open: Arc<(Mutex<bool>, Condvar)>,
        asked: Arc<Mutex<Vec<String>>>,
        in_flight: AtomicUsize,
        peak: Arc<AtomicUsize>,
    }

    impl Runner for Gated {
        fn run(&self, args: &[&str], _timeout: Duration) -> io::Result<Vec<u8>> {
            let ["run", "show", id, ..] = args else {
                return Ok(Vec::new());
            };
            lock(&self.asked).push((*id).to_owned());
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            let (open, opened) = &*self.open;
            let mut guard = lock(open);
            while !*guard {
                guard = opened
                    .wait(guard)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
            drop(guard);
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            Ok(self.show.to_string().into_bytes())
        }
    }

    /// A background gitmoot behind a gate.
    struct Gate {
        gitmoot: Arc<Gitmoot>,
        open: Arc<(Mutex<bool>, Condvar)>,
        asked: Arc<Mutex<Vec<String>>>,
        peak: Arc<AtomicUsize>,
    }

    impl Gate {
        fn new(tag: &str, show: Value) -> Self {
            let open = Arc::new((Mutex::new(false), Condvar::new()));
            let asked = Arc::new(Mutex::new(Vec::new()));
            let peak = Arc::new(AtomicUsize::new(0));
            let runner = Gated {
                show,
                open: Arc::clone(&open),
                asked: Arc::clone(&asked),
                in_flight: AtomicUsize::new(0),
                peak: Arc::clone(&peak),
            };
            let dir = std::env::temp_dir()
                .join(format!("herdr-gitmoot-test-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let gitmoot = Arc::new(Gitmoot::new(Box::new(runner), dir, None, true));
            Self {
                gitmoot,
                open,
                asked,
                peak,
            }
        }

        /// Opens the gate and waits until every worker has finished.
        fn release(&self) {
            *lock(&self.open.0) = true;
            self.open.1.notify_all();
            let deadline = Instant::now() + Duration::from_secs(10);
            while lock(&self.gitmoot.runs).workers > 0 {
                assert!(Instant::now() < deadline, "gitmoot was never answered");
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        /// The runs gitmoot was asked about, sorted.
        fn asked(&self) -> Vec<String> {
            let mut asked = lock(&self.asked).clone();
            asked.sort();
            asked
        }
    }

    fn sorted(mut ids: Vec<String>) -> Vec<String> {
        ids.sort();
        ids
    }

    #[test]
    fn one_read_gets_every_listed_review_answered() {
        let mut session = Fixture::new("review-queue");
        session.user("review them");
        for n in 0..MAX_REVIEWS {
            request(&mut session, &format!("c{n}"), &format!("run-{n}"));
        }
        let gate = Gate::new(
            "queue",
            show("succeeded", json!({"result": {"decision": "approved"}})),
        );
        // One read while gitmoot is slow asks about more runs than run at
        // once; nobody reads the session again until gitmoot has answered.
        reviews(&session, &gate.gitmoot);
        gate.release();
        let statuses: Vec<_> = reviews(&session, &gate.gitmoot)
            .into_iter()
            .map(|review| review.status)
            .collect();
        assert_eq!(
            statuses,
            vec![TranscriptReviewStatus::Approved; MAX_REVIEWS],
            "every listed review is answered"
        );
    }

    #[test]
    fn a_read_asks_gitmoot_about_every_review_it_counts() {
        let mut session = Fixture::new("review-history");
        session.user("review them all");
        for n in 0..40 {
            request(&mut session, &format!("c{n}"), &format!("run-{n}"));
        }
        let gate = Gate::new("history", show("running", json!({})));
        let listed = reviews(&session, &gate.gitmoot).len();
        gate.release();
        assert_eq!(listed, MAX_REVIEWS);
        assert_eq!(
            gate.asked(),
            sorted((0..40).map(|n| format!("run-{n}")).collect()),
            "reviews beyond the listed ones are asked about too, to count them"
        );
    }

    #[test]
    fn every_conversation_gets_its_listed_reviews_answered_four_at_a_time() {
        let sessions: Vec<Fixture> = (0..8)
            .map(|s| {
                let mut session = Fixture::new(&format!("review-line-{s}"));
                session.user("review them");
                for n in 0..MAX_REVIEWS {
                    request(&mut session, &format!("c{n}"), &format!("run-{s}-{n}"));
                }
                session
            })
            .collect();
        let gate = Gate::new("line", show("running", json!({})));
        // One read each while gitmoot is slow; nobody reads again.
        let mut listed = Vec::new();
        for session in &sessions {
            listed.extend(
                reviews(session, &gate.gitmoot)
                    .into_iter()
                    .map(|review| review.run_id),
            );
        }
        gate.release();
        assert_eq!(
            gate.asked(),
            sorted(listed),
            "every listed review is asked about"
        );
        assert!(gate.peak.load(Ordering::SeqCst) <= MAX_FETCHES);
    }

    #[test]
    fn a_review_that_finished_earlier_gives_its_place_to_the_next() {
        let mut session = Fixture::new("review-refill");
        session.user("one");
        request(&mut session, "c-old", "run-old");
        for n in 0..MAX_REVIEWS {
            request(&mut session, &format!("c{n}"), &format!("run-{n}"));
        }
        session.user("two");
        let done = show("succeeded", json!({"result": {"decision": "approved"}}));
        let mut shows: Vec<(String, Value)> = (0..MAX_REVIEWS)
            .map(|n| (format!("run-{n}"), done.clone()))
            .collect();
        shows.push(("run-old".to_owned(), show("running", json!({}))));
        let shows: Vec<(&str, Value)> = shows
            .iter()
            .map(|(id, show)| (id.as_str(), show.clone()))
            .collect();
        let (runner, _) = fake(&shows, "");
        // The ten newer reviews finish (in an earlier turn) while the page
        // reads: the older, still running one takes their place.
        let listed = reviews(&session, &gitmoot(runner, "refill"));
        assert_eq!(ids(&listed), vec!["run-old"]);
    }

    /// A run's answer from `gitmoot run show` with `state` and `extra`.
    fn info(state: &str, extra: Value) -> RunInfo {
        parse_run_show(show(state, extra).to_string().as_bytes()).unwrap()
    }

    fn request_for(run: &str) -> Request {
        Request {
            run_id: run.to_owned(),
            args: RequestArgs::default(),
            requested_ms: 0,
            position: 0,
        }
    }

    /// The review the page shows for `slot` at `now`, with what exports
    /// showed of its conversation.
    fn shown_with(slot: &RunSlot, now: Instant, conversation: Option<bool>) -> TranscriptReview {
        review(
            request_for("run"),
            &slot.answer,
            slot.stale(now),
            None,
            conversation,
        )
    }

    /// The review the page shows for `slot` at `now`, no export seen yet.
    fn shown(slot: &RunSlot, now: Instant) -> TranscriptReview {
        shown_with(slot, now, None)
    }

    #[test]
    fn an_old_unfinished_answer_shows_unknown_and_keeps_the_run() {
        let now = Instant::now();
        let mut slot = RunSlot::new(now);
        let running = info("running", json!({"repo": "o/r", "pull_request": 7}));
        slot.settle(Some(Answer::Run(running)), now);
        assert_eq!(shown(&slot, now).status, TranscriptReviewStatus::Running);
        assert!(shown(&slot, now).has_transcript, "running now: offered");
        // A review the pages stopped listing: its running answer is a
        // minute old and may no longer hold. What gitmoot said about the run
        // itself stays.
        let later = now + STALE_ANSWER;
        let stale = shown(&slot, later);
        assert_eq!(stale.status, TranscriptReviewStatus::Unknown);
        assert_eq!(stale.repo.as_deref(), Some("o/r"));
        assert_eq!(stale.pull_request, Some(7));
        // Not current evidence of a conversation; an export is.
        assert!(!stale.has_transcript);
        assert!(shown_with(&slot, later, Some(true)).has_transcript);
        assert!(!slot.due(later), "not listed lately: not asked again");
        // A final answer stays.
        let approved = info("succeeded", json!({"result": {"decision": "approved"}}));
        slot.settle(Some(Answer::Run(approved)), now);
        assert_eq!(shown(&slot, later).status, TranscriptReviewStatus::Approved);
    }

    #[test]
    fn only_evidence_of_a_conversation_offers_one() {
        let now = Instant::now();
        let later = now + STALE_ANSWER;
        for state in ["queued", "blocked", "paused"] {
            let mut slot = RunSlot::new(now);
            slot.settle(Some(Answer::Run(info(state, json!({})))), now);
            // Queued, blocked by preflight, or a state herdr doesn't know:
            // nothing shows the reviewer started, current or not.
            assert!(!shown(&slot, now).has_transcript, "{state}");
            assert!(!shown(&slot, later).has_transcript, "{state} stale");
            // An export that showed its conversation does, whatever the
            // last status says.
            assert!(
                shown_with(&slot, later, Some(true)).has_transcript,
                "{state} exported"
            );
        }
        // Without gitmoot there is nothing to open.
        let mut slot = RunSlot::new(now);
        slot.settle(Some(Answer::Missing), now);
        assert!(!shown_with(&slot, now, Some(true)).has_transcript);
    }

    #[test]
    fn reviews_counted_past_the_cap_are_wanted_but_not_shown() {
        let (runner, _) = fake(&[], "");
        let gitmoot = gitmoot(runner, "count-only");
        let candidates: Vec<Request> = (0..=MAX_REVIEWS)
            .map(|n| request_for(&format!("run-{n:03}")))
            .collect();
        let now = Instant::now();
        gitmoot.list(&candidates, |_, _| Pick::Show, true);
        let runs = lock(&gitmoot.runs);
        let first = runs.slots.get("run-000").expect("listed");
        assert!(first.visible(now), "a shown card is visible");
        let beyond = runs
            .slots
            .get(&format!("run-{MAX_REVIEWS:03}"))
            .expect("counted");
        assert!(beyond.due(now), "a counted review is still asked about");
        assert!(!beyond.visible(now), "but it takes no visible priority");
    }

    #[test]
    fn the_cache_returns_to_its_bound_once_first_asks_settle() {
        let (runner, _) = fake(&[], "");
        let gitmoot = gitmoot(runner, "bound");
        let candidates: Vec<Request> = (0..CACHED_RUNS + 44)
            .map(|n| request_for(&format!("run-{n:03}")))
            .collect();
        // Pages listed more runs than the cache holds; none asked yet.
        for page in candidates.chunks(MAX_REVIEWS) {
            gitmoot.list(page, |_, _| Pick::Show, false);
        }
        assert_eq!(lock(&gitmoot.runs).slots.len(), CACHED_RUNS + 44);
        // Asked, but unfinished and still followed: a count tallies them.
        gitmoot.drain(false);
        assert_eq!(lock(&gitmoot.runs).slots.len(), CACHED_RUNS + 44);
        // Once nobody follows them, the bound holds again.
        {
            let long_ago = Instant::now()
                .checked_sub(WANTED_FOR)
                .expect("clock past WANTED_FOR");
            for slot in lock(&gitmoot.runs).slots.values_mut() {
                slot.wanted = long_ago;
            }
        }
        gitmoot.list(&[], |_, _| Pick::Show, false);
        assert_eq!(lock(&gitmoot.runs).slots.len(), CACHED_RUNS);
    }

    #[test]
    fn every_running_review_counts_past_the_cache_bound() {
        let (runner, _) = fake(&[], "");
        let gitmoot = gitmoot(runner, "count-past-bound");
        let now = Instant::now();
        let running = info("running", json!({}));
        let candidates: Vec<Request> = (0..=CACHED_RUNS)
            .map(|n| request_for(&format!("run-{n:03}")))
            .collect();
        {
            let mut runs = lock(&gitmoot.runs);
            for request in &candidates {
                let mut slot = RunSlot::new(now);
                slot.settle(Some(Answer::Run(running.clone())), now);
                runs.slots.insert(request.run_id.clone(), slot);
            }
        }
        let count = || {
            let (listed, mut tally) = gitmoot.list(&candidates, |_, _| Pick::Show, true);
            for listed in &listed {
                note_review(&mut tally, &listed.answer, listed.stale);
            }
            tally.running
        };
        count();
        assert_eq!(count(), CACHED_RUNS as u32 + 1);
    }

    #[test]
    fn a_finished_review_stays_readable_past_a_cache_full_of_followed_running_reviews() {
        let approved = show("succeeded", json!({"result": {"decision": "approved"}}));
        let (runner, _) = fake(&[("new", approved)], "");
        let gitmoot = gitmoot(runner, "followed-full");
        let now = Instant::now();
        let running = info("running", json!({}));
        let mut candidates = vec![request_for("new")];
        {
            let mut runs = lock(&gitmoot.runs);
            for n in 0..CACHED_RUNS {
                let id = format!("run-{n:03}");
                let mut slot = RunSlot::new(now);
                slot.settle(Some(Answer::Run(running.clone())), now);
                runs.slots.insert(id.clone(), slot);
                candidates.push(request_for(&id));
            }
        }
        let answer = || {
            let (listed, _) = gitmoot.list(&candidates, |_, _| Pick::Show, true);
            listed
                .into_iter()
                .find(|listed| listed.index == 0)
                .map(|listed| listed.answer)
        };
        answer();
        gitmoot.drain(false);
        // Every later read finds gitmoot's answer about the new run: the
        // followed running reviews do not crowd it out of the cache.
        for _ in 0..3 {
            match answer() {
                Some(Answer::Run(info)) => {
                    assert_eq!(info.status, TranscriptReviewStatus::Approved);
                }
                other => panic!("expected the approved answer, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_stale_queued_review_offers_no_conversation() {
        let now = Instant::now();
        let mut slot = RunSlot::new(now);
        slot.settle(Some(Answer::Run(info("queued", json!({})))), now);
        let later = now + STALE_ANSWER;
        // Its status no longer holds, but nothing says it ever started.
        let stale = shown(&slot, later);
        assert_eq!(stale.status, TranscriptReviewStatus::Unknown);
        assert!(!stale.has_transcript);
        // Nor does a failed ask.
        slot.settle(None, later);
        assert!(!shown(&slot, later).has_transcript);
    }

    #[test]
    fn a_failed_ask_does_not_make_an_old_answer_current() {
        let now = Instant::now();
        let mut slot = RunSlot::new(now);
        slot.settle(Some(Answer::Run(info("running", json!({})))), now);
        let later = now + STALE_ANSWER;
        // gitmoot timed out or failed: no new evidence.
        slot.settle(None, later);
        assert_eq!(shown(&slot, later).status, TranscriptReviewStatus::Unknown);
        // The failed ask still counts for when to ask again.
        slot.wanted = later;
        assert!(!slot.due(later));
        assert!(slot.due(later + STATUS_REFRESH));
    }

    #[test]
    fn a_listed_run_is_asked_once_however_long_the_workers_take() {
        let now = Instant::now();
        let slot = RunSlot::new(now);
        assert!(slot.due(now + WANTED_FOR * 2), "never asked: still due");
    }

    #[test]
    fn a_new_run_outlives_a_full_cache_of_history() {
        let (runner, _) = fake(&[], "");
        let gitmoot = gitmoot(runner, "full-cache");
        let now = Instant::now();
        let approved = info("succeeded", json!({"result": {"decision": "approved"}}));
        let mut candidates = vec![request_for("new")];
        {
            let mut runs = lock(&gitmoot.runs);
            for n in 0..CACHED_RUNS {
                let id = format!("old-{n:03}");
                let mut slot = RunSlot::new(now);
                slot.settle(Some(Answer::Run(approved.clone())), now);
                runs.slots.insert(id.clone(), slot);
                candidates.push(request_for(&id));
            }
        }
        // Every finished run from earlier turns is consulted and left out;
        // the new one is listed, and kept until it has been asked about.
        // (It takes none of the bound while it waits for its first ask.)
        let pick = |_: &Request, held: Held| {
            if held == Held::Finished {
                Pick::Skip
            } else {
                Pick::Show
            }
        };
        gitmoot.list(&candidates, pick, false);
        let (listed, _) = gitmoot.list(&candidates, pick, true);
        assert_eq!(listed.first().map(|listed| listed.index), Some(0));
        let runs = lock(&gitmoot.runs);
        assert!(runs.slots.get("new").is_some_and(|slot| slot.due(now)));
        assert_eq!(runs.slots.len(), CACHED_RUNS + 1);
    }

    #[test]
    fn finished_reviews_leave_the_list_after_their_turn() {
        let mut session = Fixture::new("review-policy");
        session.user("one");
        request(&mut session, "c1", "old-done");
        request(&mut session, "c2", "old-running");
        session.user("two");
        request(&mut session, "c3", "new-done");
        let local = json!({"repo": "o/r", "pull_request": 7, "head_sha": "abc",
            "result": {"decision": "changes_requested", "summary": "fix it", "findings": 3}});
        let (runner, calls) = fake(
            &[
                ("old-done", show("succeeded", local.clone())),
                (
                    "old-running",
                    show(
                        "running",
                        json!({"exec_backend": "remote", "exec_template": "tpl"}),
                    ),
                ),
                ("new-done", show("succeeded", local)),
            ],
            &message("verdict"),
        );
        let gitmoot = gitmoot(runner, "policy");
        let listed = reviews(&session, &gitmoot);
        assert_eq!(ids(&listed), vec!["new-done", "old-running"]);
        let done = &listed[0];
        assert_eq!(done.status, TranscriptReviewStatus::ChangesRequested);
        assert_eq!(done.location, TranscriptReviewLocation::Local);
        assert_eq!(done.machine.as_deref(), Some("host-1"));
        assert_eq!(done.head_sha.as_deref(), Some("abc"));
        assert_eq!(done.findings, Some(3));
        assert_eq!(done.finished_ms, Some(1_792_749_900_000));
        assert_eq!(done.summary.as_deref(), Some("fix it"));
        assert!(done.has_transcript);
        let running = &listed[1];
        assert_eq!(running.status, TranscriptReviewStatus::Running);
        assert_eq!(running.sandbox.as_deref(), Some("tpl"));
        assert_eq!(running.machine, None);
        assert_eq!(running.finished_ms, None);
        // A finished run is not asked again; a running one is not asked
        // before its answer is due.
        let asked = calls.load(Ordering::Relaxed);
        reviews(&session, &gitmoot);
        assert_eq!(calls.load(Ordering::Relaxed), asked);
    }

    #[test]
    fn every_running_review_counts_though_the_page_lists_at_most_max_reviews() {
        let mut session = Fixture::new("review-cap-tally");
        session.user("review them all");
        let runs: Vec<String> = (0..MAX_REVIEWS + 3)
            .map(|n| format!("run-{n:02}"))
            .collect();
        for (n, run) in runs.iter().enumerate() {
            request(&mut session, &format!("c{n}"), run);
        }
        let running = show("running", json!({"exec_backend": "local"}));
        let shows: Vec<(&str, Value)> = runs
            .iter()
            .map(|run| (run.as_str(), running.clone()))
            .collect();
        let (runner, _) = fake(&shows, &message("verdict"));
        let gitmoot = gitmoot(runner, "cap-tally");
        let (listed, tally) =
            with_index(&session.path, |view| view.reviews_with(&gitmoot)).unwrap();
        assert_eq!(listed.map_or(0, |listed| listed.len()), MAX_REVIEWS);
        assert_eq!(tally.running, u32::try_from(runs.len()).unwrap());
        assert_eq!(tally.unresolved, 0);
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }

    #[test]
    fn reviews_gitmoot_cannot_answer_yet_stay_unresolved_unless_it_is_missing() {
        let mut session = Fixture::new("review-unresolved");
        session.user("review it");
        request(&mut session, "c1", "run-a");
        let (runner, _) = fake(&[], &message("verdict"));
        let erring = gitmoot(runner, "unresolved-erring");
        let (_, tally) = with_index(&session.path, |view| view.reviews_with(&erring)).unwrap();
        assert_eq!(tally.unresolved, 1, "an unanswered review may still run");
        let missing = gitmoot(Box::new(Missing), "unresolved-missing");
        let (_, tally) = with_index(&session.path, |view| view.reviews_with(&missing)).unwrap();
        assert_eq!(tally.unresolved, 0, "without gitmoot it never resolves");
        let _ = std::fs::remove_dir_all(&erring.dir);
        let _ = std::fs::remove_dir_all(&missing.dir);
    }

    #[test]
    fn a_missing_gitmoot_leaves_reviews_without_a_transcript() {
        let mut session = Fixture::new("review-missing");
        session.user("review it");
        request(&mut session, "c1", "run-a");
        let gitmoot = gitmoot(Box::new(Missing), "missing");
        let listed = reviews(&session, &gitmoot);
        assert_eq!(listed[0].status, TranscriptReviewStatus::Unknown);
        assert!(!listed[0].has_transcript);
        let error = review_page_with(
            &gitmoot,
            &session.path,
            "run-a",
            &PageRequest::default(),
            50,
        )
        .unwrap_err();
        assert!(matches!(error, TranscriptError::ReviewUnavailable(_)));
    }

    #[test]
    fn a_review_conversation_pages_from_its_export() {
        let mut session = Fixture::new("review-page");
        session.user("review it");
        request(&mut session, "c1", "run-a");
        let raw = |event: Value| json!({"kind": "raw", "text": event.to_string()}).to_string();
        let export = [
            json!({"kind": "status", "text": "started"}).to_string(),
            raw(json!({"type": "message_start", "message": {"role": "user"}})),
            raw(json!({"type": "message_end", "message": {"role": "user",
                "content": [text("review PR 7")], "timestamp": 1_792_749_601_000_u64}})),
            raw(
                json!({"type": "message_end", "message": {"role": "assistant",
                "content": [text("looks fine")], "stopReason": "stop",
                "timestamp": 1_792_749_602_000_u64}}),
            ),
            raw(json!({"type": "message_end", "message": {"role": "custom",
                "customType": "async-result", "content": "done", "display": true,
                "timestamp": 1_792_749_603_000_u64}})),
            "not json".to_owned(),
        ]
        .join("\n");
        let (runner, _) = fake(
            &[(
                "run-a",
                show("succeeded", json!({"result": {"decision": "approved"}})),
            )],
            &export,
        );
        let gitmoot = gitmoot(runner, "page");
        let (content, messages) = session_lines("run-a", export.as_bytes());
        assert_eq!(messages, 3);
        assert_eq!(content.lines().count(), 4);
        let page = review_page_with(
            &gitmoot,
            &session.path,
            "run-a",
            &PageRequest::default(),
            50,
        )
        .unwrap();
        assert_eq!(page.session_id, "run-a");
        assert!(!page.entries.is_empty());
        assert_eq!(page.reviews, None);
        let unknown = review_page_with(
            &gitmoot,
            &session.path,
            "run-z",
            &PageRequest::default(),
            50,
        );
        assert!(matches!(unknown, Err(TranscriptError::ReviewNotFound)));
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }

    /// One `message_end` line of a gitmoot export: a one-message conversation.
    fn one_message_export() -> String {
        let event = json!({"type": "message_end", "message": {"role": "assistant",
            "content": [text("looks fine")], "stopReason": "stop",
            "timestamp": 1_792_749_602_000_u64}});
        json!({"kind": "raw", "text": event.to_string()}).to_string()
    }

    #[test]
    fn one_call_requesting_two_reviews_lists_both() {
        let mut session = Fixture::new("review-two");
        session.user("review both");
        bash(
            &mut session,
            "c1",
            "gitmoot review request --repo o/r --pr 7 --head-sha aaa && \
             gitmoot review request --repo o/r --pr 8 --head-sha bbb",
            "run: run-a (queued)\nwatch: a\nrun: run-b (queued)\nwatch: b\n",
        );
        let (runner, _) = fake(&[("run-b", show("running", json!({})))], "");
        let gitmoot = gitmoot(runner, "two");
        let listed = reviews(&session, &gitmoot);
        let mut listed_ids = ids(&listed);
        listed_ids.sort_unstable();
        assert_eq!(listed_ids, vec!["run-a", "run-b"]);
        // Which request named which run is not known: neither takes the
        // first command's pull request.
        assert!(listed.iter().all(|review| review.pull_request.is_none()));
        let second = review_page_with(
            &gitmoot,
            &session.path,
            "run-b",
            &PageRequest::default(),
            50,
        );
        assert!(second.is_ok(), "{:?}", second.err());
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_review_conversation_is_written_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;

        let mut session = Fixture::new("review-private");
        session.user("review it");
        request(&mut session, "c1", "run-a");
        let (runner, _) = fake(
            &[("run-a", show("succeeded", json!({})))],
            &one_message_export(),
        );
        let gitmoot = gitmoot(runner, "private");
        review_page_with(
            &gitmoot,
            &session.path,
            "run-a",
            &PageRequest::default(),
            50,
        )
        .unwrap();
        let mode = std::fs::metadata(gitmoot.export_path("run-a"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }

    #[test]
    fn a_finished_review_with_an_empty_export_stays_provisional() {
        let mut session = Fixture::new("review-empty");
        session.user("review it");
        request(&mut session, "c1", "run-a");
        let (runner, _) = fake(&[("run-a", show("cancelled", json!({})))], "");
        let gitmoot = gitmoot(runner, "empty");
        let page = review_page_with(
            &gitmoot,
            &session.path,
            "run-a",
            &PageRequest::default(),
            50,
        );
        assert!(matches!(page, Err(TranscriptError::ReviewUnavailable(_))));
        // Provisional: an empty-but-written export does not hide the review
        // card, and is not final until bounded retries are exhausted.
        assert!(reviews(&session, &gitmoot)[0].has_transcript);
        assert!(!lock(&gitmoot.exports).slots["run-a"].complete());
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }

    /// One line of a `gitmoot run transcript --export jsonl` holding an
    /// assistant message saying `words`.
    fn message(words: &str) -> String {
        let event = json!({"type": "message_end", "message": {"role": "assistant",
            "content": [text(words)], "stopReason": "stop",
            "timestamp": 1_792_749_602_000_u64}});
        json!({"kind": "raw", "text": event.to_string()}).to_string()
    }

    /// One export as `Scripted` answers it.
    #[derive(Clone)]
    enum Reply {
        Out(String),
        Fails,
        /// gitmoot says the run has no conversation.
        Absent,
    }

    /// gitmoot answering `run show` with `show` and each export with the next
    /// of `exports` (the last one again once they run out).
    struct Scripted {
        show: Value,
        exports: Mutex<Vec<Reply>>,
    }

    impl Runner for Scripted {
        fn run(&self, args: &[&str], _timeout: Duration) -> io::Result<Vec<u8>> {
            match args {
                ["run", "show", _, "--json"] => Ok(self.show.to_string().into_bytes()),
                ["run", "transcript", _, "--export", "jsonl"] => {
                    let mut exports = lock(&self.exports);
                    let next = if exports.len() > 1 {
                        exports.remove(0)
                    } else {
                        exports[0].clone()
                    };
                    match next {
                        Reply::Out(out) => Ok(out.into_bytes()),
                        Reply::Fails => Err(io::Error::other("gitmoot exited with 1")),
                        Reply::Absent => Err(io::Error::other(NoTranscript)),
                    }
                }
                _ => Err(io::Error::other("unexpected call")),
            }
        }
    }

    fn scripted(state: &str, exports: Vec<Reply>) -> Box<dyn Runner> {
        Box::new(Scripted {
            show: show(state, json!({})),
            exports: Mutex::new(exports),
        })
    }

    /// Guests read a review's error too: what gitmoot printed and where herdr
    /// keeps the conversation stay in this host's log.
    #[cfg(unix)]
    #[test]
    fn a_failed_export_tells_the_cause_to_the_log_and_not_to_the_viewer() {
        use std::os::unix::fs::PermissionsExt as _;

        const TOLD: &str =
            "the gitmoot review's conversation is unavailable: it could not be loaded";
        let mut session = Fixture::new("review-error-text");
        session.user("review it");
        request(&mut session, "c1", "run-a");
        let dir = std::env::temp_dir().join(format!(
            "herdr-gitmoot-error-text-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let answer = dir.join("show.json");
        std::fs::write(&answer, show("succeeded", json!({})).to_string()).unwrap();
        // Finds the run, then fails its transcript the way gitmoot does.
        let script = dir.join("gitmoot");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\n[ \"$2\" = show ] && exec cat '{}'\n\
                 echo 'open /home/owner/private/runs.db: disk is full' >&2\nexit 1\n",
                answer.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let refused = gitmoot(Box::new(Cli(script)), "error-text-refused");
        // An export that arrives and cannot be kept: a file sits where its
        // directory belongs.
        let (runner, _) = fake(
            &[("run-a", show("succeeded", json!({})))],
            &message("verdict"),
        );
        let unwritable = gitmoot(runner, "error-text-unwritable");
        std::fs::write(&unwritable.dir, "").unwrap();

        let unwritable_path = unwritable.export_path("run-a").display().to_string();
        for (gitmoot, cause) in [
            (&refused, "open /home/owner/private/runs.db: disk is full"),
            (&unwritable, unwritable_path.as_str()),
        ] {
            let log = dir.join("log");
            let subscriber = tracing_subscriber::fmt()
                .with_writer(Arc::new(std::fs::File::create(&log).unwrap()))
                .with_ansi(false)
                .finish();
            let page = tracing::subscriber::with_default(subscriber, || {
                review_page_with(gitmoot, &session.path, "run-a", &PageRequest::default(), 50)
            });
            assert_eq!(page.unwrap_err().message(), TOLD);
            let log = std::fs::read_to_string(&log).unwrap();
            assert!(log.contains(cause), "{log}");
        }
        let _ = std::fs::remove_dir_all(&refused.dir);
        let _ = std::fs::remove_file(&unwritable.dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_export_retries_when_a_viewer_reopens_after_refresh() {
        let mut session = Fixture::new("review-failed");
        session.user("review it");
        request(&mut session, "c1", "run-a");
        let gitmoot = gitmoot(
            scripted(
                "succeeded",
                vec![Reply::Fails, Reply::Out(message("verdict"))],
            ),
            "failed",
        );
        let page = review_page_with(
            &gitmoot,
            &session.path,
            "run-a",
            &PageRequest::default(),
            50,
        );
        assert!(matches!(page, Err(TranscriptError::ReviewUnavailable(_))));
        // A transient failure does not hide the finished review from retry and
        // is not final; listing cards never probes in the background.
        assert!(reviews(&session, &gitmoot)[0].has_transcript);
        assert!(!lock(&gitmoot.exports).slots["run-a"].complete());
        gitmoot.age_export_for_test("run-a", TRANSCRIPT_REFRESH);
        assert!(review_page_with(
            &gitmoot,
            &session.path,
            "run-a",
            &PageRequest::default(),
            50,
        )
        .is_ok());
        assert!(reviews(&session, &gitmoot)[0].has_transcript);
        assert!(lock(&gitmoot.exports).slots["run-a"].complete());
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }

    #[test]
    fn a_review_gitmoot_has_no_conversation_for_offers_none_and_stops_asking() {
        let mut session = Fixture::new("review-absent");
        session.user("review it");
        request(&mut session, "c1", "run-a");
        let gitmoot = gitmoot(
            scripted("cancelled", vec![Reply::Absent, Reply::Out(message("x"))]),
            "absent",
        );
        // Before a viewer opens it, listing does not export; once opened,
        // gitmoot confirms there is no conversation and it is cached as final.
        assert!(reviews(&session, &gitmoot)[0].has_transcript);
        assert!(!lock(&gitmoot.exports).slots.contains_key("run-a"));
        let page = review_page_with(
            &gitmoot,
            &session.path,
            "run-a",
            &PageRequest::default(),
            50,
        );
        assert!(matches!(page, Err(TranscriptError::ReviewUnavailable(_))));
        assert!(!reviews(&session, &gitmoot)[0].has_transcript);
        assert!(lock(&gitmoot.exports).slots["run-a"].complete());
        gitmoot.age_export_for_test("run-a", TRANSCRIPT_REFRESH * 10);
        let page2 = review_page_with(
            &gitmoot,
            &session.path,
            "run-a",
            &PageRequest::default(),
            50,
        );
        assert!(matches!(page2, Err(TranscriptError::ReviewUnavailable(_))));
        assert!(!reviews(&session, &gitmoot)[0].has_transcript);
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }

    #[test]
    fn a_re_export_with_as_many_messages_replaces_the_old_conversation() {
        let gitmoot = gitmoot(
            scripted(
                "succeeded",
                vec![
                    Reply::Out(message("draft verdict")),
                    Reply::Out(message("final verdict")),
                ],
            ),
            "same-count",
        );
        gitmoot.export("run-a", false, None);
        gitmoot.export("run-a", true, None);
        let file = std::fs::read_to_string(gitmoot.export_path("run-a")).unwrap();
        assert!(file.contains("final verdict"), "{file}");
        assert!(lock(&gitmoot.exports).slots["run-a"].complete());
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }

    #[test]
    fn watch_command_output_when_run_line_trimmed_by_tail_is_listed() {
        let mut session = Fixture::new("review-watch-tail");
        session.user("request review");
        // Exact phobos pattern: `2>&1 | tail -2` trims `run: <id>` and keeps only `watch: gitmoot run watch <id>`.
        bash(
            &mut session,
            "c1",
            "git commit -q -m 'r5' && H=$(git rev-parse HEAD); gitmoot review request --repo jerryfane/macserve-admin --pr 135 --head-sha $H --org-role phobos --message 'Round 5' 2>&1 | tail -2",
            "6aa47d076068e4c6c423e3e5922144151259bf5b\nbody-ok\nnotify: awaited fact wake to phobos (awaited fact 15985)\nwatch: gitmoot run watch local-review-review-router-18efe97991c7fc5b-1\n",
        );
        // Also covers `watch: gitmoot review watch <id>` with shell-quoted id and `--home`, and `next:`.
        bash(
            &mut session,
            "c2",
            "gitmoot review request --repo o/r --pr 8 --head deadbeef 2>&1 | tail -1",
            "watch: /usr/local/bin/gitmoot review watch 'local-review-quoted-2' --home '/tmp/gm'\n",
        );
        bash(
            &mut session,
            "c3",
            "gitmoot review request --repo o/r --pr 9 2>&1 | tail -1",
            "\x1b[32mnext: gitmoot run watch local-review-next-3\x1b[0m\n",
        );
        // Non-review command printing `watch: gitmoot run watch ...` must NOT be listed.
        bash(
            &mut session,
            "c4",
            "echo hi",
            "watch: gitmoot run watch local-review-ignored-4\n",
        );
        let (runner, _) = fake(&[], "");
        let gm = gitmoot(runner, "watch-tail");
        let listed = reviews(&session, &gm);
        assert_eq!(
            ids(&listed),
            vec![
                "local-review-next-3",
                "local-review-quoted-2",
                "local-review-review-router-18efe97991c7fc5b-1",
            ]
        );
        let phobos_rev = listed
            .iter()
            .find(|r| r.run_id == "local-review-review-router-18efe97991c7fc5b-1")
            .unwrap();
        assert_eq!(phobos_rev.repo.as_deref(), Some("jerryfane/macserve-admin"));
        assert_eq!(phobos_rev.pull_request, Some(135));
        let quoted_rev = listed
            .iter()
            .find(|r| r.run_id == "local-review-quoted-2")
            .unwrap();
        assert_eq!(quoted_rev.head_sha.as_deref(), Some("deadbeef"));
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn json_output_review_request_is_listed() {
        let mut session = Fixture::new("review-json-out");
        session.user("request json review");
        bash(
            &mut session,
            "c1",
            "echo body-ok; gitmoot review request --repo jerryfane/herdr --pr 810 --head-sha aabbccdd --json",
            "body-ok\n{\n  \"state\": \"dispatched\",\n  \"run_id\": \"local-review-json-1\",\n  \"watch_command\": \"gitmoot run watch local-review-json-1\"\n}\n",
        );
        bash(
            &mut session,
            "c2",
            "gitmoot review request --repo jerryfane/herdr --pr 811 --json",
            "{\"run_id\":\"local-review-json-2\"}\n",
        );
        let (runner, _) = fake(&[], "");
        let gm = gitmoot(runner, "json-out");
        let listed = reviews(&session, &gm);
        assert_eq!(
            ids(&listed),
            vec!["local-review-json-2", "local-review-json-1"]
        );
        let first = listed
            .iter()
            .find(|r| r.run_id == "local-review-json-1")
            .unwrap();
        assert_eq!(first.repo.as_deref(), Some("jerryfane/herdr"));
        assert_eq!(first.pull_request, Some(810));
        assert_eq!(first.head_sha.as_deref(), Some("aabbccdd"));
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn request_args_supports_head_flag_and_ignores_flags_inside_quoted_message() {
        assert_eq!(
            RequestArgs::parse(
                "gitmoot review request --repo jerryfane/macserve-admin --pr 135 --head 6aa47d07 --message \"fixes --pr 999 --repo bad/repo --head deadbeef\""
            ),
            RequestArgs {
                repo: Some("jerryfane/macserve-admin".to_owned()),
                pull_request: Some(135),
                head_sha: Some("6aa47d07".to_owned()),
            }
        );
    }

    #[test]
    fn seeded_fuzz_review_output_and_args_parser_stay_safe_and_bounded() {
        let mut seed: u64 = 0xc0ff_ee12_3456_789a;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let output_frags = [
            "run: local-review-1 (queued)\n",
            "run: ../traversal (queued)\n",
            "watch: gitmoot run watch local-review-2\n",
            "watch: gitmoot review watch 'local-review-3' --home /tmp/h\n",
            "next: /usr/local/bin/gitmoot run watch local-review-4 --poll 1s\n",
            "watch: gitmoot run watch <id>\n",
            "watch: echo not-gitmoot\n",
            "{\"run_id\":\"local-review-5\",\"watch_command\":\"gitmoot run watch local-review-5\"}\n",
            "{\"run_id\":\"../bad\"}\n",
            "{{{{unclosed json\n",
            "\x1b[31mwatch: gitmoot run watch local-review-6\x1b[0m\n",
            "\x1b]8;;https://example.test\x07link\x1b]8;;\x07\n",
            "\x1b✓broken\n",
            "notify: awaited fact wake to phobos (awaited fact 15985)\n",
            "  gitmoot review watch <id> [--poll 1s]\n",
            "plain text line\n",
        ];

        let cmd_frags = [
            "gitmoot review request ",
            "--repo jerryfane/herdr ",
            "--repo=\"o/r\" ",
            "--pr 135 ",
            "--pr=42 ",
            "--head 6aa47d07 ",
            "--head-sha $H ",
            "--head-sha nothex! ",
            "--message \"fix --pr 999 --repo evil/x && echo hi\" ",
            "-m 'single --pr 888' ",
            "\"unclosed quote --pr 777 ",
            "2>&1 | tail -2 ",
            "&& echo --pr 123 ",
            "; gitmoot review status --pr 555 ",
            "--org-role phobos ",
            "\\\"",
        ];

        for _ in 0..300 {
            let out_len = (next_u64() % 12 + 1) as usize;
            let mut out = String::new();
            for _ in 0..out_len {
                out.push_str(output_frags[(next_u64() as usize) % output_frags.len()]);
            }
            let extracted = extract_requested_runs(&out);
            let cmd_both = RequestCommand {
                dispatches: vec![
                    RequestDispatch {
                        args: RequestArgs::default(),
                        format: DispatchFormat::Plain,
                        in_loop: false,
                        branch_tags: Vec::new(),
                    },
                    RequestDispatch {
                        args: RequestArgs::default(),
                        format: DispatchFormat::Json,
                        in_loop: false,
                        branch_tags: Vec::new(),
                    },
                ],
            };
            let runs = extracted.select(&cmd_both);
            let mut seen = std::collections::HashSet::new();
            for (id, _) in &runs {
                assert!(is_run_id(id), "invalid run id {id:?} from {out:?}");
                assert!(seen.insert(id.as_str()), "duplicate run id {id:?}");
            }

            let cmd_len = (next_u64() % 10 + 1) as usize;
            let mut cmd = String::new();
            for _ in 0..cmd_len {
                cmd.push_str(cmd_frags[(next_u64() as usize) % cmd_frags.len()]);
            }
            let parsed = RequestArgs::parse(&cmd);
            if let Some(repo) = &parsed.repo {
                assert!(!repo.is_empty() && !repo.contains('$') && !repo.contains('`'));
            }
            if let Some(sha) = &parsed.head_sha {
                assert!(!sha.is_empty() && sha.bytes().all(|b| b.is_ascii_hexdigit()));
            }
        }
    }

    #[test]
    fn plain_text_review_request_ignores_printed_prior_json_response() {
        let mut session = Fixture::new("review-mixed-stdout-json-plain");
        session.user("inspect prior saved json then request new plain review");
        bash(
            &mut session,
            "c1",
            "cat /tmp/prior.json; gitmoot review request --repo owner/repo --pr 42 --head-sha deadbeef",
            "{\"state\":\"dispatched\",\"run_id\":\"local-review-prior-1\",\"watch_command\":\"gitmoot run watch local-review-prior-1\"}\nrun: local-review-new-2 (queued)\n",
        );
        let (runner, _) = fake(&[], "");
        let gm = gitmoot(runner, "mixed-stdout-json-plain");
        let listed = reviews(&session, &gm);
        assert_eq!(ids(&listed), vec!["local-review-new-2"]);
        assert_eq!(listed[0].repo.as_deref(), Some("owner/repo"));
        assert_eq!(listed[0].pull_request, Some(42));
        assert_eq!(listed[0].head_sha.as_deref(), Some("deadbeef"));

        // Prior saved JSON run MUST NOT pass session ownership gate on request.review.
        let err = review_page_with(
            &gm,
            &session.path,
            "local-review-prior-1",
            &PageRequest::default(),
            10,
        )
        .unwrap_err();
        assert!(matches!(err, TranscriptError::ReviewNotFound));

        // Conversely, a `--json` invocation must reject mismatched/non-review JSON
        // objects and ignore unrelated plain-text `run:` output.
        bash(
            &mut session,
            "c2",
            "echo 'run: local-review-plain-noise (queued)'; gitmoot review request --repo owner/repo --pr 43 --head-sha cafe0123 --json",
            "run: local-review-plain-noise (queued)\n{\"type\":\"message\",\"run_id\":\"local-review-wrong-type\"}\n{\"run_id\":\"local-review-mismatch\",\"watch_command\":\"gitmoot run watch local-review-other\"}\n{\"state\":\"dispatched\",\"run_id\":\"local-review-json-valid-3\",\"watch_command\":\"gitmoot run watch local-review-json-valid-3\"}\n",
        );
        let listed2 = reviews(&session, &gm);
        assert_eq!(
            ids(&listed2),
            vec!["local-review-json-valid-3", "local-review-new-2"]
        );
        let json_rev = listed2
            .iter()
            .find(|r| r.run_id == "local-review-json-valid-3")
            .unwrap();
        assert_eq!(json_rev.repo.as_deref(), Some("owner/repo"));
        assert_eq!(json_rev.pull_request, Some(43));
        assert_eq!(json_rev.head_sha.as_deref(), Some("cafe0123"));
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn omp_background_async_result_review_requests_are_listed() {
        let mut session = Fixture::new("review-omp-async-result");
        session.user("dispatch background reviews");

        // 1) Plain-text `tail -2` review request that gets backgrounded as bg_1.
        session.assistant(
            vec![call(
                "c1",
                "bash",
                None,
                json!({"command": "gitmoot review request --repo owner/repo --pr 51 --head-sha a1b2c3d4 2>&1 | tail -2"}),
            )],
            "toolUse",
        );
        let ms1 = session.ms(1);
        session.push(json!({
            "type": "message",
            "message": {
                "role": "toolResult",
                "toolCallId": "c1",
                "toolName": "bash",
                "isError": false,
                "content": [text("[backgrounded as bg_1, killed at 3600s total; result arrives as follow-up; never poll]")],
                "details": {"async": {"state": "running", "jobId": "bg_1", "type": "bash"}},
                "timestamp": ms1,
            }
        }));

        // 2) `--json` review request that gets backgrounded as bg_2.
        session.assistant(
            vec![call(
                "c2",
                "bash",
                None,
                json!({"command": "gitmoot review request --repo owner/repo --pr 52 --head-sha b2c3d4e5 --json"}),
            )],
            "toolUse",
        );
        let ms2 = session.ms(2);
        session.push(json!({
            "type": "message",
            "message": {
                "role": "toolResult",
                "toolCallId": "c2",
                "toolName": "bash",
                "isError": false,
                "content": [text("[backgrounded as bg_2, killed at 3600s total; result arrives as follow-up; never poll]")],
                "details": {"async": {"state": "running", "jobId": "bg_2", "type": "bash"}},
                "timestamp": ms2,
            }
        }));

        // 3) Unrelated bash job backgrounded as bg_3 whose completion prints review-like lines.
        session.assistant(
            vec![call("c3", "bash", None, json!({"command": "cat /tmp/log"}))],
            "toolUse",
        );
        let ms3 = session.ms(3);
        session.push(json!({
            "type": "message",
            "message": {
                "role": "toolResult",
                "toolCallId": "c3",
                "toolName": "bash",
                "isError": false,
                "content": [text("[backgrounded as bg_3, killed at 3600s total; result arrives as follow-up; never poll]")],
                "details": {"async": {"state": "running", "jobId": "bg_3", "type": "bash"}},
                "timestamp": ms3,
            }
        }));

        // 4) Plain-text backgrounded review request (bg_4) that prints prior JSON before `watch:`.
        session.assistant(
            vec![call(
                "c4",
                "bash",
                None,
                json!({"command": "cat /tmp/old.json; gitmoot review request --repo owner/repo --pr 54 --head-sha c4d5e6f7"}),
            )],
            "toolUse",
        );
        let ms4 = session.ms(4);
        session.push(json!({
            "type": "message",
            "message": {
                "role": "toolResult",
                "toolCallId": "c4",
                "toolName": "bash",
                "isError": false,
                "content": [text("[backgrounded as bg_4, killed at 3600s total; result arrives as follow-up; never poll]")],
                "details": {"async": {"state": "running", "jobId": "bg_4", "type": "bash"}},
                "timestamp": ms4,
            }
        }));

        // Async completion for bg_1 (`tail -2` leaving `watch:` line).
        session.push(json!({
            "type": "custom_message",
            "customType": "async-result",
            "display": true,
            "content": "<system-notice>\nBackground job bg_1 (gitmoot review request ...) has completed.\nResume your work using the result below.\nnotify: awaited fact wake\nwatch: gitmoot run watch local-review-bg-watch-1\n</system-notice>",
            "details": {"jobs": [{"jobId": "bg_1", "type": "bash", "status": "completed", "durationMs": 500}]},
        }));

        // Multi-job async completion delivering bg_2 (`--json`) and bg_3 (unrelated) together.
        session.push(json!({
            "type": "custom_message",
            "customType": "async-result",
            "display": true,
            "content": "<system-notice>\n2 background jobs have completed. Resume your work using the results below.\n\n── Job bg_3 (cat /tmp/log) ──\nwatch: gitmoot run watch local-review-bg-ignored-3\n{\"run_id\":\"local-review-bg-ignored-4\"}\n── Job bg_2 (gitmoot review request ... --json) ──\n{\"state\":\"dispatched\",\"run_id\":\"local-review-bg-json-2\",\"watch_command\":\"gitmoot run watch local-review-bg-json-2\"}\n</system-notice>",
            "details": {"jobs": [
                {"jobId": "bg_3", "type": "bash", "status": "completed", "durationMs": 100},
                {"jobId": "bg_2", "type": "bash", "status": "completed", "durationMs": 600},
            ]},
        }));

        // Async completion for bg_4 (plain-text dispatch with prior JSON in stdout).
        session.push(json!({
            "type": "custom_message",
            "customType": "async-result",
            "display": true,
            "content": "<system-notice>\nBackground job bg_4 (cat /tmp/old.json; gitmoot review request ...) has completed.\nResume your work using the result below.\n{\"state\":\"dispatched\",\"run_id\":\"local-review-bg-stale-json\"}\nwatch: gitmoot run watch local-review-bg-plain-4\n</system-notice>",
            "details": {"jobs": [{"jobId": "bg_4", "type": "bash", "status": "completed", "durationMs": 700}]},
        }));

        let (runner, _) = fake(&[], "");
        let gm = gitmoot(runner, "omp-async-result");
        let listed = reviews(&session, &gm);
        assert_eq!(
            ids(&listed),
            vec![
                "local-review-bg-plain-4",
                "local-review-bg-json-2",
                "local-review-bg-watch-1",
            ]
        );
        let r1 = listed
            .iter()
            .find(|r| r.run_id == "local-review-bg-watch-1")
            .unwrap();
        assert_eq!(r1.repo.as_deref(), Some("owner/repo"));
        assert_eq!(r1.pull_request, Some(51));
        assert_eq!(r1.head_sha.as_deref(), Some("a1b2c3d4"));

        let r2 = listed
            .iter()
            .find(|r| r.run_id == "local-review-bg-json-2")
            .unwrap();
        assert_eq!(r2.repo.as_deref(), Some("owner/repo"));
        assert_eq!(r2.pull_request, Some(52));
        assert_eq!(r2.head_sha.as_deref(), Some("b2c3d4e5"));

        let r4 = listed
            .iter()
            .find(|r| r.run_id == "local-review-bg-plain-4")
            .unwrap();
        assert_eq!(r4.repo.as_deref(), Some("owner/repo"));
        assert_eq!(r4.pull_request, Some(54));
        assert_eq!(r4.head_sha.as_deref(), Some("c4d5e6f7"));

        // Incremental append: launch bg_5, poll before completion, then append AsyncResult.
        session.assistant(
            vec![call(
                "c5",
                "bash",
                None,
                json!({"command": "gitmoot review request --repo owner/repo --pr 55 --head-sha d5e6f7a8 2>&1 | tail -1"}),
            )],
            "toolUse",
        );
        let ms5 = session.ms(5);
        session.push(json!({
            "type": "message",
            "message": {
                "role": "toolResult",
                "toolCallId": "c5",
                "toolName": "bash",
                "isError": false,
                "content": [text("[backgrounded as bg_5, killed at 3600s total; result arrives as follow-up; never poll]")],
                "details": {"async": {"state": "running", "jobId": "bg_5", "type": "bash"}},
                "timestamp": ms5,
            }
        }));
        let before_completion = reviews(&session, &gm);
        assert_eq!(before_completion.len(), 3);

        session.push(json!({
            "type": "custom_message",
            "customType": "async-result",
            "display": true,
            "content": "<system-notice>\nBackground job bg_5 (gitmoot review request ...) has completed.\nResume your work using the result below.\nwatch: gitmoot run watch local-review-bg-incremental-5\n</system-notice>",
            "details": {"jobs": [{"jobId": "bg_5", "type": "bash", "status": "completed", "durationMs": 400}]},
        }));
        let after_completion = reviews(&session, &gm);
        assert_eq!(
            ids(&after_completion),
            vec![
                "local-review-bg-incremental-5",
                "local-review-bg-plain-4",
                "local-review-bg-json-2",
                "local-review-bg-watch-1",
            ]
        );
        let r5 = after_completion
            .iter()
            .find(|r| r.run_id == "local-review-bg-incremental-5")
            .unwrap();
        assert_eq!(r5.pull_request, Some(55));
        assert_eq!(r5.head_sha.as_deref(), Some("d5e6f7a8"));

        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn request_args_preserves_flags_after_empty_quoted_message() {
        assert_eq!(
            RequestArgs::parse(
                "gitmoot review request --message '' --repo owner/repo --pr 42 --head-sha deadbeef"
            ),
            RequestArgs {
                repo: Some("owner/repo".to_owned()),
                pull_request: Some(42),
                head_sha: Some("deadbeef".to_owned()),
            }
        );
        assert_eq!(
            RequestArgs::parse(
                "gitmoot review request --message \"\" --repo owner/repo --pr 43 --head-sha cafe0123"
            ),
            RequestArgs {
                repo: Some("owner/repo".to_owned()),
                pull_request: Some(43),
                head_sha: Some("cafe0123".to_owned()),
            }
        );
    }

    #[test]
    fn omp_index_prefilter_admits_watch_command_json_with_spaces_and_ansi_watch() {
        let mut session = Fixture::new("review-prefilter-variants");
        session.user("request review with watch_command spaces and ansi styling");
        bash(
            &mut session,
            "c1",
            "gitmoot review request --repo owner/repo --pr 61 --head-sha 11112222 --json",
            "{\"watch_command\": \"gitmoot  run  watch  local-review-ws-json-1\"}\n",
        );
        bash(
            &mut session,
            "c2",
            "gitmoot review request --repo owner/repo --pr 62 --head-sha 33334444",
            "watch: gitmoot \x1b[1mrun\x1b[0m \x1b[32mwatch\x1b[0m local-review-ansi-watch-2\n",
        );
        let (runner, _) = fake(&[], "");
        let gm = gitmoot(runner, "prefilter-variants");
        let listed = reviews(&session, &gm);
        assert_eq!(
            ids(&listed),
            vec!["local-review-ansi-watch-2", "local-review-ws-json-1"]
        );
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn shell_lexer_handles_redirections_comments_and_control_keywords() {
        let mut session = Fixture::new("review-shell-lexer-boundaries");
        session.user("dispatch reviews using redirections, comments, and control flow");
        // 1) Inline redirection directly attached to `--json` (`--json</dev/null`
        //    + stderr redirect `2>"$err"`) must still tokenize `--json` cleanly
        //    without treating stderr/stdin redirection as hiding stdout.
        bash(
            &mut session,
            "c1",
            "gitmoot review request --repo owner/repo --pr 42 --head-sha deadbeef --json</dev/null 2>\"$err\"",
            "{\"state\":\"dispatched\",\"run_id\":\"local-review-redir-1\",\"watch_command\":\"gitmoot run watch local-review-redir-1\"}\n",
        );
        // 2) Shell comment containing `# --json` must NOT flip a plain request to JSON.
        bash(
            &mut session,
            "c2",
            "gitmoot review request --repo owner/repo --pr 43 --head-sha cafe0123 # --json",
            "{\"state\":\"dispatched\",\"run_id\":\"local-review-comment-json-ignored\"}\nrun: local-review-comment-plain-2 (queued)\n",
        );
        // 3) Leading shell control keyword `then` in `if ...; then gitmoot ...; fi`.
        bash(
            &mut session,
            "c3",
            "if true; then gitmoot review request --repo owner/repo --pr 44 --head-sha 1234abcd --json; fi",
            "{\"state\":\"dispatched\",\"run_id\":\"local-review-ifthen-3\",\"watch_command\":\"gitmoot run watch local-review-ifthen-3\"}\n",
        );

        let (runner, _) = fake(&[], "");
        let gm = gitmoot(runner, "shell-lexer-boundaries");
        let listed = reviews(&session, &gm);
        assert_eq!(
            ids(&listed),
            vec![
                "local-review-ifthen-3",
                "local-review-comment-plain-2",
                "local-review-redir-1",
            ]
        );
        let r1 = listed
            .iter()
            .find(|r| r.run_id == "local-review-redir-1")
            .unwrap();
        assert_eq!(r1.repo.as_deref(), Some("owner/repo"));
        assert_eq!(r1.pull_request, Some(42));
        assert_eq!(r1.head_sha.as_deref(), Some("deadbeef"));

        let r2 = listed
            .iter()
            .find(|r| r.run_id == "local-review-comment-plain-2")
            .unwrap();
        assert_eq!(r2.repo.as_deref(), Some("owner/repo"));
        assert_eq!(r2.pull_request, Some(43));
        assert_eq!(r2.head_sha.as_deref(), Some("cafe0123"));

        let r3 = listed
            .iter()
            .find(|r| r.run_id == "local-review-ifthen-3")
            .unwrap();
        assert_eq!(r3.repo.as_deref(), Some("owner/repo"));
        assert_eq!(r3.pull_request, Some(44));
        assert_eq!(r3.head_sha.as_deref(), Some("1234abcd"));

        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn json_review_request_enforces_dispatch_provenance_on_combined_stdout() {
        let mut session = Fixture::new("review-json-provenance");
        session.user("inspect prior saved json then request new json reviews");
        // Case A: prior saved JSON is for a different PR -> unique 1:1 match selects
        // only the new run with its full command metadata and rejects the prior run.
        bash(
            &mut session,
            "c1",
            "cat /tmp/prior.json; gitmoot review request --repo owner/repo --pr 42 --head-sha deadbeef --json",
            "{\"state\":\"dispatched\",\"run_id\":\"local-review-prior-other-pr\",\"repo\":\"owner/repo\",\"pull_request\":10,\"head_sha\":\"11111111\"}\n{\"state\":\"dispatched\",\"run_id\":\"local-review-fresh-pr42\",\"repo\":\"owner/repo\",\"pull_request\":42,\"head_sha\":\"deadbeef\"}\n",
        );
        // Case B: prior saved JSON has no contradicting metadata -> 2 compatible JSON
        // receipts for 1 `--json` dispatch -> fail closed, never granting ownership to
        // the prior session's run.
        bash(
            &mut session,
            "c2",
            "cat /tmp/prior-bare.json; gitmoot review request --repo owner/repo --pr 43 --json",
            "{\"state\":\"dispatched\",\"run_id\":\"local-review-prior-ambig-1\",\"watch_command\":\"gitmoot run watch local-review-prior-ambig-1\"}\n{\"state\":\"dispatched\",\"run_id\":\"local-review-fresh-ambig-2\",\"watch_command\":\"gitmoot run watch local-review-fresh-ambig-2\"}\n",
        );

        // Case C: `tee` + `cat` printing the same JSON receipt twice deduplicates
        // to one unique receipt for one dispatch and retains full metadata.
        bash(
            &mut session,
            "c3",
            "gitmoot review request --repo owner/repo --pr 45 --head-sha feedface --json | tee /tmp/r.json; cat /tmp/r.json",
            "{\"state\":\"dispatched\",\"run_id\":\"local-review-tee-dup-45\",\"watch_command\":\"gitmoot run watch local-review-tee-dup-45\"}\n{\"state\":\"dispatched\",\"run_id\":\"local-review-tee-dup-45\",\"watch_command\":\"gitmoot run watch local-review-tee-dup-45\"}\n",
        );
        // Case D: two `--json` dispatches where dispatch 1 (pr 46) produced no
        // receipt and dispatch 2 (pr 47) has two receipts -> bipartite matching
        // fails closed (neither admitted).
        bash(
            &mut session,
            "c4",
            "cat /tmp/prior47.json; gitmoot review request --repo owner/repo --pr 46 --json; gitmoot review request --repo owner/repo --pr 47 --json",
            "{\"state\":\"dispatched\",\"run_id\":\"local-review-prior-47\",\"repo\":\"owner/repo\",\"pull_request\":47}\n{\"state\":\"dispatched\",\"run_id\":\"local-review-fresh-47\",\"repo\":\"owner/repo\",\"pull_request\":47}\n",
        );

        let (runner, _) = fake(&[], "");
        let gm = gitmoot(runner, "json-provenance");
        let listed = reviews(&session, &gm);
        assert_eq!(
            ids(&listed),
            vec!["local-review-tee-dup-45", "local-review-fresh-pr42"]
        );
        let r42 = listed
            .iter()
            .find(|r| r.run_id == "local-review-fresh-pr42")
            .unwrap();
        assert_eq!(r42.repo.as_deref(), Some("owner/repo"));
        assert_eq!(r42.pull_request, Some(42));
        assert_eq!(r42.head_sha.as_deref(), Some("deadbeef"));

        let r45 = listed
            .iter()
            .find(|r| r.run_id == "local-review-tee-dup-45")
            .unwrap();
        assert_eq!(r45.repo.as_deref(), Some("owner/repo"));
        assert_eq!(r45.pull_request, Some(45));
        assert_eq!(r45.head_sha.as_deref(), Some("feedface"));

        for rejected in [
            "local-review-prior-other-pr",
            "local-review-prior-ambig-1",
            "local-review-fresh-ambig-2",
            "local-review-prior-47",
            "local-review-fresh-47",
        ] {
            let err = review_page_with(&gm, &session.path, rejected, &PageRequest::default(), 10)
                .unwrap_err();
            assert!(
                matches!(err, TranscriptError::ReviewNotFound),
                "unexpectedly authorized {rejected}: {err:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn omp_single_async_result_with_saved_batch_log_in_stdout_recovers_review() {
        let mut session = Fixture::new("review-omp-single-async-with-batch-stdout");
        session.user("run background review whose stdout also prints a saved batch notice");
        session.assistant(
            vec![call(
                "c1",
                "bash",
                None,
                json!({"command": "cat /tmp/old-batch.txt; gitmoot review request --repo owner/repo --pr 77 --head-sha 7777aaaa"}),
            )],
            "toolUse",
        );
        let ms1 = session.ms(1);
        session.push(json!({
            "type": "message",
            "message": {
                "role": "toolResult",
                "toolCallId": "c1",
                "toolName": "bash",
                "isError": false,
                "content": [text("[backgrounded as bg_single_1, killed at 3600s total; result arrives as follow-up; never poll]")],
                "details": {"async": {"state": "running", "jobId": "bg_single_1", "type": "bash"}},
                "timestamp": ms1,
            }
        }));
        session.push(json!({
            "type": "custom_message",
            "customType": "async-result",
            "display": true,
            "content": "<system-notice>\nBackground job bg_single_1 (cat /tmp/old-batch.txt; gitmoot review request ...) has completed.\nResume your work using the result below.\n2 background jobs have completed.\n\n── Job old_1 (echo a) ──\ndone a\n── Job old_2 (echo b) ──\ndone b\nwatch: gitmoot run watch local-review-single-after-batch-77\n</system-notice>",
            "details": {"jobs": [{"jobId": "bg_single_1", "type": "bash", "status": "completed", "durationMs": 450}]},
        }));

        let (runner, _) = fake(&[], "");
        let gm = gitmoot(runner, "omp-single-async-with-batch-stdout");
        let listed = reviews(&session, &gm);
        assert_eq!(ids(&listed), vec!["local-review-single-after-batch-77"]);
        assert_eq!(listed[0].repo.as_deref(), Some("owner/repo"));
        assert_eq!(listed[0].pull_request, Some(77));
        assert_eq!(listed[0].head_sha.as_deref(), Some("7777aaaa"));
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn omp_index_prefilter_admits_per_char_ansi_colored_run_line() {
        let mut session = Fixture::new("review-prefilter-per-char-ansi");
        session.user("request reviews with per-character ansi coloring");
        bash(
            &mut session,
            "c1",
            "gitmoot review request --repo owner/repo --pr 88 --head-sha 8888bbbb",
            "\x1b[32mr\x1b[0m\x1b[32mu\x1b[0m\x1b[32mn\x1b[0m\x1b[32m:\x1b[0m local-review-per-char-ansi-88 (queued)\n",
        );
        bash(
            &mut session,
            "c2",
            "gitmoot review request --repo owner/repo --pr 89 --head-sha 9999cccc",
            "\x1b[36mw\x1b[0m\x1b[36ma\x1b[0m\x1b[36mt\x1b[0m\x1b[36mc\x1b[0m\x1b[36mh\x1b[0m\x1b[36m:\x1b[0m \x1b[33mg\x1b[0mitmoot run \x1b[33mw\x1b[0match local-review-per-char-watch-89\n",
        );
        bash(
            &mut session,
            "c3",
            "gitmoot review request --repo owner/repo --pr 90 --head-sha aaaabbbb",
            "\x1b[35mn\x1b[0m\x1b[35me\x1b[0m\x1b[35mx\x1b[0m\x1b[35mt\x1b[0m\x1b[35m:\x1b[0m \x1b[33mg\x1b[0mitmoot run \x1b[33mw\x1b[0match local-review-per-char-next-90\n",
        );

        let (runner, _) = fake(&[], "");
        let gm = gitmoot(runner, "prefilter-per-char-ansi");
        let listed = reviews(&session, &gm);
        assert_eq!(
            ids(&listed),
            vec![
                "local-review-per-char-next-90",
                "local-review-per-char-watch-89",
                "local-review-per-char-ansi-88",
            ]
        );
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn settled_historical_async_review_does_not_decode_later_unrelated_async_notices() {
        let mut session = Fixture::new("review-async-lazy-decode");
        session.user("launch one background review that settles, then unrelated async jobs");
        session.assistant(
            vec![call(
                "c1",
                "bash",
                None,
                json!({"command": "gitmoot review request --repo owner/repo --pr 91 --head-sha 12345678"}),
            )],
            "toolUse",
        );
        let ms1 = session.ms(1);
        session.push(json!({
            "type": "message",
            "message": {
                "role": "toolResult",
                "toolCallId": "c1",
                "toolName": "bash",
                "isError": false,
                "content": [text("[backgrounded as bg_rev_1, killed at 3600s total]")],
                "details": {"async": {"state": "running", "jobId": "bg_rev_1", "type": "bash"}},
                "timestamp": ms1,
            }
        }));
        session.push(json!({
            "type": "custom_message",
            "customType": "async-result",
            "display": true,
            "content": "<system-notice>\nBackground job bg_rev_1 (gitmoot review request ...) has completed.\nResume your work using the result below.\nrun: local-review-settled-91 (queued)\n</system-notice>",
            "details": {"jobs": [{"jobId": "bg_rev_1", "type": "bash", "status": "completed", "durationMs": 200}]},
        }));
        // Later unrelated subagent/bash async notices after bg_rev_1 settled.
        for i in 0..5 {
            session.push(json!({
                "type": "custom_message",
                "customType": "async-result",
                "display": true,
                "content": format!("<system-notice>\nBackground job sub_{i} (task) has completed.\nResume your work using the result below.\nok\n</system-notice>"),
                "details": {"jobs": [{"jobId": format!("sub_{i}"), "type": "task", "status": "completed", "durationMs": 50}]},
            }));
        }

        let (reqs, cached_async_count) = with_index(&session.path, |view| {
            let reqs = view.review_requests()?;
            let cached = view.index.review_cache.borrow().by_async_result.len();
            Ok((reqs, cached))
        })
        .unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].run_id, "local-review-settled-91");
        assert_eq!(
            cached_async_count, 1,
            "cold scan must decode only the async notice while a review job was pending"
        );
    }

    #[test]
    fn redirected_stdout_and_untaken_branch_never_supply_receipt_slot() {
        let mut session = Fixture::new("review-redirect-and-branch");
        session.user("verify stdout redirections and untaken if/else branches fail closed");

        // Redirected stdout (`>`, `1>`, `&>`, `>>`) must never supply a matching
        // stdout producer for a subsequent `cat old.json`.
        for (idx, (call_id, cmd, run_id)) in [
            (
                "c1",
                "gitmoot review request --repo owner/repo --pr 42 --head-sha deadbeef --json > /tmp/out; cat /tmp/old.json",
                "local-review-redir-gt-42",
            ),
            (
                "c2",
                "gitmoot review request --repo owner/repo --pr 43 --json 1>/tmp/out; cat /tmp/old.json",
                "local-review-redir-1gt-43",
            ),
            (
                "c3",
                "gitmoot review request --repo owner/repo --pr 44 --json &>/dev/null; cat /tmp/old.json",
                "local-review-redir-amp-44",
            ),
            (
                "c4",
                "gitmoot review request --repo owner/repo --pr 45 --json >> /tmp/out; cat /tmp/old.json",
                "local-review-redir-append-45",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let pr = 42 + idx as u64;
            bash(
                &mut session,
                call_id,
                cmd,
                &format!(
                    "{{\"state\":\"dispatched\",\"run_id\":\"{run_id}\",\"repo\":\"owner/repo\",\"pull_request\":{pr}}}\n"
                ),
            );
        }

        // Untaken `else` branch must not supply a slot for a saved receipt when
        // both mutually exclusive branches appear in stdout.
        bash(
            &mut session,
            "c5",
            "cat /tmp/prior47.json; if true; then gitmoot review request --repo owner/repo --pr 46 --json; else gitmoot review request --repo owner/repo --pr 47 --json; fi",
            "{\"state\":\"dispatched\",\"run_id\":\"local-review-prior-branch-47\",\"repo\":\"owner/repo\",\"pull_request\":47}\n{\"state\":\"dispatched\",\"run_id\":\"local-review-fresh-branch-46\",\"repo\":\"owner/repo\",\"pull_request\":46}\n",
        );

        // Controls: stderr-only redirections (`2>&1`, `2>/dev/null`) and a
        // single taken `if`/`else` branch MUST still be admitted.
        bash(
            &mut session,
            "c6",
            "gitmoot review request --repo owner/repo --pr 48 --head-sha 12345678 --json 2>&1",
            "{\"state\":\"dispatched\",\"run_id\":\"local-review-stderr-2and1-48\",\"repo\":\"owner/repo\",\"pull_request\":48}\n",
        );
        bash(
            &mut session,
            "c7",
            "gitmoot review request --repo owner/repo --pr 49 --head-sha 87654321 --json 2>/dev/null",
            "{\"state\":\"dispatched\",\"run_id\":\"local-review-stderr-devnull-49\",\"repo\":\"owner/repo\",\"pull_request\":49}\n",
        );
        bash(
            &mut session,
            "c8",
            "if true; then gitmoot review request --repo owner/repo --pr 50 --json; else gitmoot review request --repo owner/repo --pr 51 --json; fi",
            "{\"state\":\"dispatched\",\"run_id\":\"local-review-single-branch-50\",\"repo\":\"owner/repo\",\"pull_request\":50}\n",
        );

        let (runner, _) = fake(&[], "");
        let gm = gitmoot(runner, "redirect-and-branch");
        let listed = reviews(&session, &gm);
        assert_eq!(
            ids(&listed),
            vec![
                "local-review-single-branch-50",
                "local-review-stderr-devnull-49",
                "local-review-stderr-2and1-48",
            ]
        );
        for rejected in [
            "local-review-redir-gt-42",
            "local-review-redir-1gt-43",
            "local-review-redir-amp-44",
            "local-review-redir-append-45",
            "local-review-prior-branch-47",
            "local-review-fresh-branch-46",
        ] {
            let err = review_page_with(&gm, &session.path, rejected, &PageRequest::default(), 10)
                .unwrap_err();
            assert!(
                matches!(err, TranscriptError::ReviewNotFound),
                "unexpectedly authorized {rejected}: {err:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn shell_loop_json_review_request_keeps_all_emitted_receipts() {
        let mut session = Fixture::new("review-shell-loop-json");
        session.user("dispatch multiple reviews in a shell for loop");
        bash(
            &mut session,
            "c1",
            "for pr in 1 2 3; do gitmoot review request --pr $pr --json; done",
            concat!(
                "{\"state\":\"dispatched\",\"run_id\":\"local-review-loop-1\",\"repo\":\"owner/repo\",\"pull_request\":1}\n",
                "{\"state\":\"dispatched\",\"run_id\":\"local-review-loop-2\",\"repo\":\"owner/repo\",\"pull_request\":2}\n",
                "{\"state\":\"dispatched\",\"run_id\":\"local-review-loop-3\",\"repo\":\"owner/repo\",\"pull_request\":3}\n",
            ),
        );
        bash(
            &mut session,
            "c2",
            "for pr in 42 43; do\n  gitmoot review request --repo owner/repo --pr \"$pr\" --json\ndone",
            concat!(
                "{\"state\":\"dispatched\",\"run_id\":\"local-review-mloop-42\",\"pull_request\":42}\n",
                "{\"state\":\"dispatched\",\"run_id\":\"local-review-mloop-43\",\"pull_request\":43}\n",
            ),
        );

        let (runner, _) = fake(&[], "");
        let gm = gitmoot(runner, "shell-loop-json");
        let listed = reviews(&session, &gm);
        assert_eq!(
            ids(&listed),
            vec![
                "local-review-mloop-43",
                "local-review-mloop-42",
                "local-review-loop-3",
                "local-review-loop-2",
                "local-review-loop-1",
            ]
        );
        let r42 = listed
            .iter()
            .find(|r| r.run_id == "local-review-mloop-42")
            .unwrap();
        assert_eq!(r42.repo.as_deref(), Some("owner/repo"));
        assert_eq!(r42.pull_request, Some(42));
        let r43 = listed
            .iter()
            .find(|r| r.run_id == "local-review-mloop-43")
            .unwrap();
        assert_eq!(r43.repo.as_deref(), Some("owner/repo"));
        assert_eq!(r43.pull_request, Some(43));
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn ambiguous_json_target_does_not_drop_independent_valid_receipt() {
        let mut session = Fixture::new("review-partial-ambiguity");
        session.user("one ambiguous PR target must not drop an unrelated valid PR receipt");
        bash(
            &mut session,
            "c1",
            "cat /tmp/prior43.json; gitmoot review request --repo owner/repo --pr 43 --json; gitmoot review request --repo owner/repo --pr 42 --json",
            concat!(
                "{\"state\":\"dispatched\",\"run_id\":\"local-review-prior-43\",\"repo\":\"owner/repo\",\"pull_request\":43}\n",
                "{\"state\":\"dispatched\",\"run_id\":\"local-review-fresh-43\",\"repo\":\"owner/repo\",\"pull_request\":43}\n",
                "{\"state\":\"dispatched\",\"run_id\":\"local-review-fresh-42\",\"repo\":\"owner/repo\",\"pull_request\":42}\n",
            ),
        );

        let (runner, _) = fake(&[], "");
        let gm = gitmoot(runner, "partial-ambiguity");
        let listed = reviews(&session, &gm);
        assert_eq!(ids(&listed), vec!["local-review-fresh-42"]);
        assert_eq!(listed[0].repo.as_deref(), Some("owner/repo"));
        assert_eq!(listed[0].pull_request, Some(42));
        for rejected in ["local-review-prior-43", "local-review-fresh-43"] {
            let err = review_page_with(&gm, &session.path, rejected, &PageRequest::default(), 10)
                .unwrap_err();
            assert!(
                matches!(err, TranscriptError::ReviewNotFound),
                "unexpectedly authorized {rejected}: {err:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn omp_batch_async_result_stops_at_unlisted_job_header() {
        let mut session = Fixture::new("review-omp-batch-unlisted-header");
        session.user("batch async completion whose job stdout prints a saved batch header");
        session.assistant(
            vec![call(
                "c1",
                "bash",
                None,
                json!({"command": "gitmoot review request --repo owner/repo --pr 78 --head-sha 7878aaaa; cat /tmp/old-batch.txt"}),
            )],
            "toolUse",
        );
        let ms1 = session.ms(1);
        session.push(json!({
            "type": "message",
            "message": {
                "role": "toolResult",
                "toolCallId": "c1",
                "toolName": "bash",
                "isError": false,
                "content": [text("[backgrounded as bg_batch_1, killed at 3600s total]")],
                "details": {"async": {"state": "running", "jobId": "bg_batch_1", "type": "bash"}},
                "timestamp": ms1,
            }
        }));
        session.push(json!({
            "type": "custom_message",
            "customType": "async-result",
            "display": true,
            "content": "<system-notice>\n2 background jobs have completed.\n\n── Job bg_batch_1 (gitmoot review request ...; cat /tmp/old-batch.txt) ──\nrun: local-review-batch-fresh-78 (queued)\n── Job old_unlisted_99 (gitmoot review request --repo owner/repo --pr 99) ──\nwatch: gitmoot run watch local-review-unlisted-old-99\n── Job bg_batch_2 (echo ok) ──\nok\n</system-notice>",
            "details": {
                "jobs": [
                    {"jobId": "bg_batch_1", "type": "bash", "status": "completed", "durationMs": 450},
                    {"jobId": "bg_batch_2", "type": "bash", "status": "completed", "durationMs": 50}
                ]
            },
        }));

        let (runner, _) = fake(&[], "");
        let gm = gitmoot(runner, "omp-batch-unlisted-header");
        let listed = reviews(&session, &gm);
        assert_eq!(ids(&listed), vec!["local-review-batch-fresh-78"]);
        assert_eq!(listed[0].repo.as_deref(), Some("owner/repo"));
        assert_eq!(listed[0].pull_request, Some(78));
        assert_eq!(listed[0].head_sha.as_deref(), Some("7878aaaa"));
        let err = review_page_with(
            &gm,
            &session.path,
            "local-review-unlisted-old-99",
            &PageRequest::default(),
            10,
        )
        .unwrap_err();
        assert!(matches!(err, TranscriptError::ReviewNotFound));
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn omp_index_prefilter_admits_json_unicode_escaped_run_marker() {
        let mut session = Fixture::new("review-prefilter-json-escape");
        session.user("request review whose JSONL encodes colon as unicode escape");
        bash(
            &mut session,
            "c1",
            "gitmoot review request --repo owner/repo --pr 92 --head-sha 9292abcd",
            "\x1b[31mrun:\x1b[0m local-review-json-esc-92 (queued)\n",
        );
        // Rewrite the serialized JSONL so `:` in the colored `run:` marker is
        // encoded as a valid JSON unicode escape (`\u003a`).
        let raw = std::fs::read_to_string(&session.path).unwrap();
        let rewritten = raw.replace("run:", "run\\u003a");
        assert_ne!(raw, rewritten);
        std::fs::write(&session.path, rewritten).unwrap();

        let (runner, _) = fake(&[], "");
        let gm = gitmoot(runner, "prefilter-json-escape");
        let listed = reviews(&session, &gm);
        assert_eq!(ids(&listed), vec!["local-review-json-esc-92"]);
        assert_eq!(listed[0].pull_request, Some(92));
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    type MessageRunnerFn =
        Box<dyn Fn(&[&str], Duration, RunEnv<'_>) -> io::Result<Vec<u8>> + Send + Sync>;

    struct MessageRunner {
        result: MessageRunnerFn,
    }

    impl Runner for MessageRunner {
        fn run(&self, args: &[&str], timeout: Duration) -> io::Result<Vec<u8>> {
            (self.result)(args, timeout, RunEnv::default())
        }

        fn run_with_env(
            &self,
            args: &[&str],
            timeout: Duration,
            env: RunEnv<'_>,
        ) -> io::Result<Vec<u8>> {
            (self.result)(args, timeout, env)
        }
    }

    #[test]
    fn show_message_validates_id() {
        let runner = MessageRunner {
            result: Box::new(|_, _, _| panic!("runner must not be called for invalid id")),
        };
        for bad in [
            "",
            "abc",
            "-1",
            "42 ",
            " 42",
            "42/foo",
            "42;rm",
            "123456789012345678901", // 21 digits
        ] {
            let err = show_message_with(&runner, Some("w1:p1"), bad).unwrap_err();
            assert_eq!(err.code(), "invalid_params", "id={bad:?}");
            let err = show_message_with(&runner, None, bad).unwrap_err();
            assert_eq!(err.code(), "invalid_params", "unknown pane id={bad:?}");
        }
    }

    #[test]
    fn show_message_returns_unavailable_for_unknown_id() {
        let runner = MessageRunner {
            result: Box::new(|_, _, _| panic!("runner must not be called without a known pane")),
        };
        for pane in [None, Some("")] {
            let err = show_message_with(&runner, pane, "704919").unwrap_err();
            assert_eq!(err.code(), "gitmoot_message_unavailable");
            assert!(err.to_string().contains("open the agent's chat again"));
        }
    }

    #[test]
    fn show_message_success_and_size_cap() {
        let big = "a".repeat(MAX_MESSAGE_BYTES + 1024);
        let payload = json!({
            "id": 702409,
            "thread_id": 702400,
            "reply_to": 702401,
            "from": "jarvis",
            "to": "herdr-app",
            "message": big,
            "created_at": "2026-12-20T12:00:00Z",
            "kind": "message",
        });
        let runner = MessageRunner {
            result: Box::new(move |args, _timeout, env| {
                assert_eq!(args, &["message", "show", "702409", "--json"]);
                assert_eq!(
                    env.set,
                    &[(
                        crate::integration::HERDR_PANE_ID_ENV_VAR,
                        "w6536a4e5b44342:p9Z"
                    )]
                );
                assert_eq!(env.remove, &[GITMOOT_ORG_ROLE_ENV_VAR]);
                Ok(payload.to_string().into_bytes())
            }),
        };
        let msg = show_message_with(&runner, Some("w6536a4e5b44342:p9Z"), "702409").unwrap();
        assert_eq!(msg.id, "702409");
        assert_eq!(msg.thread_id.as_deref(), Some("702400"));
        assert_eq!(msg.reply_to.as_deref(), Some("702401"));
        assert_eq!(msg.from, "jarvis");
        assert_eq!(msg.to, "herdr-app");
        assert_eq!(msg.created_at, "2026-12-20T12:00:00Z");
        assert_eq!(msg.kind, "message");
        assert_eq!(msg.message.len(), MAX_MESSAGE_BYTES);
    }

    #[test]
    fn show_message_omits_zero_thread_and_reply_to() {
        let payload = json!({
            "id": 42,
            "thread_id": 0,
            "from": "owner",
            "to": "jarvis",
            "message": "hello",
            "created_at": "2026-12-20T12:00:00Z",
            "kind": "message",
        });
        let runner = MessageRunner {
            result: Box::new(move |_, _, _| Ok(payload.to_string().into_bytes())),
        };
        let msg = show_message_with(&runner, Some("w1:p1"), "42").unwrap();
        assert_eq!(msg.id, "42");
        assert_eq!(msg.thread_id, None);
        assert_eq!(msg.reply_to, None);
        assert_eq!(msg.message, "hello");
    }

    #[test]
    fn show_message_maps_missing_not_found_and_timeout() {
        let missing = Missing;
        let err = show_message_with(&missing, Some("w1:p1"), "42").unwrap_err();
        assert_eq!(err.code(), "gitmoot_missing");

        let not_found = MessageRunner {
            result: Box::new(|_, _, _| Err(io::Error::other(MessageNotFound))),
        };
        let err = show_message_with(&not_found, Some("w1:p1"), "42").unwrap_err();
        assert_eq!(err.code(), "gitmoot_message_not_found");

        let timed_out = MessageRunner {
            result: Box::new(|_, _, _| Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"))),
        };
        let err = show_message_with(&timed_out, Some("w1:p1"), "42").unwrap_err();
        assert_eq!(err.code(), "gitmoot_failed");

        let failed = MessageRunner {
            result: Box::new(|_, _, _| Err(io::Error::other("gitmoot exited with exit status: 1"))),
        };
        let err = show_message_with(&failed, Some("w1:p1"), "42").unwrap_err();
        assert_eq!(err.code(), "gitmoot_failed");
    }

    #[cfg(unix)]
    #[test]
    fn cli_runner_maps_not_found_stderr_for_show_message() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir =
            std::env::temp_dir().join(format!("herdr-gitmoot-msg-cli-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("fake-gitmoot");
        std::fs::write(
            &script,
            "#!/bin/sh\necho 'message: message not found or not visible to this role' >&2\nexit 1\n",
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let cli = Cli(script);
        let err = show_message_with(&cli, Some("w1:p1"), "999999").unwrap_err();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(err.code(), "gitmoot_message_not_found");
    }

    #[test]
    fn show_message_maps_exit_zero_not_visible_text_to_not_found() {
        let not_visible = MessageRunner {
            result: Box::new(|_, _, _| {
                Ok(b"message: message not found or not visible to this role\n".to_vec())
            }),
        };
        let err = show_message_with(&not_visible, Some("w1:p1"), "704919").unwrap_err();
        assert_eq!(err.code(), "gitmoot_message_not_found");
    }

    #[cfg(unix)]
    #[test]
    fn cli_runner_surfaces_first_stderr_line_on_failure() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = std::env::temp_dir().join(format!(
            "herdr-gitmoot-msg-stderr-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("fake-gitmoot");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf 'message: sender role unavailable; set GITMOOT_ORG_ROLE or use --role\\nsecond line\\n' >&2\nexit 1\n",
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let cli = Cli(script);
        let err = show_message_with(&cli, Some("w1:p1"), "704919").unwrap_err();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(err.code(), "gitmoot_failed");
        assert_eq!(
            err.to_string(),
            "message: sender role unavailable; set GITMOOT_ORG_ROLE or use --role"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cli_runner_sets_pane_id_and_unsets_org_role() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir =
            std::env::temp_dir().join(format!("herdr-gitmoot-msg-env-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("fake-gitmoot");
        std::fs::write(
            &script,
            "#!/bin/sh\nif [ \"${GITMOOT_ORG_ROLE+set}\" = \"set\" ]; then echo \"unexpected GITMOOT_ORG_ROLE=$GITMOOT_ORG_ROLE\" >&2; exit 1; fi\nprintf '{\"id\":704919,\"from\":\"jarvis\",\"to\":\"herdr-app\",\"message\":\"pane=%s\",\"created_at\":\"2026-12-20T12:00:00Z\",\"kind\":\"message\"}\\n' \"$HERDR_PANE_ID\"\n",
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let cli = Cli(script);
        let msg = show_message_with(&cli, Some("w6536a4e5b44342:p9Z"), "704919").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(msg.message, "pane=w6536a4e5b44342:p9Z");
    }

    #[test]
    fn message_panes_records_notes_and_evicts_oldest() {
        let mut panes = MessagePanes::with_capacity(2);
        let note = |ids: &[&str]| TranscriptEntry::Note {
            id: "n1".into(),
            ts_ms: 1,
            source: crate::api::schema::TranscriptNoteSource::Gitmoot,
            title: "note".into(),
            from: None,
            body: "note".into(),
            message_ids: ids.iter().map(|s| (*s).to_owned()).collect(),
            job_statuses: Vec::new(),
        };
        panes.remember_entries("w1:p1", &[note(&["100", "bad-id", "101"])]);
        assert_eq!(panes.get("100").as_deref(), Some("w1:p1"));
        assert_eq!(panes.get("101").as_deref(), Some("w1:p1"));
        assert_eq!(panes.get("bad-id"), None);

        // Refresh 100 so 101 becomes oldest, then insert 102 -> 101 is evicted.
        panes.remember_entries("w1:p2", &[note(&["100"])]);
        panes.remember_entries("w1:p3", &[note(&["102"])]);
        assert_eq!(panes.get("100").as_deref(), Some("w1:p2"));
        assert_eq!(panes.get("101"), None);
        assert_eq!(panes.get("102").as_deref(), Some("w1:p3"));
    }

    #[test]
    fn message_panes_note_wins_over_sent_step_in_either_order() {
        let recipient_note = TranscriptEntry::Note {
            id: "n1".into(),
            ts_ms: 1,
            source: crate::api::schema::TranscriptNoteSource::Gitmoot,
            title: "message from alpha".into(),
            from: Some("alpha".into()),
            body: "hi".into(),
            message_ids: vec!["990011".into()],
            job_statuses: Vec::new(),
        };
        let sender_step = TranscriptEntry::Step {
            id: "a1:c1".into(),
            ts_ms: 1,
            tool: "bash".into(),
            intent: "Send message".into(),
            status: crate::api::schema::TranscriptStepStatus::Ok,
            detail: Some("GITMOOT_ORG_ROLE=alpha gitmoot message send beta 'hi'".into()),
            messages_sent: vec![TranscriptSentMessage {
                id: "990011".into(),
                to: "beta".into(),
                reply_to: None,
                text: Some("hi".into()),
                text_truncated: false,
            }],
        };

        // Recipient page loaded first, then sender page.
        let mut panes = MessagePanes::with_capacity(8);
        panes.remember_entries("paneB", std::slice::from_ref(&recipient_note));
        assert_eq!(panes.get("990011").as_deref(), Some("paneB"));
        panes.remember_entries("paneA", std::slice::from_ref(&sender_step));
        assert_eq!(panes.get("990011").as_deref(), Some("paneB"));

        // Sender page loaded first, then recipient page.
        let mut panes = MessagePanes::with_capacity(8);
        panes.remember_entries("paneA", &[sender_step]);
        assert_eq!(panes.get("990011").as_deref(), Some("paneA"));
        panes.remember_entries("paneB", &[recipient_note]);
        assert_eq!(panes.get("990011").as_deref(), Some("paneB"));
    }

    struct TrackingRunner {
        shows: Mutex<HashMap<String, Value>>,
        exports: Mutex<HashMap<String, Vec<Reply>>>,
        delay: Duration,
        export_calls: Arc<AtomicUsize>,
        active_exports: Arc<AtomicUsize>,
        max_active_exports: Arc<AtomicUsize>,
    }

    impl TrackingRunner {
        fn new(
            shows: &[(&str, Value)],
            exports: &[(&str, Vec<Reply>)],
            delay: Duration,
        ) -> Arc<Self> {
            Arc::new(Self {
                shows: Mutex::new(
                    shows
                        .iter()
                        .map(|(id, v)| ((*id).to_owned(), v.clone()))
                        .collect(),
                ),
                exports: Mutex::new(
                    exports
                        .iter()
                        .map(|(id, replies)| ((*id).to_owned(), replies.clone()))
                        .collect(),
                ),
                delay,
                export_calls: Arc::new(AtomicUsize::new(0)),
                active_exports: Arc::new(AtomicUsize::new(0)),
                max_active_exports: Arc::new(AtomicUsize::new(0)),
            })
        }
    }

    struct SharedRunner(Arc<TrackingRunner>);

    impl Runner for SharedRunner {
        fn run(&self, args: &[&str], _timeout: Duration) -> io::Result<Vec<u8>> {
            match args {
                ["run", "show", id, "--json"] => lock(&self.0.shows)
                    .get(*id)
                    .map(|show| show.to_string().into_bytes())
                    .ok_or_else(|| io::Error::other("no such run")),
                ["run", "transcript", id, "--export", "jsonl"] => {
                    self.0.export_calls.fetch_add(1, Ordering::SeqCst);
                    let cur = self.0.active_exports.fetch_add(1, Ordering::SeqCst) + 1;
                    self.0.max_active_exports.fetch_max(cur, Ordering::SeqCst);
                    if !self.0.delay.is_zero() {
                        std::thread::sleep(self.0.delay);
                    }
                    let reply = {
                        let mut map = lock(&self.0.exports);
                        let list = map.get_mut(*id).expect("configured export reply");
                        if list.len() > 1 {
                            list.remove(0)
                        } else {
                            list[0].clone()
                        }
                    };
                    self.0.active_exports.fetch_sub(1, Ordering::SeqCst);
                    match reply {
                        Reply::Out(out) => Ok(out.into_bytes()),
                        Reply::Fails => {
                            Err(io::Error::new(io::ErrorKind::TimedOut, "export timed out"))
                        }
                        Reply::Absent => Err(io::Error::other(NoTranscript)),
                    }
                }
                _ => Err(io::Error::other("unexpected call")),
            }
        }
    }

    #[test]
    fn no_export_without_a_viewer() {
        let mut session = Fixture::new("review-no-export-no-viewer");
        session.user("review them");
        request(&mut session, "c1", "run-done-1");
        request(&mut session, "c2", "run-done-2");
        request(&mut session, "c3", "run-live");
        let tracker = TrackingRunner::new(
            &[
                (
                    "run-done-1",
                    show("succeeded", json!({"result": {"decision": "approved"}})),
                ),
                (
                    "run-done-2",
                    show(
                        "succeeded",
                        json!({"result": {"decision": "changes_requested"}}),
                    ),
                ),
                ("run-live", show("running", json!({}))),
            ],
            &[
                ("run-done-1", vec![Reply::Out(message("v1"))]),
                ("run-done-2", vec![Reply::Out(message("v2"))]),
                ("run-live", vec![Reply::Out(message("live"))]),
            ],
            Duration::ZERO,
        );
        let gm = gitmoot(Box::new(SharedRunner(Arc::clone(&tracker))), "no-viewer");

        // Listing reviews (page load / background_work) must never spawn exports.
        let listed = reviews(&session, &gm);
        assert_eq!(listed.len(), 3);
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 0);
        assert!(listed.iter().all(|r| r.has_transcript));

        // Repeated polling still spawns zero exports while nobody opens a review.
        let _ = reviews(&session, &gm);
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 0);
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn concurrent_viewers_never_run_two_exports_at_once() {
        let mut session = Fixture::new("review-single-export-concurrency");
        session.user("review four");
        let run_ids = ["run-c0", "run-c1", "run-c2", "run-c3"];
        for (i, id) in run_ids.iter().enumerate() {
            request(&mut session, &format!("c{i}"), id);
        }
        let approved = show("succeeded", json!({"result": {"decision": "approved"}}));
        let tracker = TrackingRunner::new(
            &run_ids
                .iter()
                .map(|id| (*id, approved.clone()))
                .collect::<Vec<_>>(),
            &run_ids
                .iter()
                .map(|id| (*id, vec![Reply::Out(message(id))]))
                .collect::<Vec<_>>(),
            Duration::from_millis(60),
        );
        let gm = gitmoot(
            Box::new(SharedRunner(Arc::clone(&tracker))),
            "single-concurrency",
        );

        let barrier = Arc::new(std::sync::Barrier::new(run_ids.len()));
        let handles: Vec<_> = run_ids
            .iter()
            .map(|&id| {
                let gm = Arc::clone(&gm);
                let path = session.path.clone();
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    review_page_with(&gm, &path, id, &PageRequest::default(), 50)
                })
            })
            .collect();

        for handle in handles {
            let page = handle.join().expect("viewer thread panicked");
            assert!(page.is_ok(), "viewer failed: {:?}", page.err());
        }
        assert_eq!(tracker.max_active_exports.load(Ordering::SeqCst), 1);
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), run_ids.len());
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn finished_review_opened_twice_exports_once() {
        let mut session = Fixture::new("review-finished-once");
        session.user("review it");
        request(&mut session, "c1", "run-done");
        let tracker = TrackingRunner::new(
            &[(
                "run-done",
                show("succeeded", json!({"result": {"decision": "approved"}})),
            )],
            &[("run-done", vec![Reply::Out(message("final verdict"))])],
            Duration::ZERO,
        );
        let gm = gitmoot(
            Box::new(SharedRunner(Arc::clone(&tracker))),
            "finished-once",
        );

        let first =
            review_page_with(&gm, &session.path, "run-done", &PageRequest::default(), 50).unwrap();
        assert!(!first.entries.is_empty());
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 1);

        // Even well past TRANSCRIPT_REFRESH, reopening a finished review hits cache.
        gm.age_export_for_test("run-done", TRANSCRIPT_REFRESH * 10);
        let second =
            review_page_with(&gm, &session.path, "run-done", &PageRequest::default(), 50).unwrap();
        assert!(!second.entries.is_empty());
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 1);
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn running_review_updates_while_watched_and_stops_when_unwatched() {
        let mut session = Fixture::new("review-running-watched");
        session.user("review live");
        request(&mut session, "c1", "run-live");
        let tracker = TrackingRunner::new(
            &[("run-live", show("running", json!({})))],
            &[(
                "run-live",
                vec![
                    Reply::Out(message("step 1")),
                    Reply::Out(message("step 2")),
                    Reply::Out(message("step 2")),
                ],
            )],
            Duration::ZERO,
        );
        let gm = gitmoot(
            Box::new(SharedRunner(Arc::clone(&tracker))),
            "running-watched",
        );

        // Unwatched: listing never exports.
        let _ = reviews(&session, &gm);
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 0);

        // Viewer opens: first export.
        let p1 =
            review_page_with(&gm, &session.path, "run-live", &PageRequest::default(), 50).unwrap();
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 1);
        assert!(format!("{:?}", p1.entries).contains("step 1"));

        // Immediate poll before refresh interval: no export.
        let _ =
            review_page_with(&gm, &session.path, "run-live", &PageRequest::default(), 50).unwrap();
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 1);

        // Watched past TRANSCRIPT_REFRESH: re-exports and picks up "step 2".
        gm.age_export_for_test("run-live", TRANSCRIPT_REFRESH);
        let p2 =
            review_page_with(&gm, &session.path, "run-live", &PageRequest::default(), 50).unwrap();
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 2);
        assert!(format!("{:?}", p2.entries).contains("step 2"));

        // Watched past TRANSCRIPT_REFRESH again with unchanged output: exports once
        // and backs off so the next TRANSCRIPT_REFRESH interval does not re-export.
        gm.age_export_for_test("run-live", TRANSCRIPT_REFRESH);
        let _ =
            review_page_with(&gm, &session.path, "run-live", &PageRequest::default(), 50).unwrap();
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 3);
        gm.age_export_for_test("run-live", TRANSCRIPT_REFRESH);
        let _ =
            review_page_with(&gm, &session.path, "run-live", &PageRequest::default(), 50).unwrap();
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 3);

        // Viewer stops watching: even after aging and finishing, listing never exports.
        gm.age_export_for_test("run-live", MAX_TRANSCRIPT_REFRESH * 2);
        lock(&tracker.shows).insert(
            "run-live".to_owned(),
            show("succeeded", json!({"result": {"decision": "approved"}})),
        );
        if let Some(slot) = lock(&gm.runs).slots.get_mut("run-live") {
            slot.attempted = Some(Instant::now() - STATUS_REFRESH);
        }
        let _ = reviews(&session, &gm);
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 3);
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn failed_or_timed_out_export_does_not_wedge_the_queue() {
        let mut session = Fixture::new("review-timeout-no-wedge");
        session.user("review three");
        request(&mut session, "c1", "run-fail");
        request(&mut session, "c2", "run-ok");
        request(&mut session, "c3", "run-after");
        let approved = show("succeeded", json!({"result": {"decision": "approved"}}));
        let tracker = TrackingRunner::new(
            &[
                ("run-fail", approved.clone()),
                ("run-ok", approved.clone()),
                ("run-after", approved),
            ],
            &[
                ("run-fail", vec![Reply::Fails]),
                ("run-ok", vec![Reply::Out(message("ok"))]),
                ("run-after", vec![Reply::Out(message("after"))]),
            ],
            Duration::from_millis(50),
        );
        let gm = gitmoot(
            Box::new(SharedRunner(Arc::clone(&tracker))),
            "timeout-no-wedge",
        );

        let barrier = Arc::new(std::sync::Barrier::new(2));
        let gm1 = Arc::clone(&gm);
        let p1 = session.path.clone();
        let b1 = Arc::clone(&barrier);
        let t1 = std::thread::spawn(move || {
            b1.wait();
            review_page_with(&gm1, &p1, "run-fail", &PageRequest::default(), 50)
        });
        let gm2 = Arc::clone(&gm);
        let p2 = session.path.clone();
        let b2 = Arc::clone(&barrier);
        let t2 = std::thread::spawn(move || {
            b2.wait();
            review_page_with(&gm2, &p2, "run-ok", &PageRequest::default(), 50)
        });

        let r1 = t1.join().expect("t1");
        let r2 = t2.join().expect("t2");
        assert!(matches!(r1, Err(TranscriptError::ReviewUnavailable(_))));
        assert!(
            r2.is_ok(),
            "queued viewer failed after timeout: {:?}",
            r2.err()
        );
        assert_eq!(tracker.max_active_exports.load(Ordering::SeqCst), 1);

        // A subsequent viewer is also unblocked.
        let r3 = review_page_with(&gm, &session.path, "run-after", &PageRequest::default(), 50);
        assert!(r3.is_ok(), "later viewer wedged: {:?}", r3.err());
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn empty_first_export_of_finished_review_stays_openable_and_recovers() {
        let mut session = Fixture::new("review-empty-recover");
        session.user("review two");
        request(&mut session, "c1", "run-empty");
        request(&mut session, "c2", "run-unopened");
        let approved = show("succeeded", json!({"result": {"decision": "approved"}}));
        let tracker = TrackingRunner::new(
            &[("run-empty", approved.clone()), ("run-unopened", approved)],
            &[
                (
                    "run-empty",
                    vec![
                        Reply::Out(String::new()),
                        Reply::Out(message("final verdict")),
                    ],
                ),
                ("run-unopened", vec![Reply::Out(message("never opened"))]),
            ],
            Duration::ZERO,
        );
        let gm = gitmoot(
            Box::new(SharedRunner(Arc::clone(&tracker))),
            "empty-recover",
        );

        // First open gets an empty export: returns unavailable, but stays listed
        // as openable and never exports unopened reviews.
        let p1 = review_page_with(&gm, &session.path, "run-empty", &PageRequest::default(), 50);
        assert!(matches!(p1, Err(TranscriptError::ReviewUnavailable(_))));
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 1);

        let listed = reviews(&session, &gm);
        let empty_card = listed
            .iter()
            .find(|r| r.run_id == "run-empty")
            .expect("run-empty listed");
        assert!(
            empty_card.has_transcript,
            "provisional empty export must keep finished review openable"
        );
        assert_eq!(
            tracker.export_calls.load(Ordering::SeqCst),
            1,
            "listing must never export reviews"
        );

        // Immediate reopen respects cooldown and does not re-export.
        let p2 = review_page_with(&gm, &session.path, "run-empty", &PageRequest::default(), 50);
        assert!(matches!(p2, Err(TranscriptError::ReviewUnavailable(_))));
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 1);

        // Reopening after refresh interval re-exports synchronously and recovers.
        gm.age_export_for_test("run-empty", TRANSCRIPT_REFRESH);
        let p3 = review_page_with(&gm, &session.path, "run-empty", &PageRequest::default(), 50)
            .expect("reopen should recover once gitmoot writes messages");
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 2);
        assert!(format!("{:?}", p3.entries).contains("final verdict"));
        assert!(lock(&gm.exports).slots["run-empty"].complete());
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn empty_exports_of_finished_review_slow_to_cap_recover_on_state_or_slow_retry_and_only_absent_hides(
    ) {
        let mut session = Fixture::new("review-empty-bounded");
        session.user("review two");
        request(&mut session, "c1", "run-always-empty");
        request(&mut session, "c2", "run-becomes-absent");
        let show_with_time = |updated_at: &str| {
            json!({
                "run": {
                    "State": "succeeded",
                    "UpdatedAt": updated_at,
                    "Payload": json!({"result": {"decision": "approved"}}).to_string(),
                }
            })
        };
        let tracker = TrackingRunner::new(
            &[
                ("run-always-empty", show_with_time("2026-12-24 08:00:00")),
                ("run-becomes-absent", show_with_time("2026-12-24 08:00:00")),
            ],
            &[
                (
                    "run-always-empty",
                    vec![
                        Reply::Out(String::new()),
                        Reply::Out(String::new()),
                        Reply::Out(String::new()),
                        Reply::Out(String::new()),
                        Reply::Out(message("delayed verdict")),
                    ],
                ),
                (
                    "run-becomes-absent",
                    vec![Reply::Out(String::new()), Reply::Absent],
                ),
            ],
            Duration::ZERO,
        );
        let gm = gitmoot(
            Box::new(SharedRunner(Arc::clone(&tracker))),
            "empty-bounded",
        );

        // First MAX_EMPTY_FINISHED_EXPORTS empty exports happen when due.
        for _ in 0..MAX_EMPTY_FINISHED_EXPORTS {
            let res = review_page_with(
                &gm,
                &session.path,
                "run-always-empty",
                &PageRequest::default(),
                50,
            );
            assert!(matches!(res, Err(TranscriptError::ReviewUnavailable(_))));
            gm.age_export_for_test("run-always-empty", MAX_TRANSCRIPT_REFRESH);
        }
        assert_eq!(
            tracker.export_calls.load(Ordering::SeqCst),
            MAX_EMPTY_FINISHED_EXPORTS as usize
        );
        // Not final: an unconfirmed empty export must stay openable and never
        // become permanently complete.
        assert!(!lock(&gm.exports).slots["run-always-empty"].complete());
        let listed = reviews(&session, &gm);
        assert!(
            listed
                .iter()
                .find(|r| r.run_id == "run-always-empty")
                .expect("run-always-empty")
                .has_transcript,
            "unconfirmed empty export must not hide the review"
        );

        // Reset age to now and verify tight-loop and sub-cap reopens do not export.
        lock(&gm.exports)
            .slots
            .get_mut("run-always-empty")
            .expect("slot")
            .at = Instant::now();
        for _ in 0..5 {
            let res = review_page_with(
                &gm,
                &session.path,
                "run-always-empty",
                &PageRequest::default(),
                50,
            );
            assert!(matches!(res, Err(TranscriptError::ReviewUnavailable(_))));
        }
        gm.age_export_for_test(
            "run-always-empty",
            MAX_TRANSCRIPT_REFRESH - Duration::from_secs(1),
        );
        let res = review_page_with(
            &gm,
            &session.path,
            "run-always-empty",
            &PageRequest::default(),
            50,
        );
        assert!(matches!(res, Err(TranscriptError::ReviewUnavailable(_))));
        assert_eq!(
            tracker.export_calls.load(Ordering::SeqCst),
            MAX_EMPTY_FINISHED_EXPORTS as usize,
            "after MAX_EMPTY_FINISHED_EXPORTS, retries must wait for MAX_TRANSCRIPT_REFRESH"
        );

        // A genuine state change (new updated_ms) allows a further export right
        // away without waiting for MAX_TRANSCRIPT_REFRESH.
        lock(&tracker.shows).insert(
            "run-always-empty".to_owned(),
            show_with_time("2026-12-24 08:05:00"),
        );
        if let Some(slot) = lock(&gm.runs).slots.get_mut("run-always-empty") {
            slot.attempted = Some(Instant::now() - STATUS_REFRESH);
            // Force a fresh status read on the next open.
            slot.answer = Answer::Pending;
        }
        let res_after_update = review_page_with(
            &gm,
            &session.path,
            "run-always-empty",
            &PageRequest::default(),
            50,
        );
        assert!(matches!(
            res_after_update,
            Err(TranscriptError::ReviewUnavailable(_))
        ));
        assert_eq!(
            tracker.export_calls.load(Ordering::SeqCst),
            MAX_EMPTY_FINISHED_EXPORTS as usize + 1,
            "new updated_ms must trigger a further export even after MAX_EMPTY_FINISHED_EXPORTS"
        );

        // Immediate reopen after that empty export does not spin; aging by
        // MAX_TRANSCRIPT_REFRESH retries slowly and recovers when messages arrive.
        let res_immediate = review_page_with(
            &gm,
            &session.path,
            "run-always-empty",
            &PageRequest::default(),
            50,
        );
        assert!(matches!(
            res_immediate,
            Err(TranscriptError::ReviewUnavailable(_))
        ));
        assert_eq!(
            tracker.export_calls.load(Ordering::SeqCst),
            MAX_EMPTY_FINISHED_EXPORTS as usize + 1
        );

        gm.age_export_for_test("run-always-empty", MAX_TRANSCRIPT_REFRESH);
        let recovered = review_page_with(
            &gm,
            &session.path,
            "run-always-empty",
            &PageRequest::default(),
            50,
        )
        .expect("slow retry after MAX_TRANSCRIPT_REFRESH must recover once messages arrive");
        assert!(format!("{:?}", recovered.entries).contains("delayed verdict"));
        assert!(lock(&gm.exports).slots["run-always-empty"].complete());

        // A gitmoot-confirmed absence on retry hides the review and stays final
        // even after MAX_TRANSCRIPT_REFRESH * 2 and a new updated_ms.
        let calls_before_absent = tracker.export_calls.load(Ordering::SeqCst);
        let r1 = review_page_with(
            &gm,
            &session.path,
            "run-becomes-absent",
            &PageRequest::default(),
            50,
        );
        assert!(matches!(r1, Err(TranscriptError::ReviewUnavailable(_))));
        assert!(
            reviews(&session, &gm)
                .iter()
                .find(|r| r.run_id == "run-becomes-absent")
                .expect("run-becomes-absent")
                .has_transcript
        );
        gm.age_export_for_test("run-becomes-absent", TRANSCRIPT_REFRESH);
        let r2 = review_page_with(
            &gm,
            &session.path,
            "run-becomes-absent",
            &PageRequest::default(),
            50,
        );
        assert!(matches!(r2, Err(TranscriptError::ReviewUnavailable(_))));
        assert!(lock(&gm.exports).slots["run-becomes-absent"].complete());
        assert!(
            !reviews(&session, &gm)
                .iter()
                .find(|r| r.run_id == "run-becomes-absent")
                .expect("run-becomes-absent")
                .has_transcript,
            "gitmoot-confirmed absence must hide the review"
        );
        gm.age_export_for_test("run-becomes-absent", MAX_TRANSCRIPT_REFRESH * 2);
        lock(&tracker.shows).insert(
            "run-becomes-absent".to_owned(),
            show_with_time("2026-12-24 09:00:00"),
        );
        let r3 = review_page_with(
            &gm,
            &session.path,
            "run-becomes-absent",
            &PageRequest::default(),
            50,
        );
        assert!(matches!(r3, Err(TranscriptError::ReviewUnavailable(_))));
        assert_eq!(
            tracker.export_calls.load(Ordering::SeqCst),
            calls_before_absent + 2,
            "confirmed Absent must stay final"
        );
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn removed_export_file_with_failing_reexport_backs_off_and_never_returns_missing_path() {
        let mut session = Fixture::new("review-removed-file-backoff");
        session.user("review done");
        request(&mut session, "c1", "run-removed");
        let approved = show("succeeded", json!({"result": {"decision": "approved"}}));
        let tracker = TrackingRunner::new(
            &[("run-removed", approved)],
            &[(
                "run-removed",
                vec![Reply::Out(message("initial verdict")), Reply::Fails],
            )],
            Duration::from_millis(20),
        );
        let gm = gitmoot(
            Box::new(SharedRunner(Arc::clone(&tracker))),
            "removed-file-backoff",
        );

        // Initial export writes the file and serves it.
        let p1 = review_page_with(
            &gm,
            &session.path,
            "run-removed",
            &PageRequest::default(),
            50,
        )
        .expect("initial export should succeed");
        assert!(format!("{:?}", p1.entries).contains("initial verdict"));
        let export_file = gm.export_path("run-removed");
        assert!(export_file.is_file());
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 1);

        // Remove the export file while subsequent exports fail.
        std::fs::remove_file(&export_file).expect("remove export file");
        assert!(!export_file.is_file());

        // 10 immediate polls: first re-exports once and returns the failure
        // (never Ok(missing_path)); the remaining 9 back off with 0 extra exports.
        for poll in 0..10 {
            let res = gm.session_file("run-removed", true, None);
            assert!(
                matches!(res, Err(TranscriptError::ReviewUnavailable(_))),
                "poll {poll} must return export failure, never Ok(missing_path): {res:?}"
            );
        }
        assert_eq!(
            tracker.export_calls.load(Ordering::SeqCst),
            2,
            "missing file with failing re-export must run once then back off"
        );

        // After TRANSCRIPT_REFRESH, 5 concurrent viewers share one re-export
        // attempt and all receive the failure (never Ok(missing_path)).
        gm.age_export_for_test("run-removed", TRANSCRIPT_REFRESH);
        let barrier = Arc::new(std::sync::Barrier::new(5));
        let mut handles = Vec::new();
        for _ in 0..5 {
            let gm_clone = Arc::clone(&gm);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                gm_clone.session_file("run-removed", true, None)
            }));
        }
        for (i, h) in handles.into_iter().enumerate() {
            let res = h.join().expect("viewer thread");
            assert!(
                matches!(res, Err(TranscriptError::ReviewUnavailable(_))),
                "concurrent viewer {i} must return failure, never Ok(missing_path): {res:?}"
            );
        }
        assert_eq!(
            tracker.export_calls.load(Ordering::SeqCst),
            3,
            "5 concurrent viewers must share a single re-export attempt"
        );

        // Repeated failure increased backoff beyond TRANSCRIPT_REFRESH.
        gm.age_export_for_test("run-removed", TRANSCRIPT_REFRESH);
        let res = gm.session_file("run-removed", true, None);
        assert!(matches!(res, Err(TranscriptError::ReviewUnavailable(_))));
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 3);

        // Once backoff elapses and gitmoot recovers, the same conversation is exported
        // and served again.
        lock(&tracker.exports).insert(
            "run-removed".to_owned(),
            vec![Reply::Out(message("initial verdict"))],
        );
        gm.age_export_for_test("run-removed", MAX_TRANSCRIPT_REFRESH);
        let p_ok = review_page_with(
            &gm,
            &session.path,
            "run-removed",
            &PageRequest::default(),
            50,
        )
        .expect("recovery after backoff should succeed");
        assert!(format!("{:?}", p_ok.entries).contains("initial verdict"));
        assert!(export_file.is_file());
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 4);
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn failed_reexport_after_state_change_backs_off_and_refreshes_on_new_state() {
        let mut session = Fixture::new("review-failed-reexport-backoff");
        session.user("review live");
        request(&mut session, "c1", "run-live");
        let show_with_time = |state: &str, updated_at: &str| {
            json!({
                "run": {
                    "State": state,
                    "UpdatedAt": updated_at,
                    "Payload": json!({"result": {"decision": "approved"}}).to_string(),
                }
            })
        };
        let tracker = TrackingRunner::new(
            &[("run-live", show_with_time("running", "2026-12-24 08:00:00"))],
            &[(
                "run-live",
                vec![Reply::Out(message("step 1")), Reply::Fails],
            )],
            Duration::ZERO,
        );
        let gm = gitmoot(
            Box::new(SharedRunner(Arc::clone(&tracker))),
            "failed-reexport-backoff",
        );

        // First open while running succeeds and caches step 1.
        let p1 = review_page_with(&gm, &session.path, "run-live", &PageRequest::default(), 50)
            .expect("initial running export");
        assert!(format!("{:?}", p1.entries).contains("step 1"));
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 1);

        // UpdatedAt advances while still running, and re-exports fail.
        lock(&tracker.shows).insert(
            "run-live".to_owned(),
            show_with_time("running", "2026-12-24 08:01:00"),
        );
        if let Some(slot) = lock(&gm.runs).slots.get_mut("run-live") {
            slot.attempted = Some(Instant::now() - STATUS_REFRESH);
        }

        // First poll after the state change tries once; subsequent immediate
        // polls must not spin on every poll.
        for _ in 0..5 {
            let page =
                review_page_with(&gm, &session.path, "run-live", &PageRequest::default(), 50)
                    .expect("kept file should still serve");
            assert!(format!("{:?}", page.entries).contains("step 1"));
        }
        assert_eq!(
            tracker.export_calls.load(Ordering::SeqCst),
            2,
            "failed re-export after state change must back off instead of running every poll"
        );
        assert!(
            !lock(&gm.exports).slots["run-live"].complete(),
            "failed re-export must not mark the kept running file complete"
        );

        // Backed-off interval applies (first failure backed off past TRANSCRIPT_REFRESH).
        gm.age_export_for_test("run-live", TRANSCRIPT_REFRESH);
        let _ = review_page_with(&gm, &session.path, "run-live", &PageRequest::default(), 50)
            .expect("still served from kept file");
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 2);

        // Once the backed-off interval elapses, it retries.
        gm.age_export_for_test("run-live", MAX_TRANSCRIPT_REFRESH);
        let _ = review_page_with(&gm, &session.path, "run-live", &PageRequest::default(), 50)
            .expect("still served from kept file");
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 3);

        // A genuinely new state change (run finishes) refreshes immediately
        // without waiting for cooldown, and backs off if that attempt fails too.
        lock(&tracker.shows).insert(
            "run-live".to_owned(),
            show_with_time("succeeded", "2026-12-24 08:02:00"),
        );
        if let Some(slot) = lock(&gm.runs).slots.get_mut("run-live") {
            slot.attempted = Some(Instant::now() - STATUS_REFRESH);
        }
        for _ in 0..5 {
            let page =
                review_page_with(&gm, &session.path, "run-live", &PageRequest::default(), 50)
                    .expect("kept file should still serve");
            assert!(format!("{:?}", page.entries).contains("step 1"));
        }
        assert_eq!(
            tracker.export_calls.load(Ordering::SeqCst),
            4,
            "new state change must refresh at once, then back off again on failure"
        );
        assert!(!lock(&gm.exports).slots["run-live"].complete());

        // Once the backed-off interval elapses and exports recover, it completes.
        lock(&tracker.exports).insert(
            "run-live".to_owned(),
            vec![Reply::Out(message("final verdict"))],
        );
        gm.age_export_for_test("run-live", MAX_TRANSCRIPT_REFRESH);
        let p_final = review_page_with(&gm, &session.path, "run-live", &PageRequest::default(), 50)
            .expect("retry after backoff should succeed");
        assert_eq!(tracker.export_calls.load(Ordering::SeqCst), 5);
        assert!(format!("{:?}", p_final.entries).contains("final verdict"));
        assert!(lock(&gm.exports).slots["run-live"].complete());
        let _ = std::fs::remove_dir_all(&gm.dir);
    }

    #[test]
    fn arithmetic_shift_does_not_start_heredoc_for_review_or_sent_message() {
        let review_cmd = "N=$((1<<4))\ngitmoot review request --repo a/b --pr 5 --head-sha abc123 --message \"hi\"";
        let parsed_review = RequestCommand::parse(review_cmd).expect("review request parsed");
        assert_eq!(parsed_review.dispatches.len(), 1);
        assert_eq!(
            parsed_review.dispatches[0].args.repo.as_deref(),
            Some("a/b")
        );
        assert_eq!(parsed_review.dispatches[0].args.pull_request, Some(5));
        assert_eq!(
            parsed_review.dispatches[0].args.head_sha.as_deref(),
            Some("abc123")
        );

        let reply_cmd = "N=$((1<<4))\ngitmoot message reply 10 'x'";
        let parsed_reply = SentMessageCommand::parse(reply_cmd).expect("reply parsed");
        let sent = parsed_reply.extract_sent(
            "saved message 101 from alpha to beta; notification=queued; no acknowledgment required\n",
        );
        assert_eq!(
            sent,
            vec![TranscriptSentMessage {
                id: "101".into(),
                to: "beta".into(),
                reply_to: Some("10".into()),
                text: Some("x".into()),
                text_truncated: false,
            }]
        );

        let arith_stmt_cmd = "(( x <<= 2 ))\ngitmoot message reply 12 'y'";
        let parsed_arith = SentMessageCommand::parse(arith_stmt_cmd).expect("reply after (( ))");
        let sent_arith = parsed_arith.extract_sent(
            "saved message 102 from alpha to beta; notification=queued; no acknowledgment required\n",
        );
        assert_eq!(
            sent_arith,
            vec![TranscriptSentMessage {
                id: "102".into(),
                to: "beta".into(),
                reply_to: Some("12".into()),
                text: Some("y".into()),
                text_truncated: false,
            }]
        );
    }

    #[test]
    fn sent_message_text_needs_a_visible_outcome_of_its_own_send() {
        // Redirected first send + failed second send + cat of redirected file.
        let redir_cmd =
            "gitmoot message reply 10 'x' > /tmp/o; gitmoot message reply 11 'y'; cat /tmp/o";
        let redir = SentMessageCommand::parse(redir_cmd).expect("redir command parsed");
        assert_eq!(
            redir.extract_sent(concat!(
                "message reply: message 11 not found\n",
                "saved message 201 from alpha to beta; notification=queued; no acknowledgment required\n",
            )),
            vec![TranscriptSentMessage {
                id: "201".into(),
                to: "beta".into(),
                reply_to: None,
                text: None,
                text_truncated: false,
            }]
        );

        // Captured in variables and printed in reverse order.
        let capture_cmd = r#"a=$(gitmoot message reply 10 'x'); b=$(gitmoot message reply 11 'y'); echo "$b"; echo "$a""#;
        let capture = SentMessageCommand::parse(capture_cmd).expect("capture command parsed");
        assert_eq!(
            capture.extract_sent(concat!(
                "saved message 202 from alpha to gamma; notification=queued; no acknowledgment required\n",
                "saved message 201 from alpha to beta; notification=queued; no acknowledgment required\n",
            )),
            vec![
                TranscriptSentMessage {
                    id: "202".into(),
                    to: "gamma".into(),
                    reply_to: None,
                    text: None,
                    text_truncated: false,
                },
                TranscriptSentMessage {
                    id: "201".into(),
                    to: "beta".into(),
                    reply_to: None,
                    text: None,
                    text_truncated: false,
                },
            ]
        );

        // Failed send followed by tail of a log containing an older receipt.
        let tail_cmd = "gitmoot message reply 10 'x'; tail -1 sent.log";
        let tail = SentMessageCommand::parse(tail_cmd).expect("tail command parsed");
        assert_eq!(
            tail.extract_sent(concat!(
                "message reply: message 10 not found\n",
                "saved message 199 from alpha to beta; notification=queued; no acknowledgment required\n",
            )),
            vec![TranscriptSentMessage {
                id: "199".into(),
                to: "beta".into(),
                reply_to: None,
                text: None,
                text_truncated: false,
            }]
        );

        let receipt = "saved message 203 from alpha to beta; notification=queued; no acknowledgment required\n";
        let pairs = |command: &str| {
            let sent = SentMessageCommand::parse(command)
                .expect("command parsed")
                .extract_sent(receipt);
            assert_eq!(sent.len(), 1, "{command}");
            assert_eq!(sent[0].text.is_some(), sent[0].reply_to.is_some());
            sent[0].text.is_some()
        };
        // A hidden error, or a receipt that went into a variable, leaves the
        // shown one to any other statement.
        assert!(!pairs(
            "gitmoot message reply 10 'x' 2>/dev/null; tail -1 sent.log"
        ));
        assert!(!pairs(
            "m=$(gitmoot message reply 10 'x'); tail -1 sent.log"
        ));
        // The usual ways to send show it.
        assert!(pairs("gitmoot message reply 10 'x' | tail -1"));
        assert!(pairs("gitmoot message reply 10 'x' 2>&1 | tail -1"));
        assert!(pairs(
            "git push -q; (cd /tmp && gitmoot message reply 10 'x' | cut -c1-200); date -u"
        ));
        assert!(SentMessageCommand::parse("gitmoot message reply 10 'x' > /tmp/o").is_none());
    }
}
