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

use std::collections::HashMap;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::schema::{TranscriptReview, TranscriptReviewLocation, TranscriptReviewStatus};

use super::index::Kind;
use super::normalize::{self, AssistantLine, ResultLine};
use super::{with_index, Page, PageRequest, TranscriptError, View};

/// What an agent's `bash` command runs to request a review.
const REQUEST_COMMAND: &str = "gitmoot review request";
/// Reviews one page lists at most.
const MAX_REVIEWS: usize = 10;
/// How old an unfinished run's answer may get before it is asked again.
const STATUS_REFRESH: Duration = Duration::from_secs(15);
/// How old a running review's exported conversation may get before it is
/// exported again.
const TRANSCRIPT_REFRESH: Duration = Duration::from_secs(5);
const SHOW_TIMEOUT: Duration = Duration::from_secs(30);
const EXPORT_TIMEOUT: Duration = Duration::from_secs(120);
/// Runs whose answer is remembered.
const CACHED_RUNS: usize = 256;
/// `gitmoot run show` calls in flight at most; a page that finds them busy
/// leaves the rest to a later page.
const MAX_FETCHES: usize = 4;
/// Exported conversations kept on disk.
const CACHED_EXPORTS: usize = 32;
/// Exported conversations a previous process left behind are removed once
/// they are this old.
const STALE_EXPORT: Duration = Duration::from_secs(24 * 60 * 60);

static GITMOOT: LazyLock<Arc<Gitmoot>> = LazyLock::new(|| {
    Arc::new(Gitmoot::new(
        Box::new(Cli),
        crate::config::state_dir().join("gitmoot-reviews"),
        crate::platform::hostname(),
        true,
    ))
});

/// Runs gitmoot.
pub(super) trait Runner: Send + Sync {
    /// The stdout of `gitmoot <args>`; `NotFound` when gitmoot is not
    /// installed.
    fn run(&self, args: &[&str], timeout: Duration) -> io::Result<Vec<u8>>;
}

/// The `gitmoot` on `PATH`.
struct Cli;

impl Runner for Cli {
    fn run(&self, args: &[&str], timeout: Duration) -> io::Result<Vec<u8>> {
        let mut child = Command::new("gitmoot")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let Some(mut stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("gitmoot stdout was not captured"));
        };
        // Drained on its own thread so a large export never fills the pipe
        // while this one waits for the exit. The deadline bounds the drain
        // too: a helper the child started can hold the pipe open after it
        // exits.
        let (sender, drained) = std::sync::mpsc::channel();
        if let Err(error) = crate::thread_spawn::spawn_named("herdr-gitmoot-read", move || {
            let mut out = Vec::new();
            let _ = sender.send(stdout.read_to_end(&mut out).map(|_| out));
        }) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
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
        let out = match drained.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(out) => out?,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => return Err(timed_out()),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("the gitmoot output reader panicked"));
            }
        };
        if !status.success() {
            return Err(io::Error::other(format!("gitmoot exited with {status}")));
        }
        Ok(out)
    }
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
    fetched: Option<Instant>,
    fetching: bool,
    used: Instant,
}

struct ExportSlot {
    /// Messages the file holds.
    messages: usize,
    exported: Instant,
    /// The run had finished before this export began.
    run_finished: bool,
    /// The file is final: the run had finished and its export held messages.
    /// An empty export is tried again, as gitmoot may not have written the
    /// conversation yet.
    complete: bool,
    exporting: bool,
    used: Instant,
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
    runs: Mutex<HashMap<String, RunSlot>>,
    exports: Mutex<HashMap<String, ExportSlot>>,
    /// One per run whose first export is running: a page that asks then
    /// waits for it instead of starting another.
    export_gates: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    swept: AtomicBool,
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
            runs: Mutex::new(HashMap::new()),
            exports: Mutex::new(HashMap::new()),
            export_gates: Mutex::new(HashMap::new()),
            swept: AtomicBool::new(false),
        }
    }

    /// What gitmoot last said about run `id`, asking it again behind the
    /// page when that answer is due.
    fn answer(self: &Arc<Self>, id: &str) -> Answer {
        let now = Instant::now();
        let (answer, due) = {
            let mut runs = lock(&self.runs);
            let fetching = runs.values().filter(|slot| slot.fetching).count();
            let slot = runs.entry(id.to_owned()).or_insert_with(|| RunSlot {
                answer: Answer::Pending,
                fetched: None,
                fetching: false,
                used: now,
            });
            slot.used = now;
            let due = !slot.fetching
                && !slot.answer.finished()
                && fetching < MAX_FETCHES
                && slot
                    .fetched
                    .is_none_or(|at| now.duration_since(at) >= STATUS_REFRESH);
            slot.fetching |= due;
            let answer = slot.answer.clone();
            evict(&mut runs, CACHED_RUNS, id, |slot| {
                (!slot.fetching).then_some(slot.used)
            });
            (answer, due)
        };
        if !due {
            return answer;
        }
        if !self.background {
            self.fetch(id);
            return lock(&self.runs)
                .get(id)
                .map_or(Answer::Pending, |slot| slot.answer.clone());
        }
        let this = Arc::clone(self);
        let run = id.to_owned();
        if let Err(error) =
            crate::thread_spawn::spawn_named("herdr-gitmoot-show", move || this.fetch(&run))
        {
            tracing::debug!(%error, "gitmoot review: could not start the status reader");
            self.settle(id, None);
        }
        answer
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
        self.settle(id, answer);
    }

    /// Ends a fetch of run `id`; `None` keeps the previous answer.
    fn settle(&self, id: &str, answer: Option<Answer>) {
        let mut runs = lock(&self.runs);
        if let Some(slot) = runs.get_mut(id) {
            slot.fetching = false;
            slot.fetched = Some(Instant::now());
            if let Some(answer) = answer {
                slot.answer = answer;
            }
        }
    }

    fn export_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.jsonl"))
    }

    /// The omp-shaped session file of run `id`'s conversation: exported now
    /// when there is none yet, else the last export, exported again behind
    /// the page when the run was still going and the export is due.
    fn session_file(
        self: &Arc<Self>,
        id: &str,
        finished: bool,
    ) -> Result<PathBuf, TranscriptError> {
        let path = self.export_path(id);
        let now = Instant::now();
        let due = {
            let mut exports = lock(&self.exports);
            match exports.get_mut(id) {
                Some(slot) if path.is_file() => {
                    slot.used = now;
                    let due = !slot.complete
                        && !slot.exporting
                        && now.duration_since(slot.exported) >= TRANSCRIPT_REFRESH;
                    slot.exporting |= due;
                    Some(due)
                }
                _ => None,
            }
        };
        match due {
            None => self.first_export(id, finished, &path)?,
            Some(false) => {}
            Some(true) if !self.background => {
                if let Err(error) = self.export(id, finished) {
                    tracing::debug!(run = id, %error, "gitmoot review: export failed");
                }
            }
            Some(true) => {
                let this = Arc::clone(self);
                let run = id.to_owned();
                let spawned = crate::thread_spawn::spawn_named("herdr-gitmoot-export", move || {
                    if let Err(error) = this.export(&run, finished) {
                        tracing::debug!(run, %error, "gitmoot review: export failed");
                    }
                });
                if let Err(error) = spawned {
                    tracing::debug!(%error, "gitmoot review: could not start the exporter");
                    self.end_export(id);
                }
            }
        }
        Ok(path)
    }

    /// Exports run `id` for its first page. One export per run: a page that
    /// asks while another page's export runs waits for it and reads its file.
    fn first_export(&self, id: &str, finished: bool, path: &Path) -> Result<(), TranscriptError> {
        let gate = Arc::clone(lock(&self.export_gates).entry(id.to_owned()).or_default());
        let result = {
            let _exporting = lock(&*gate);
            if path.is_file() && lock(&self.exports).contains_key(id) {
                Ok(())
            } else {
                self.export(id, finished)
            }
        };
        // The last page out drops the gate (the map holds one reference, this
        // page the other; a page that waits takes its own under this lock).
        let mut gates = lock(&self.export_gates);
        if gates
            .get(id)
            .is_some_and(|held| Arc::ptr_eq(held, &gate) && Arc::strong_count(held) == 2)
        {
            gates.remove(id);
        }
        result.map_err(TranscriptError::ReviewUnavailable)
    }

    /// Run `id` had finished when it was exported, and the export held no
    /// conversation.
    fn has_no_conversation(&self, id: &str) -> bool {
        lock(&self.exports)
            .get(id)
            .is_some_and(|slot| slot.run_finished && slot.messages == 0)
    }

    /// Exports run `id`'s conversation to its session file. `finished`: the
    /// run had finished before the export began.
    fn export(&self, id: &str, finished: bool) -> Result<(), String> {
        let out = match self.runner.run(
            &["run", "transcript", id, "--export", "jsonl"],
            EXPORT_TIMEOUT,
        ) {
            Ok(out) => out,
            Err(error) => {
                self.end_export(id);
                return Err(if error.kind() == io::ErrorKind::NotFound {
                    "gitmoot is not installed".to_owned()
                } else {
                    error.to_string()
                });
            }
        };
        let (content, messages) = session_lines(id, &out);
        let path = self.export_path(id);
        let unchanged = path.is_file()
            && lock(&self.exports)
                .get(id)
                .is_some_and(|slot| slot.messages == messages);
        if !unchanged {
            if let Err(error) = self.write_export(&path, &content) {
                self.end_export(id);
                return Err(format!("could not write {}: {error}", path.display()));
            }
        }
        let now = Instant::now();
        let mut exports = lock(&self.exports);
        exports.insert(
            id.to_owned(),
            ExportSlot {
                messages,
                exported: now,
                run_finished: finished,
                complete: finished && messages > 0,
                exporting: false,
                used: now,
            },
        );
        for evicted in evict(&mut exports, CACHED_EXPORTS, id, |slot| {
            (!slot.exporting).then_some(slot.used)
        }) {
            let _ = std::fs::remove_file(self.export_path(&evicted));
        }
        Ok(())
    }

    /// Ends an export that wrote nothing; the next page tries again once due.
    fn end_export(&self, id: &str) {
        if let Some(slot) = lock(&self.exports).get_mut(id) {
            slot.exporting = false;
            slot.exported = Instant::now();
        }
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

/// Trims `map` to `bound` entries by dropping the least recently used ones
/// `used` allows (never `keep`); returns the dropped keys.
fn evict<T>(
    map: &mut HashMap<String, T>,
    bound: usize,
    keep: &str,
    used: impl Fn(&T) -> Option<Instant>,
) -> Vec<String> {
    let mut dropped = Vec::new();
    while map.len() > bound {
        let Some(oldest) = map
            .iter()
            .filter(|(id, _)| id.as_str() != keep)
            .filter_map(|(id, slot)| used(slot).map(|at| (at, id)))
            .min()
            .map(|(_, id)| id.clone())
        else {
            break;
        };
        map.remove(&oldest);
        dropped.push(oldest);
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

/// The run ids in a `gitmoot review request`'s output: each `run: <id>`
/// line, in order. One shell call can request several reviews.
fn requested_runs(output: &str) -> Vec<String> {
    let mut runs: Vec<String> = Vec::new();
    for line in output.lines() {
        let Some(id) = line
            .trim()
            .strip_prefix("run: ")
            .and_then(|rest| rest.split_whitespace().next())
        else {
            continue;
        };
        if is_run_id(id) && !runs.iter().any(|run| run == id) {
            runs.push(id.to_owned());
        }
    }
    runs
}

/// What a `gitmoot review request` command line names, for a review gitmoot
/// has not described yet. Values the shell expands (`$H`) are left out.
#[derive(Debug, Default, PartialEq, Eq)]
struct RequestArgs {
    repo: Option<String>,
    pull_request: Option<u64>,
    head_sha: Option<String>,
}

impl RequestArgs {
    fn parse(command: &str) -> Self {
        let mut args = Self::default();
        let Some(start) = command.find(REQUEST_COMMAND) else {
            return args;
        };
        let mut words = command[start + REQUEST_COMMAND.len()..]
            .split_whitespace()
            .take_while(|word| !matches!(*word, ";" | "&&" | "||" | "|") && !word.ends_with(';'));
        while let Some(word) = words.next() {
            let (flag, inline) = match word.split_once('=') {
                Some((flag, value)) => (flag, Some(value)),
                None => (word, None),
            };
            if !matches!(flag, "--repo" | "--pr" | "--head-sha") {
                continue;
            }
            let Some(value) = inline.or_else(|| words.next()) else {
                break;
            };
            let value = value.trim_matches(|c| c == '"' || c == '\'');
            if value.is_empty() || value.contains('$') || value.contains('`') {
                continue;
            }
            match flag {
                "--repo" => args.repo = Some(value.to_owned()),
                "--pr" => args.pull_request = value.parse().ok(),
                _ if value.bytes().all(|byte| byte.is_ascii_hexdigit()) => {
                    args.head_sha = Some(value.to_owned());
                }
                _ => {}
            }
        }
        args
    }
}

/// A review request found in the session.
#[derive(Debug)]
struct Request {
    run_id: String,
    args: RequestArgs,
    requested_ms: u64,
    /// Its tool result's position in the visible branch.
    position: usize,
}

/// `request` as gitmoot's `answer` describes it, the command line filling in
/// what gitmoot has not said.
/// `no_conversation`: its export, taken after it finished, held none.
fn review(
    request: Request,
    answer: &Answer,
    host: Option<&str>,
    no_conversation: bool,
) -> TranscriptReview {
    let info = match answer {
        Answer::Run(info) => Some(info),
        Answer::Pending | Answer::Missing => None,
    };
    let location = info.map_or(TranscriptReviewLocation::Unknown, |info| info.location);
    let finished = info.filter(|info| info.finished);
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
        status: info.map_or(TranscriptReviewStatus::Unknown, |info| info.status),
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
        // A queued run has not started a conversation yet, and a run that
        // ended without one (cancelled while queued) has none to open.
        has_transcript: !no_conversation
            && info.is_some_and(|info| info.status != TranscriptReviewStatus::Queued),
    }
}

impl View<'_> {
    /// The reviews requested on the visible branch (after the newest
    /// `/clear`), oldest first; a run requested twice counts once, where it
    /// was last requested.
    fn review_requests(&self) -> Result<Vec<Request>, TranscriptError> {
        let mut requests: Vec<Request> = Vec::new();
        for (position, &record) in self.branch.iter().enumerate() {
            if self.index.record(record).kind != Kind::ReviewResult {
                continue;
            }
            let Some(line) = self.parse::<ResultLine>(record)? else {
                continue;
            };
            let runs = requested_runs(&normalize::content_text(&line.message.content));
            if runs.is_empty() {
                continue;
            }
            let Some((command, requested_ms)) = self.request_call(position, record)? else {
                continue;
            };
            // The command line fills in what gitmoot has not said yet, but
            // which of several requests it names is not known: with more
            // than one run, each waits for its own `run show`.
            let single = runs.len() == 1;
            for run_id in runs {
                requests.retain(|request| request.run_id != run_id);
                requests.push(Request {
                    run_id,
                    args: if single {
                        RequestArgs::parse(&command)
                    } else {
                        RequestArgs::default()
                    },
                    requested_ms,
                    position,
                });
            }
        }
        Ok(requests)
    }

    /// The command of the `bash` call whose result is `result` (at
    /// `position`) and when it was made, when it requested a gitmoot review.
    /// The call is in the newest assistant message before its result.
    fn request_call(
        &self,
        position: usize,
        result: u32,
    ) -> Result<Option<(String, u64)>, TranscriptError> {
        let Some(&assistant) = self.branch[..position]
            .iter()
            .rev()
            .find(|&&record| self.index.record(record).kind == Kind::Assistant)
        else {
            return Ok(None);
        };
        let Some(line) = self.parse::<AssistantLine>(assistant)? else {
            return Ok(None);
        };
        let requested_ms = normalize::ts_ms(line.message.timestamp, line.timestamp.as_deref());
        Ok(line.message.content.iter().find_map(|part| {
            if part.kind != "toolCall" || part.name.as_deref() != Some("bash") {
                return None;
            }
            if self.index.result_for(part.id.as_deref()?) != Some(result) {
                return None;
            }
            let command = part.arguments.as_ref()?.get("command")?.as_str()?;
            command
                .contains(REQUEST_COMMAND)
                .then(|| (command.to_owned(), requested_ms))
        }))
    }

    /// Every unfinished review requested since the newest `/clear`, then the
    /// finished ones requested in the newest turn; newest first, at most
    /// `MAX_REVIEWS`.
    pub(super) fn current_reviews(&self) -> Result<Option<Vec<TranscriptReview>>, TranscriptError> {
        self.reviews_with(&GITMOOT)
    }

    fn reviews_with(
        &self,
        gitmoot: &Arc<Gitmoot>,
    ) -> Result<Option<Vec<TranscriptReview>>, TranscriptError> {
        let requests = self.review_requests()?;
        if requests.is_empty() {
            return Ok(None);
        }
        let newest_prompt = self
            .branch
            .iter()
            .rposition(|&record| self.index.record(record).kind == Kind::User);
        let mut reviews: Vec<TranscriptReview> = requests
            .into_iter()
            .rev()
            .filter_map(|request| {
                let answer = gitmoot.answer(&request.run_id);
                let in_newest_turn = newest_prompt.is_none_or(|prompt| request.position > prompt);
                (!answer.finished() || in_newest_turn).then(|| {
                    let no_conversation = gitmoot.has_no_conversation(&request.run_id);
                    review(request, &answer, gitmoot.host.as_deref(), no_conversation)
                })
            })
            .collect();
        reviews.sort_by_key(|review| std::cmp::Reverse(review.requested_ms));
        reviews.truncate(MAX_REVIEWS);
        Ok((!reviews.is_empty()).then_some(reviews))
    }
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

fn review_page_with(
    gitmoot: &Arc<Gitmoot>,
    path: &Path,
    run_id: &str,
    request: &PageRequest,
    limit: usize,
) -> Result<Page, TranscriptError> {
    let requested = with_index(path, |view| {
        Ok(view
            .review_requests()?
            .iter()
            .any(|request| request.run_id == run_id))
    })?;
    if !requested {
        return Err(TranscriptError::ReviewNotFound);
    }
    let answer = gitmoot.answer(run_id);
    if answer == Answer::Missing {
        return Err(TranscriptError::ReviewUnavailable(
            "gitmoot is not installed".to_owned(),
        ));
    }
    let file = gitmoot.session_file(run_id, answer.finished())?;
    if gitmoot.has_no_conversation(run_id) {
        return Err(TranscriptError::ReviewUnavailable(
            "this review ended without a conversation".to_owned(),
        ));
    }
    let mut page = with_index(&file, |view| view.page(request, limit, &[]))?;
    // The reviewer's own subagents and questions are not this agent's.
    page.subagents = None;
    page.pending_ask = None;
    Ok(page)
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
        session.push(json!({"type": "message", "message": {
            "role": "toolResult", "toolCallId": call_id, "toolName": "bash", "isError": false,
            "content": [text(output)], "timestamp": ms,
        }}));
    }

    fn request(session: &mut Fixture, call_id: &str, run: &str) {
        bash(
            session,
            call_id,
            "cd /w && gitmoot review request --repo o/r --pr 7 --head-sha $H --reviewer x",
            &format!("requested\nrun: {run} (queued)\nwatch: gitmoot run watch {run}\n"),
        );
    }

    fn reviews(session: &Fixture, gitmoot: &Arc<Gitmoot>) -> Vec<TranscriptReview> {
        with_index(&session.path, |view| view.reviews_with(gitmoot))
            .unwrap()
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
            "",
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
    fn a_finished_review_without_a_conversation_offers_none() {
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
        assert!(!reviews(&session, &gitmoot)[0].has_transcript);
        // Not final: a later export may still bring the conversation.
        assert!(!lock(&gitmoot.exports)["run-a"].complete);
        let _ = std::fs::remove_dir_all(&gitmoot.dir);
    }
}
