//! The subagents an omp agent spawned with its `task` tool, rebuilt from its
//! session file and each subagent's own one.
//!
//! omp records a subagent in four places. The `task` tool result (written at
//! spawn) lists each one in `details.progress` and, for a background spawn,
//! says `details.async.state: "running"`. An `async-result` note or a `wait`
//! tool result (`details.jobs[]` with `type: "task"` and a terminal `status`)
//! settles it. Its conversation is an ordinary omp session file at
//! `<parent session path without .jsonl>/<id>.jsonl`, whose header names the
//! parent in `parentSession`. A subagent's own subagent has the id
//! `<parent id>.<name>` and lies in that subagent's directory the same way.
//! omp persists no progress beyond the spawn, so the newest tool intent comes
//! from that file's tail, which also settles a subagent when neither
//! `async-result` nor `wait` settled it in the parent.
//!
//! A `task` op run from an `eval` cell records none of that in the parent. Its
//! subagent is listed as running from what is certain alone: a file in that
//! directory that names this session as its parent, that no `task` record
//! spawned, started after the newest `/clear`, whose session has not exited
//! since its last activity, and that was written within `ACTIVE_CHILD_MS`.
//! Its yields and stops are not read as an end (omp may keep it working), so
//! one that finished but stays open shows until it exits or goes quiet.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, SystemTime};

use serde::Deserialize;
use serde_json::Value;

use crate::api::schema::{TranscriptSubagent, TranscriptSubagentStatus};

use super::index::Kind;
use super::normalize::{self, NoteLine, ResultLine, StampLine};
use super::{TranscriptError, View};

/// Subagents one page lists at most.
const MAX_SUBAGENTS: usize = 20;
/// How much of a running subagent's file is read for its newest step.
const CHILD_TAIL_BYTES: u64 = 64 * 1024;
/// Where a session file's header must appear.
const CHILD_HEADER_BYTES: u64 = 16 * 1024;
/// Subagent files whose tail is remembered. A finished subagent's file stops
/// growing, so a session with many of them reads each tail once.
const CACHED_CHILDREN: usize = 512;
/// How recently a subagent file with no `task` record of its own must have
/// been written to still be listed. A fallback for files that never record an
/// exit (a crashed agent), not proof that the subagent stopped: an hour covers
/// omp's longest tool timeout, so a quiet tool call still shows.
const ACTIVE_CHILD_MS: u64 = 60 * 60 * 1000;
/// A directory listed this soon after it changed may miss an entry created in
/// the same timestamp tick, so the listing is not kept as current.
const SETTLED_DIR_MS: u64 = 2_000;
/// Sessions directories whose subagent files were listed; see `child_starts`.
const CACHED_DIRS: usize = 64;

/// The child file's length when its tail was read, and what the tail said.
static CHILD_TAILS: LazyLock<Mutex<HashMap<PathBuf, (u64, ChildTail)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// A sessions directory's modification time when it was listed (`None`: list
/// it again), and each `.jsonl` file's session start (`None`: not a child of
/// the parent it was listed for).
struct ChildDir {
    modified: Option<SystemTime>,
    children: HashMap<String, Option<u64>>,
}

static CHILD_DIRS: LazyLock<Mutex<HashMap<PathBuf, ChildDir>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// The directory that holds `parent`'s subagent files.
fn child_dir(parent: &Path) -> Option<PathBuf> {
    if parent.extension()? != "jsonl" {
        return None;
    }
    Some(parent.with_file_name(parent.file_stem()?))
}

/// An omp agent id that names a file in its parent's directory.
fn is_plain_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// `id` without the parent's own id, which omp puts before the names of a
/// subagent's own subagents: `Rev.Scout` is `Scout` to the subagent `Rev`.
fn name_in<'a>(parent: &Path, id: &'a str) -> &'a str {
    parent
        .file_stem()
        .and_then(|stem| id.strip_prefix(stem.to_str()?)?.strip_prefix('.'))
        .unwrap_or(id)
}

/// The session file path of `parent`'s own subagent `id`, when its name is a
/// plain omp agent id (no separators, so the path stays in `parent`'s
/// directory).
pub(super) fn child_path(parent: &Path, id: &str) -> Option<PathBuf> {
    if !is_plain_id(name_in(parent, id)) {
        return None;
    }
    Some(child_dir(parent)?.join(format!("{id}.jsonl")))
}

/// `parent`'s subagent files whose sessions started at or after `since_ms`,
/// with those starts. Each header is read once; the directory is listed again
/// only once it changed or a listing was incomplete.
fn child_starts(parent: &Path, since_ms: u64) -> Vec<(String, u64)> {
    let Some(dir) = child_dir(parent) else {
        return Vec::new();
    };
    let Ok(modified) = std::fs::metadata(&dir).and_then(|meta| meta.modified()) else {
        return Vec::new();
    };
    let mut cache = CHILD_DIRS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if cache
        .get(&dir)
        .is_none_or(|listed| listed.modified != Some(modified))
    {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut known = cache
            .remove(&dir)
            .map(|listed| listed.children)
            .unwrap_or_default();
        let mut children = HashMap::new();
        let mut complete = true;
        for entry in entries {
            let Ok(entry) = entry else {
                complete = false;
                continue;
            };
            let path = entry.path();
            if path.extension().is_none_or(|ext| ext != "jsonl") {
                continue;
            }
            let Some(id) = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .filter(|id| is_plain_id(name_in(parent, id)))
            else {
                continue;
            };
            let started = match known.remove(id) {
                Some(started) => started,
                None => match session_header(&path) {
                    HeaderRead::Session(header) => header
                        .parent
                        .filter(|named| named.as_path() == parent)
                        .and(header.started_ms),
                    HeaderRead::NotSession => None,
                    HeaderRead::Pending => {
                        complete = false;
                        continue;
                    }
                },
            };
            children.insert(id.to_owned(), started);
        }
        if cache.len() >= CACHED_DIRS {
            cache.clear();
        }
        // An entry created in the tick the directory last changed leaves its
        // time as is; only a listing taken well after that change is current.
        let settled = SystemTime::now()
            .duration_since(modified)
            .is_ok_and(|age| age >= Duration::from_millis(SETTLED_DIR_MS));
        let modified = (complete && settled).then_some(modified);
        cache.insert(dir.clone(), ChildDir { modified, children });
    }
    cache
        .get(&dir)
        .map(|listed| {
            listed
                .children
                .iter()
                .filter_map(|(id, started)| {
                    started
                        .filter(|started| *started >= since_ms)
                        .map(|started| (id.clone(), started))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The session file of `parent`'s subagent `id`, or of a subagent further
/// down (`Rev.Scout`), when each file on the way names the one above it as its
/// parent session.
pub(super) fn child_session(parent: &Path, id: &str) -> Option<PathBuf> {
    let mut session = parent.to_path_buf();
    let mut start = id.len() - name_in(parent, id).len();
    loop {
        let end = id[start..].find('.').map_or(id.len(), |dot| start + dot);
        let path = child_path(&session, &id[..end])?;
        if header_parent(&path)? != session {
            return None;
        }
        if end == id.len() {
            return Some(path);
        }
        session = path;
        start = end + 1;
    }
}

/// What `parent`'s subagent `id` says in its own file; `None` when it has no
/// file of its own (see `child_session`). The tail is read again only once
/// the file has grown.
fn child_tail(parent: &Path, id: &str) -> Option<ChildTail> {
    let path = child_path(parent, id)?;
    let len = std::fs::metadata(&path).ok()?.len();
    let mut cache = CHILD_TAILS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some((seen, tail)) = cache.get(&path) {
        if *seen == len {
            return Some(tail.clone());
        }
    }
    if header_parent(&path)?.as_path() != parent {
        cache.remove(&path);
        return None;
    }
    let tail = read_child_tail(&path).ok()?;
    if cache.len() >= CACHED_CHILDREN {
        cache.clear();
    }
    cache.insert(path, (len, tail.clone()));
    Some(tail)
}

/// A session file's header: the parent it names and when it started.
struct SessionHeader {
    parent: Option<PathBuf>,
    started_ms: Option<u64>,
}

/// What a file's first lines say about its session header.
enum HeaderRead {
    Session(SessionHeader),
    /// Complete lines without one: another kind of file (`changes.jsonl`).
    NotSession,
    /// Unreadable, or still being written.
    Pending,
}

/// The `parentSession` of the session header in `path`'s first lines.
fn header_parent(path: &Path) -> Option<PathBuf> {
    match session_header(path) {
        HeaderRead::Session(header) => header.parent,
        HeaderRead::NotSession | HeaderRead::Pending => None,
    }
}

/// The session header in `path`'s first lines. omp writes a title line and
/// the header first, so two complete lines without it mean there is none.
fn session_header(path: &Path) -> HeaderRead {
    #[derive(Deserialize)]
    struct Line {
        #[serde(rename = "type", default)]
        kind: Option<String>,
        #[serde(rename = "parentSession", default)]
        parent_session: Option<String>,
        #[serde(default)]
        timestamp: Option<String>,
    }
    let mut head = Vec::new();
    let read =
        File::open(path).and_then(|file| file.take(CHILD_HEADER_BYTES).read_to_end(&mut head));
    if read.is_err() {
        return HeaderRead::Pending;
    }
    let header = head
        .split(|&byte| byte == b'\n')
        .filter_map(|line| serde_json::from_slice::<Line>(line).ok())
        .find(|line| line.kind.as_deref() == Some("session"));
    match header {
        Some(header) => HeaderRead::Session(SessionHeader {
            parent: header.parent_session.map(PathBuf::from),
            started_ms: header
                .timestamp
                .as_deref()
                .and_then(normalize::parse_iso8601_ms),
        }),
        None if head.iter().filter(|&&byte| byte == b'\n').count() >= 2
            || head.len() as u64 >= CHILD_HEADER_BYTES =>
        {
            HeaderRead::NotSession
        }
        None => HeaderRead::Pending,
    }
}

/// `parent`'s subagents that no `task` record on the visible branch lists
/// (`known`) and that may be working: started at or after `since_ms`, no
/// exit since their last activity, and written within `ACTIVE_CHILD_MS` of
/// `now`.
fn active_children(
    parent: &Path,
    known: &HashMap<String, usize>,
    since_ms: u64,
    now: SystemTime,
) -> Vec<TranscriptSubagent> {
    let mut active = Vec::new();
    for (id, started_ms) in child_starts(parent, since_ms) {
        if known.contains_key(&id) {
            continue;
        }
        let Some(path) = child_path(parent, &id) else {
            continue;
        };
        let written = std::fs::metadata(&path).and_then(|meta| meta.modified());
        let recent = written.is_ok_and(|written| {
            now.duration_since(written)
                .map_or(true, |age| age <= Duration::from_millis(ACTIVE_CHILD_MS))
        });
        if !recent {
            continue;
        }
        let Some(tail) = child_tail(parent, &id) else {
            continue;
        };
        if tail.ended.is_some() {
            continue;
        }
        active.push(TranscriptSubagent {
            agent: String::new(),
            label: None,
            task: None,
            status: TranscriptSubagentStatus::Running,
            started_ms,
            finished_ms: None,
            duration_ms: None,
            last_intent: tail.last_intent,
            last_ms: tail.last_ms,
            has_transcript: true,
            id,
        });
    }
    active
}

/// What a subagent's own file says about it.
#[derive(Debug, Clone, Default, PartialEq)]
struct ChildTail {
    last_intent: Option<String>,
    last_ms: Option<u64>,
    /// How and when it ended, once its session exited for good.
    ended: Option<(TranscriptSubagentStatus, u64)>,
}

/// The newest tool intent in the last `CHILD_TAIL_BYTES` of a subagent's file
/// and, when its session exited after its last activity, how it ended: a
/// `yield` (answered or still pending at exit) or a final `stop` completed
/// it, an `error` stop or a provider refusal failed it, and an exit in the
/// middle of its work aborted it.
fn read_child_tail(path: &Path) -> std::io::Result<ChildTail> {
    #[derive(Deserialize)]
    struct TailLine {
        #[serde(rename = "type", default)]
        kind: String,
        #[serde(rename = "customType", default)]
        custom_type: Option<String>,
        #[serde(default)]
        timestamp: Option<String>,
        #[serde(default)]
        data: Option<Value>,
        #[serde(default)]
        message: Option<TailMessage>,
    }
    #[derive(Deserialize)]
    struct TailMessage {
        #[serde(default)]
        role: Option<String>,
        #[serde(rename = "toolName", default)]
        tool_name: Option<String>,
        #[serde(rename = "isError", default)]
        is_error: bool,
        #[serde(rename = "stopReason", default)]
        stop_reason: Option<String>,
    }

    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(CHILD_TAIL_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(CHILD_TAIL_BYTES).read_to_end(&mut bytes)?;
    let mut lines = bytes.split(|&byte| byte == b'\n');
    if start > 0 {
        // The first line is cut.
        lines.next();
    }
    let mut tail = ChildTail::default();
    let mut answered = false;
    let mut last_stop: Option<String> = None;
    for line in lines {
        let Ok(line) = serde_json::from_slice::<TailLine>(line) else {
            continue;
        };
        let ms = line
            .timestamp
            .as_deref()
            .and_then(normalize::parse_iso8601_ms);
        match (line.kind.as_str(), line.custom_type.as_deref()) {
            ("custom", Some("tool_execution_start")) => {
                tail.ended = None;
                if let Some(intent) = line
                    .data
                    .as_ref()
                    .and_then(|data| data.get("intent"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|intent| !intent.is_empty())
                {
                    tail.last_intent = Some(intent.to_owned());
                    tail.last_ms = ms.or(tail.last_ms);
                }
            }
            ("custom", Some("session_exit")) => {
                let pending_yield = line
                    .data
                    .as_ref()
                    .and_then(|data| data.get("pendingToolCalls"))
                    .and_then(Value::as_array)
                    .is_some_and(|calls| {
                        calls.iter().any(|call| {
                            call.get("toolName").and_then(Value::as_str) == Some("yield")
                        })
                    });
                let status = if answered || pending_yield {
                    TranscriptSubagentStatus::Completed
                } else {
                    match last_stop.as_deref() {
                        Some("stop") => TranscriptSubagentStatus::Completed,
                        Some("error") => TranscriptSubagentStatus::Failed,
                        _ => TranscriptSubagentStatus::Aborted,
                    }
                };
                tail.ended = ms.map(|ms| (status, ms));
            }
            // A refusal ends the request in an error, like an `error` stop.
            ("custom", Some("provider_refusal")) => {
                tail.ended = None;
                last_stop = Some("error".to_owned());
            }
            ("message", _) => {
                let Some(message) = line.message else {
                    continue;
                };
                tail.ended = None;
                match message.role.as_deref() {
                    Some("toolResult") if message.tool_name.as_deref() == Some("yield") => {
                        answered = !message.is_error;
                    }
                    Some("assistant") => last_stop = message.stop_reason,
                    Some("user") => {
                        answered = false;
                        last_stop = None;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    Ok(tail)
}

#[derive(Deserialize)]
struct Progress {
    id: String,
    #[serde(default)]
    agent: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    task: Option<String>,
    #[serde(default)]
    assignment: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Deserialize)]
struct SyncResult {
    id: String,
    #[serde(rename = "exitCode", default)]
    exit_code: Option<i64>,
    #[serde(default)]
    aborted: bool,
    #[serde(rename = "durationMs", default)]
    duration_ms: Option<u64>,
}

#[derive(Deserialize)]
struct Job {
    #[serde(rename = "jobId")]
    job_id: String,
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(rename = "durationMs", default)]
    duration_ms: Option<u64>,
}

/// Presence-aware string field for `wait` job identity keys (`agentUrlId`,
/// `id`, `jobId`). Distinguishes an absent key from a present-but-invalid one
/// (empty string, `null`, number, bool, object, array) so a malformed
/// `agentUrlId` never silently falls back to `id`.
#[derive(Default)]
enum FieldString {
    #[default]
    Missing,
    Valid(String),
    Invalid,
}

#[derive(Default)]
struct WaitJob {
    id: FieldString,
    job_id: FieldString,
    agent_url_id: FieldString,
    kind: Option<String>,
    status: Option<String>,
    duration_ms: Option<u64>,
    settled_at_ms: Option<u64>,
    result_text: Option<String>,
    error_text: Option<String>,
}

/// One valid terminal `task` job extracted from a `wait` tool result line.
#[derive(Debug, Clone)]
pub(super) struct SettledWaitJob {
    pub(super) target_id: String,
    pub(super) status: TranscriptSubagentStatus,
    pub(super) duration_ms: Option<u64>,
    pub(super) settled_at_ms: Option<u64>,
}

#[derive(Default)]
struct WaitResultTimestamps {
    line_timestamp: Option<String>,
    message_timestamp: Option<u64>,
}

/// Iterative (non-recursive) RFC 8259 JSON scanner for `wait` toolResult lines.
/// Skips arbitrary valid JSON values — including huge exponents like `1e400`
/// (validated lexically without `f64` conversion) and deeply nested opaque
/// payloads (explicit container stack, no recursion limit) — so malformed
/// sibling rows or deep structured payloads never discard valid `task` jobs.
struct JsonScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonScanner<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn consume_byte(&mut self, expected: u8) -> Result<(), ()> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(())
        }
    }

    fn skip_literal(&mut self, literal: &[u8]) -> Result<(), ()> {
        if self.bytes[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Ok(())
        } else {
            Err(())
        }
    }

    fn scan_string_span(&mut self) -> Result<(usize, usize, bool), ()> {
        let start = self.pos;
        self.consume_byte(b'"')?;
        let mut has_escape = false;
        loop {
            let byte = *self.bytes.get(self.pos).ok_or(())?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok((start, self.pos, has_escape));
                }
                b'\\' => {
                    has_escape = true;
                    self.pos += 1;
                    let esc = *self.bytes.get(self.pos).ok_or(())?;
                    match esc {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                            self.pos += 1;
                        }
                        b'u' => {
                            self.pos += 1;
                            for _ in 0..4 {
                                if !self.bytes.get(self.pos).is_some_and(u8::is_ascii_hexdigit) {
                                    return Err(());
                                }
                                self.pos += 1;
                            }
                        }
                        _ => return Err(()),
                    }
                }
                0x00..=0x1F => return Err(()),
                _ => self.pos += 1,
            }
        }
    }

    /// Consume a lexically valid JSON string and try to decode it as Rust
    /// UTF-8. Returns `Err(())` only for invalid JSON string syntax. Returns
    /// `Ok(None)` when the string is lexically valid JSON (for example, an
    /// escaped lone UTF-16 surrogate like `\ud800` produced by
    /// `JSON.stringify`) that cannot be represented as a Rust `String`, so the
    /// failure stays local to that field/key instead of aborting sibling rows.
    fn read_decoded_string(&mut self) -> Result<Option<Cow<'a, str>>, ()> {
        let (start, end, has_escape) = self.scan_string_span()?;
        if !has_escape {
            Ok(std::str::from_utf8(&self.bytes[start + 1..end - 1])
                .ok()
                .map(Cow::Borrowed))
        } else {
            Ok(serde_json::from_slice::<String>(&self.bytes[start..end])
                .ok()
                .map(Cow::Owned))
        }
    }

    fn scan_number_span(&mut self) -> Result<(usize, usize), ()> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                return Err(());
            }
            while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                return Err(());
            }
            while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        Ok((start, self.pos))
    }

    fn skip_value(&mut self) -> Result<(), ()> {
        enum Container {
            Array,
            Object,
        }
        let mut stack: Vec<Container> = Vec::new();
        'value: loop {
            self.skip_ws();
            match self.peek().ok_or(())? {
                b'{' => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                    } else {
                        self.scan_string_span()?;
                        self.skip_ws();
                        self.consume_byte(b':')?;
                        stack.push(Container::Object);
                        continue 'value;
                    }
                }
                b'[' => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                    } else {
                        stack.push(Container::Array);
                        continue 'value;
                    }
                }
                b'"' => {
                    self.scan_string_span()?;
                }
                b't' => self.skip_literal(b"true")?,
                b'f' => self.skip_literal(b"false")?,
                b'n' => self.skip_literal(b"null")?,
                b'-' | b'0'..=b'9' => {
                    self.scan_number_span()?;
                }
                _ => return Err(()),
            }

            loop {
                match stack.last() {
                    None => return Ok(()),
                    Some(Container::Array) => {
                        self.skip_ws();
                        match self.peek().ok_or(())? {
                            b',' => {
                                self.pos += 1;
                                continue 'value;
                            }
                            b']' => {
                                self.pos += 1;
                                stack.pop();
                            }
                            _ => return Err(()),
                        }
                    }
                    Some(Container::Object) => {
                        self.skip_ws();
                        match self.peek().ok_or(())? {
                            b',' => {
                                self.pos += 1;
                                self.skip_ws();
                                self.scan_string_span()?;
                                self.skip_ws();
                                self.consume_byte(b':')?;
                                continue 'value;
                            }
                            b'}' => {
                                self.pos += 1;
                                stack.pop();
                            }
                            _ => return Err(()),
                        }
                    }
                }
            }
        }
    }

    fn read_lenient_string(&mut self) -> Result<Option<String>, ()> {
        self.skip_ws();
        if self.peek() == Some(b'"') {
            Ok(self.read_decoded_string()?.map(Cow::into_owned))
        } else {
            self.skip_value()?;
            Ok(None)
        }
    }

    fn read_field_string(&mut self) -> Result<FieldString, ()> {
        self.skip_ws();
        if self.peek() == Some(b'"') {
            match self.read_decoded_string()? {
                Some(value) if !value.is_empty() => Ok(FieldString::Valid(value.into_owned())),
                _ => Ok(FieldString::Invalid),
            }
        } else {
            self.skip_value()?;
            Ok(FieldString::Invalid)
        }
    }

    fn read_lenient_u64(&mut self) -> Result<Option<u64>, ()> {
        self.skip_ws();
        if self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            let (start, end) = self.scan_number_span()?;
            let raw = &self.bytes[start..end];
            let parsed = if raw.iter().all(u8::is_ascii_digit) {
                std::str::from_utf8(raw)
                    .ok()
                    .and_then(|digits| digits.parse::<u64>().ok())
            } else {
                None
            };
            Ok(parsed)
        } else {
            self.skip_value()?;
            Ok(None)
        }
    }

    fn scan_object<F>(&mut self, mut on_field: F) -> Result<ControlFlow<()>, ()>
    where
        F: FnMut(&mut Self, &str) -> Result<ControlFlow<()>, ()>,
    {
        self.skip_ws();
        self.consume_byte(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(ControlFlow::Continue(()));
        }
        loop {
            self.skip_ws();
            let key = self.read_decoded_string()?;
            self.skip_ws();
            self.consume_byte(b':')?;
            match key {
                Some(key) => {
                    if on_field(self, key.as_ref())?.is_break() {
                        return Ok(ControlFlow::Break(()));
                    }
                }
                None => {
                    self.skip_value()?;
                }
            }
            self.skip_ws();
            match self.peek().ok_or(())? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Ok(ControlFlow::Continue(()));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_wait_job_object(&mut self) -> Result<Option<SettledWaitJob>, ()> {
        let mut job = WaitJob::default();
        let _ = self.scan_object(|scanner, key| {
            match key {
                "id" => job.id = scanner.read_field_string()?,
                "jobId" => job.job_id = scanner.read_field_string()?,
                "type" => job.kind = scanner.read_lenient_string()?,
                "status" => job.status = scanner.read_lenient_string()?,
                "durationMs" => job.duration_ms = scanner.read_lenient_u64()?,
                "settledAtMs" => job.settled_at_ms = scanner.read_lenient_u64()?,
                "agentUrlId" => job.agent_url_id = scanner.read_field_string()?,
                "resultText" => job.result_text = scanner.read_lenient_string()?,
                "errorText" => job.error_text = scanner.read_lenient_string()?,
                _ => scanner.skip_value()?,
            }
            Ok(ControlFlow::Continue(()))
        })?;
        if job.kind.as_deref() != Some("task") {
            return Ok(None);
        }
        let Some(target_id) = wait_job_target_id(&job) else {
            return Ok(None);
        };
        let Some(status) = wait_job_status(&job, target_id) else {
            return Ok(None);
        };
        Ok(Some(SettledWaitJob {
            target_id: target_id.to_owned(),
            status,
            duration_ms: job.duration_ms,
            settled_at_ms: job.settled_at_ms,
        }))
    }
}

/// Shared streaming decoder for a `wait` toolResult JSONL line. Invokes
/// `on_terminal_task` once per valid terminal `task` job in `message.details.jobs`.
/// Returning `ControlFlow::Break(())` stops immediately on the first match.
fn scan_wait_result_line<F>(body: &[u8], mut on_terminal_task: F) -> Option<WaitResultTimestamps>
where
    F: FnMut(SettledWaitJob) -> ControlFlow<()>,
{
    if std::str::from_utf8(body).is_err() {
        return None;
    }
    let mut scanner = JsonScanner::new(body);
    let mut timestamps = WaitResultTimestamps::default();
    let flow = scanner
        .scan_object(|scanner, key| match key {
            "timestamp" => {
                timestamps.line_timestamp = scanner.read_lenient_string()?;
                Ok(ControlFlow::Continue(()))
            }
            "message" => {
                scanner.skip_ws();
                if scanner.peek() != Some(b'{') {
                    scanner.skip_value()?;
                    return Ok(ControlFlow::Continue(()));
                }
                scanner.scan_object(|scanner, msg_key| match msg_key {
                    "timestamp" => {
                        timestamps.message_timestamp = scanner.read_lenient_u64()?;
                        Ok(ControlFlow::Continue(()))
                    }
                    "details" => {
                        scanner.skip_ws();
                        if scanner.peek() != Some(b'{') {
                            scanner.skip_value()?;
                            return Ok(ControlFlow::Continue(()));
                        }
                        scanner.scan_object(|scanner, details_key| match details_key {
                            "jobs" => {
                                scanner.skip_ws();
                                if scanner.peek() != Some(b'[') {
                                    scanner.skip_value()?;
                                    return Ok(ControlFlow::Continue(()));
                                }
                                scanner.pos += 1;
                                scanner.skip_ws();
                                if scanner.peek() == Some(b']') {
                                    scanner.pos += 1;
                                    return Ok(ControlFlow::Continue(()));
                                }
                                loop {
                                    scanner.skip_ws();
                                    if scanner.peek() == Some(b'{') {
                                        if let Some(settled) = scanner.parse_wait_job_object()? {
                                            if on_terminal_task(settled).is_break() {
                                                return Ok(ControlFlow::Break(()));
                                            }
                                        }
                                    } else {
                                        scanner.skip_value()?;
                                    }
                                    scanner.skip_ws();
                                    match scanner.peek().ok_or(())? {
                                        b',' => scanner.pos += 1,
                                        b']' => {
                                            scanner.pos += 1;
                                            return Ok(ControlFlow::Continue(()));
                                        }
                                        _ => return Err(()),
                                    }
                                }
                            }
                            _ => {
                                scanner.skip_value()?;
                                Ok(ControlFlow::Continue(()))
                            }
                        })
                    }
                    _ => {
                        scanner.skip_value()?;
                        Ok(ControlFlow::Continue(()))
                    }
                })
            }
            _ => {
                scanner.skip_value()?;
                Ok(ControlFlow::Continue(()))
            }
        })
        .ok()?;
    if flow.is_continue() {
        scanner.skip_ws();
        if scanner.pos != scanner.bytes.len() {
            return None;
        }
    }
    Some(timestamps)
}

/// True when a `wait` toolResult line contains at least one valid terminal
/// `task` subagent job. Stops on the first match via the shared streaming
/// decoder used by settlement.
pub(super) fn has_terminal_wait_job(body: &[u8]) -> bool {
    let mut found = false;
    let _ = scan_wait_result_line(body, |_| {
        found = true;
        ControlFlow::Break(())
    });
    found
}

/// Decode all valid terminal `task` jobs and fallback timestamps from a `wait`
/// toolResult line via the shared streaming decoder.
fn decode_wait_result_line(body: &[u8]) -> Option<(u64, Vec<SettledWaitJob>)> {
    let mut jobs = Vec::new();
    let timestamps = scan_wait_result_line(body, |job| {
        jobs.push(job);
        ControlFlow::Continue(())
    })?;
    let fallback_ms = normalize::ts_ms(
        timestamps.message_timestamp,
        timestamps.line_timestamp.as_deref(),
    );
    Some((fallback_ms, jobs))
}

/// The subagent id a `wait` job settles: `agentUrlId` when present (since omp's
/// wait allocator can suffix `id` on collision, e.g. `id: "bg_1-2"` with
/// `agentUrlId: "bg_1"`), falling back to `id` (or `jobId`) ONLY when
/// `agentUrlId` is absent. A present-but-invalid `agentUrlId` (empty string,
/// `null`, number, bool, object, array) never falls back to `id`.
fn wait_job_target_id(job: &WaitJob) -> Option<&str> {
    match &job.agent_url_id {
        FieldString::Valid(url_id) => Some(url_id.as_str()),
        FieldString::Invalid => None,
        FieldString::Missing => match &job.id {
            FieldString::Valid(id) => Some(id.as_str()),
            FieldString::Invalid => None,
            FieldString::Missing => match &job.job_id {
                FieldString::Valid(id) => Some(id.as_str()),
                FieldString::Missing | FieldString::Invalid => None,
            },
        },
    }
}

/// Terminal status of a `task` job reported inside an omp `wait` tool result;
/// `None` while the job is still pending or running.
fn wait_job_status(job: &WaitJob, target_id: &str) -> Option<TranscriptSubagentStatus> {
    let raw = job.status.as_deref()?;
    if matches!(raw, "" | "pending" | "running") {
        return None;
    }
    let envelope_status = |text: Option<&str>| -> Option<TranscriptSubagentStatus> {
        let trimmed = text?.trim_start();
        if !trimmed.starts_with("<task-result ") {
            return None;
        }
        let first_tag = trimmed.find('>').map(|end| &trimmed[..=end])?;
        normalize::task_result_status(first_tag, target_id)
    };
    Some(match raw {
        "completed" => TranscriptSubagentStatus::Completed,
        "cancelled" | "aborted" => TranscriptSubagentStatus::Aborted,
        failed if failed.starts_with("failed") || failed.ends_with("failed") => {
            match envelope_status(job.error_text.as_deref()) {
                Some(TranscriptSubagentStatus::Aborted) => TranscriptSubagentStatus::Aborted,
                _ => TranscriptSubagentStatus::Failed,
            }
        }
        _ => envelope_status(job.result_text.as_deref())
            .or_else(|| envelope_status(job.error_text.as_deref()))
            .unwrap_or(TranscriptSubagentStatus::Unknown),
    })
}

#[derive(Debug, Clone)]
pub(super) struct Spawn {
    subagent: TranscriptSubagent,
    /// Branch position of the `task` result that spawned it.
    position: usize,
    /// When the agent's session exited while this one still ran.
    exited_ms: Option<u64>,
}

fn progress_status(status: Option<&str>) -> TranscriptSubagentStatus {
    match status {
        Some("pending" | "running") => TranscriptSubagentStatus::Running,
        Some("completed") => TranscriptSubagentStatus::Completed,
        Some("failed") => TranscriptSubagentStatus::Failed,
        Some("aborted") => TranscriptSubagentStatus::Aborted,
        _ => TranscriptSubagentStatus::Unknown,
    }
}

fn settle(subagent: &mut TranscriptSubagent, status: TranscriptSubagentStatus, at_ms: u64) {
    subagent.status = status;
    subagent.finished_ms = Some(at_ms);
    subagent.duration_ms = Some(at_ms.saturating_sub(subagent.started_ms));
}

impl View<'_> {
    fn extract_task_result(&self, record: u32) -> Result<Vec<TranscriptSubagent>, TranscriptError> {
        let failed = self.index.record(record).failed;
        let Some(line) = self.parse::<ResultLine>(record)? else {
            return Ok(Vec::new());
        };
        let at_ms = normalize::ts_ms(line.message.timestamp, line.timestamp.as_deref());
        Ok(spawned(line.message.details.as_ref(), failed, at_ms))
    }

    fn extract_async_result(
        &self,
        record: u32,
    ) -> Result<Vec<super::index::CachedAsyncJob>, TranscriptError> {
        let Some(line) = self.parse::<NoteLine>(record)? else {
            return Ok(Vec::new());
        };
        let jobs = line
            .details
            .as_ref()
            .and_then(|details| details.get("jobs"))
            .and_then(|jobs| Vec::<Job>::deserialize(jobs).ok())
            .unwrap_or_default();
        let at_ms = normalize::ts_ms(None, line.timestamp.as_deref());
        let text = normalize::content_text(&line.content);
        Ok(jobs
            .into_iter()
            .filter(|job| job.kind.as_deref() == Some("task"))
            .map(|job| {
                let status = normalize::task_result_status(&text, &job.job_id)
                    .unwrap_or(TranscriptSubagentStatus::Unknown);
                super::index::CachedAsyncJob {
                    job_id: job.job_id,
                    status,
                    at_ms,
                    duration_ms: job.duration_ms,
                }
            })
            .collect())
    }

    fn extract_stamp_ms(&self, record: u32) -> Result<Option<u64>, TranscriptError> {
        Ok(self
            .parse::<StampLine>(record)?
            .and_then(|line| line.timestamp)
            .and_then(|stamp| normalize::parse_iso8601_ms(&stamp)))
    }

    fn update_subagent_branch_cache(
        &self,
        newest_prompt: Option<usize>,
    ) -> Result<(), TranscriptError> {
        let (need_reset, start) = {
            let cache = self.index.subagent_cache.borrow();
            let branch_ok = cache.prefix.matches(self.branch);
            // A SessionExit's effect on a running spawn depends on whether that
            // spawn was in the newest turn. If a SessionExit occurred and a new
            // User turn later changed `newest_prompt`, replay from per-record
            // caches (zero disk I/O) to guarantee exact equivalence.
            let exit_turn_changed =
                cache.saw_session_exit && cache.cached_newest_prompt != newest_prompt;
            if branch_ok && !exit_turn_changed {
                let start = cache.prefix.scanned_len;
                if start == self.branch.len() {
                    return Ok(());
                }
                (false, start)
            } else {
                (true, 0)
            }
        };

        // Pre-populate immutable per-record caches for TaskResult, AsyncResult,
        // and SessionExit with no RefCell borrow held across disk I/O.
        let mut missing_tasks = Vec::new();
        let mut missing_asyncs = Vec::new();
        let mut missing_exits = Vec::new();
        {
            let cache = self.index.subagent_cache.borrow();
            for &record in &self.branch[start..] {
                match self.index.record(record).kind {
                    Kind::TaskResult if !cache.task_results.contains_key(&record) => {
                        missing_tasks.push(record);
                    }
                    Kind::AsyncResult if !cache.async_results.contains_key(&record) => {
                        missing_asyncs.push(record);
                    }
                    Kind::SessionExit if !cache.session_exits.contains_key(&record) => {
                        missing_exits.push(record);
                    }
                    _ => {}
                }
            }
        }
        for record in missing_tasks {
            let items = self.extract_task_result(record)?;
            self.index
                .subagent_cache
                .borrow_mut()
                .task_results
                .insert(record, items);
        }
        for record in missing_asyncs {
            let items = self.extract_async_result(record)?;
            self.index
                .subagent_cache
                .borrow_mut()
                .async_results
                .insert(record, items);
        }
        for record in missing_exits {
            let stamp = self.extract_stamp_ms(record)?;
            self.index
                .subagent_cache
                .borrow_mut()
                .session_exits
                .insert(record, stamp);
        }

        // Move derived branch state out in O(1) (no full Vec/HashMap clone on
        // every append) and invalidate the cached prefix before running the
        // fallible loop. If a `WaitResult` read fails mid-loop, derived branch
        // state remains cleared so the next call cleanly replays from the
        // immutable per-record caches with zero half-applied state.
        let (mut spawns, mut by_id, mut saw_session_exit) = {
            let mut cache = self.index.subagent_cache.borrow_mut();
            cache.prefix = super::index::BranchPrefix::default();
            cache.cached_newest_prompt = None;
            if need_reset {
                cache.spawns.clear();
                cache.by_id.clear();
                cache.saw_session_exit = false;
                (Vec::new(), HashMap::new(), false)
            } else {
                let prev_exit = cache.saw_session_exit;
                cache.saw_session_exit = false;
                (
                    std::mem::take(&mut cache.spawns),
                    std::mem::take(&mut cache.by_id),
                    prev_exit,
                )
            }
        };

        let in_newest_turn = |position: usize| newest_prompt.is_none_or(|prompt| position > prompt);

        for (offset, &record) in self.branch[start..].iter().enumerate() {
            let position = start + offset;
            match self.index.record(record).kind {
                Kind::TaskResult => {
                    let items = self
                        .index
                        .subagent_cache
                        .borrow()
                        .task_results
                        .get(&record)
                        .cloned();
                    let Some(items) = items else {
                        continue;
                    };
                    for subagent in items {
                        let spawn = Spawn {
                            subagent,
                            position,
                            exited_ms: None,
                        };
                        match by_id.get(&spawn.subagent.id).copied() {
                            Some(slot) => spawns[slot] = spawn,
                            None => {
                                let slot = spawns.len();
                                by_id.insert(spawn.subagent.id.clone(), slot);
                                spawns.push(spawn);
                            }
                        }
                    }
                }
                Kind::AsyncResult => {
                    let jobs = self
                        .index
                        .subagent_cache
                        .borrow()
                        .async_results
                        .get(&record)
                        .cloned();
                    let Some(jobs) = jobs else {
                        continue;
                    };
                    for job in jobs {
                        let Some(&slot) = by_id.get(&job.job_id) else {
                            continue;
                        };
                        let spawn = &mut spawns[slot];
                        if spawn.subagent.status != TranscriptSubagentStatus::Running {
                            continue;
                        }
                        settle(&mut spawn.subagent, job.status, job.at_ms);
                        if let Some(duration) = job.duration_ms {
                            spawn.subagent.duration_ms = Some(duration);
                        }
                    }
                }
                Kind::WaitResult => {
                    let any_running = spawns
                        .iter()
                        .any(|s| s.subagent.status == TranscriptSubagentStatus::Running);
                    if !any_running {
                        continue;
                    }
                    let has_cached = self
                        .index
                        .subagent_cache
                        .borrow()
                        .wait_results
                        .contains_key(&record);
                    if !has_cached {
                        let raw = self.read_record_bytes(record)?;
                        let decoded = decode_wait_result_line(&raw);
                        self.index
                            .subagent_cache
                            .borrow_mut()
                            .wait_results
                            .insert(record, decoded);
                    }
                    let wait_entry = self
                        .index
                        .subagent_cache
                        .borrow()
                        .wait_results
                        .get(&record)
                        .and_then(Clone::clone);
                    let Some((fallback_ms, jobs)) = wait_entry else {
                        continue;
                    };
                    for job in jobs {
                        let Some(&slot) = by_id.get(&job.target_id) else {
                            continue;
                        };
                        let spawn = &mut spawns[slot];
                        if spawn.subagent.status != TranscriptSubagentStatus::Running {
                            continue;
                        }
                        let at_ms = job.settled_at_ms.unwrap_or(fallback_ms);
                        settle(&mut spawn.subagent, job.status, at_ms);
                        if let Some(duration) = job.duration_ms {
                            spawn.subagent.duration_ms = Some(duration);
                        }
                    }
                }
                Kind::SessionExit => {
                    saw_session_exit = true;
                    let at_ms = self
                        .index
                        .subagent_cache
                        .borrow()
                        .session_exits
                        .get(&record)
                        .copied()
                        .flatten();
                    for spawn in &mut spawns {
                        if spawn.subagent.status != TranscriptSubagentStatus::Running {
                            continue;
                        }
                        let at_ms = at_ms.unwrap_or(spawn.subagent.started_ms);
                        if in_newest_turn(spawn.position) {
                            // Its own file may still say it finished first.
                            spawn.exited_ms = Some(at_ms);
                        } else {
                            settle(
                                &mut spawn.subagent,
                                TranscriptSubagentStatus::Aborted,
                                at_ms,
                            );
                        }
                    }
                }
                _ => {}
            }
        }

        // All fallible reads succeeded; publish the staged accumulator and
        // prefix atomically.
        let mut cache = self.index.subagent_cache.borrow_mut();
        cache.spawns = spawns;
        cache.by_id = by_id;
        cache.saw_session_exit = saw_session_exit;
        cache.cached_newest_prompt = newest_prompt;
        cache.prefix = super::index::BranchPrefix::of(self.branch);
        Ok(())
    }

    /// [`Self::current_subagents_tallied`] without the tally.
    #[cfg(test)]
    pub(super) fn current_subagents(
        &self,
    ) -> Result<Option<Vec<TranscriptSubagent>>, TranscriptError> {
        Ok(self.current_subagents_tallied()?.0)
    }

    /// Every subagent still running, then those spawned since the newest
    /// prompt; running first, newest first, at most `MAX_SUBAGENTS`; and the
    /// tally of every running one, before that cap. A `/clear` forgets them
    /// all; an exit of the agent aborts the running ones.
    pub(super) fn current_subagents_tallied(
        &self,
    ) -> Result<
        (
            Option<Vec<TranscriptSubagent>>,
            super::background_work::Tally,
        ),
        TranscriptError,
    > {
        let newest_prompt = self
            .branch
            .iter()
            .rposition(|&record| self.index.record(record).kind == Kind::User);
        let in_newest_turn = |position: usize| newest_prompt.is_none_or(|prompt| position > prompt);

        self.update_subagent_branch_cache(newest_prompt)?;

        let mut spawns: Vec<Spawn> = {
            let cache = self.index.subagent_cache.borrow();
            cache
                .spawns
                .iter()
                .filter(|spawn| {
                    spawn.subagent.status == TranscriptSubagentStatus::Running
                        || in_newest_turn(spawn.position)
                })
                .cloned()
                .collect()
        };

        let parent = self.index.path();
        for spawn in &mut spawns {
            let subagent = &mut spawn.subagent;
            // A missing or unreadable file leaves the spawn's own record.
            let tail = child_tail(parent, &subagent.id);
            subagent.has_transcript = tail.is_some();
            let tail = tail.unwrap_or_default();
            subagent.last_intent = tail.last_intent;
            subagent.last_ms = tail.last_ms;
            if subagent.status != TranscriptSubagentStatus::Running {
                continue;
            }
            match (tail.ended, spawn.exited_ms) {
                (Some((status, at_ms)), _) => settle(subagent, status, at_ms),
                (None, Some(at_ms)) => settle(subagent, TranscriptSubagentStatus::Aborted, at_ms),
                (None, None) => {}
            }
        }
        // An older one its own file shows finished is no longer listed.
        spawns.retain(|spawn| {
            spawn.subagent.status == TranscriptSubagentStatus::Running
                || in_newest_turn(spawn.position)
        });

        // Subagents no `task` record lists (spawned from `eval` cells), while
        // they may be working. None from before the newest `/clear`; a
        // `/clear` without a readable time lists none.
        let since_ms = match self.index.reset() {
            None => Some(0),
            Some(reset) => {
                let cached = self
                    .index
                    .subagent_cache
                    .borrow()
                    .reset_stamps
                    .get(&reset)
                    .copied();
                match cached {
                    Some(stamp) => stamp,
                    None => {
                        let stamp = self.extract_stamp_ms(reset)?;
                        self.index
                            .subagent_cache
                            .borrow_mut()
                            .reset_stamps
                            .insert(reset, stamp);
                        stamp
                    }
                }
            }
        };
        if let Some(since_ms) = since_ms {
            let mut active = {
                let cache = self.index.subagent_cache.borrow();
                active_children(parent, &cache.by_id, since_ms, SystemTime::now())
            };
            if !active.is_empty() {
                // A `task` record off the visible branch still owns its subagent.
                let spawned = self.spawned_ids()?;
                active.retain(|subagent| !spawned.contains(&subagent.id));
                active.sort_by(|a, b| a.id.cmp(&b.id));
            }
            let position = self.branch.len();
            spawns.extend(active.into_iter().map(|subagent| Spawn {
                subagent,
                position,
                exited_ms: None,
            }));
        }

        spawns.sort_by(|a, b| {
            let running =
                |spawn: &Spawn| spawn.subagent.status == TranscriptSubagentStatus::Running;
            running(b)
                .cmp(&running(a))
                .then(b.subagent.started_ms.cmp(&a.subagent.started_ms))
                .then(b.position.cmp(&a.position))
        });
        let mut tally = super::background_work::Tally::default();
        for spawn in &spawns {
            tally.note_subagent(spawn.subagent.status);
        }
        spawns.truncate(MAX_SUBAGENTS);
        let subagents =
            (!spawns.is_empty()).then(|| spawns.into_iter().map(|spawn| spawn.subagent).collect());
        Ok((subagents, tally))
    }

    /// Every subagent a `task` record in this session spawned, on any branch.
    fn spawned_ids(&self) -> Result<HashSet<String>, TranscriptError> {
        let start = self.index.subagent_cache.borrow().spawned_ids_scanned;
        let total = self.index.records.len();
        if start < total {
            let mut missing_tasks = Vec::new();
            {
                let cache = self.index.subagent_cache.borrow();
                for record in start..total {
                    if self.index.records[record].kind == Kind::TaskResult {
                        let rec = record as u32;
                        if !cache.task_results.contains_key(&rec) {
                            missing_tasks.push(rec);
                        }
                    }
                }
            }
            for rec in missing_tasks {
                let items = self.extract_task_result(rec)?;
                self.index
                    .subagent_cache
                    .borrow_mut()
                    .task_results
                    .insert(rec, items);
            }
            let mut cache = self.index.subagent_cache.borrow_mut();
            for record in start..total {
                if self.index.records[record].kind == Kind::TaskResult {
                    let rec = record as u32;
                    if let Some(items) = cache.task_results.get(&rec).cloned() {
                        cache.spawned_ids.extend(items.into_iter().map(|s| s.id));
                    }
                }
            }
            cache.spawned_ids_scanned = total;
        }
        Ok(self.index.subagent_cache.borrow().spawned_ids.clone())
    }
}

/// The subagents one `task` result spawned, as of `at_ms`: running while
/// a background spawn (`async.state: "running"`) waits for its result, else
/// settled by the blocking spawn's own `results`.
fn spawned(details: Option<&Value>, failed: bool, at_ms: u64) -> Vec<TranscriptSubagent> {
    let Some(details) = details else {
        return Vec::new();
    };
    let progress = details
        .get("progress")
        .and_then(|progress| Vec::<Progress>::deserialize(progress).ok())
        .unwrap_or_default();
    let results = details
        .get("results")
        .and_then(|results| Vec::<SyncResult>::deserialize(results).ok())
        .unwrap_or_default();
    let background = details
        .get("async")
        .and_then(|state| state.get("state"))
        .and_then(Value::as_str)
        == Some("running");
    progress
        .into_iter()
        .filter(|item| !item.id.is_empty())
        .map(|item| {
            let mut subagent = TranscriptSubagent {
                agent: item.agent.unwrap_or_default(),
                label: item
                    .description
                    .filter(|description| !description.trim().is_empty())
                    .or_else(|| Some(item.id.clone())),
                task: item
                    .assignment
                    .or(item.task)
                    .map(|task| normalize::truncate_chars(task.trim(), normalize::DETAIL_MAX_CHARS))
                    .filter(|task| !task.is_empty()),
                status: TranscriptSubagentStatus::Running,
                started_ms: at_ms,
                finished_ms: None,
                duration_ms: None,
                last_intent: None,
                last_ms: None,
                has_transcript: false,
                id: item.id,
            };
            if background {
                return subagent;
            }
            match results.iter().find(|result| result.id == subagent.id) {
                Some(result) => {
                    let status = if result.aborted {
                        TranscriptSubagentStatus::Aborted
                    } else if result.exit_code == Some(0) {
                        TranscriptSubagentStatus::Completed
                    } else {
                        TranscriptSubagentStatus::Failed
                    };
                    // A blocking spawn's result is written when it ends.
                    let duration = result.duration_ms.unwrap_or(0);
                    subagent.started_ms = at_ms.saturating_sub(duration);
                    settle(&mut subagent, status, at_ms);
                }
                None if failed => settle(&mut subagent, TranscriptSubagentStatus::Failed, at_ms),
                // A blocking spawn without its result: as its progress says,
                // except that nothing will report it ending.
                None => match progress_status(item.status.as_deref()) {
                    TranscriptSubagentStatus::Running => {
                        settle(&mut subagent, TranscriptSubagentStatus::Unknown, at_ms);
                    }
                    status => settle(&mut subagent, status, at_ms),
                },
            }
            subagent
        })
        .collect()
}
