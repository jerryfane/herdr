//! Antigravity CLI (`agy`) conversation reader for `agent.transcript`.
//!
//! `agy` stores each conversation in a WAL-mode SQLite database under
//! `~/.gemini/antigravity-cli/conversations/<uuid>.db` with protobuf-encoded
//! step rows in the `steps` table. Unlike `omp`, `agy` does not report its
//! session path to herdr, so we locate the open `.db` from the pane's live
//! process file descriptors (falling back to `--conversation` / `--resume`
//! arguments or a reported session id).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::api::schema::{
    AskForm, AskFormAnswer, AskFormField, AskFormFieldKind, AskFormOption, AskFormStatus,
    AskQuestion, PendingAsk, TranscriptCompacting, TranscriptEntry, TranscriptModel,
    TranscriptNoteSource, TranscriptPlanItem, TranscriptStepStatus, TranscriptSubagent,
    TranscriptSubagentStatus, TranscriptTaskStatus, TranscriptTurnStatus, TranscriptWorking,
};

use super::normalize::{self, DETAIL_MAX_CHARS, NOTE_BODY_MAX_CHARS, SUMMARY_TEXT};
use super::origin::{self, BrokeredPrompt};
use super::origin_updates::{HeldOrigins, HeldUsers, OwedUpdates};
use super::sqlite_cache::{CacheCheck, SqliteReadCache};
use super::{
    json_len, mark_origins, user_entry, MarkedTurn, Page, PageRequest, TranscriptError,
    DEFAULT_TURNS, MAX_TURNS, PAGE_RECORD_BUDGET,
};

const STEP_TYPE_USER_INPUT: i64 = 14;
const STEP_TYPE_PLANNER_RESPONSE: i64 = 15;
const STEP_TYPE_CHECKPOINT: i64 = 23;
const STEP_TYPE_EPHEMERAL: i64 = 101;
const STEP_TYPE_GENERIC: i64 = 132;

const STATUS_PENDING: i64 = 1;
const STATUS_RUNNING: i64 = 2;
const STATUS_DONE: i64 = 3;
const STATUS_CANCELED: i64 = 6;
const STATUS_ERROR: i64 = 7;
const STATUS_GENERATING: i64 = 8;
const STATUS_WAITING: i64 = 9;

const CURSOR_VERSION: &str = "agy1";

/// Subagents one page lists at most (matches omp `subagents.rs`).
const MAX_SUBAGENTS: usize = 20;
/// Bounded child `.db` inspection cache size.
const CACHED_CHILD_DBS: usize = 256;
/// Bounded warm `agy` conversation cache size.
const CACHED_CONVERSATIONS: usize = 64;
/// Server restart notice emitted by `agy` when prior subagents were stopped.
const SERVER_RESTART_NOTICE: &str =
    "All your subagents and background tasks have been stopped due to server restart.";
/// Value `agy` records when a question is skipped with Esc.
pub(crate) const AGY_USER_SKIPPED: &str = "User Skipped";

#[cfg(test)]
thread_local! {
    /// Step rows decoded on this thread, so tests can prove warm / incremental
    /// reads do not re-decode unchanged rows.
    static AGY_STEP_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

const AGY_DETAIL_KEYS: &[&str] = &[
    "CommandLine",
    "Path",
    "command",
    "path",
    "file",
    "Query",
    "query",
    "Url",
    "url",
    "Prompt",
    "prompt",
    "Description",
    "description",
    "TaskId",
    "Recipient",
    "Role",
    "target",
    "task",
];

// ---------------------------------------------------------------------------
// Pane process -> conversation .db resolution
// ---------------------------------------------------------------------------

/// Resolve the live Antigravity conversation `.db` path for a pane.
///
/// Always inspects the pane's live foreground processes (and session processes
/// as a fallback) for an open `.../conversations/<id>.db` or
/// `.../presence/<id>.lock` file descriptor so an in-process conversation
/// switch is observed immediately. Falls back to `--conversation`/`--resume`/`-r`
/// CLI flags or a reported session id under the default Antigravity app data
/// directory.
pub(crate) fn resolve_db_path(
    shell_pid: Option<u32>,
    reported_session_id: Option<&str>,
    reported_session_path: Option<&Path>,
) -> Option<PathBuf> {
    let mut preferred_id = reported_conversation_id(reported_session_id, reported_session_path);

    if let Some(pid) = shell_pid {
        let (proc_ev, argv_id) = ProcessDbEvidence::collect_foreground(pid, preferred_id.is_none());
        if preferred_id.is_none() {
            preferred_id = argv_id;
        }
        return rank_db_evidence(
            &proc_ev.fg,
            || proc_ev.collect_session(),
            preferred_id.as_deref(),
            reported_session_path,
            antigravity_app_data_dir,
        );
    }

    reported_conversation_db(
        preferred_id.as_deref(),
        reported_session_path,
        antigravity_app_data_dir,
    )
}

/// The conversation a session report names: its id, else the one its
/// `brain/<id>/...` path lies under.
pub(crate) fn reported_conversation_id(
    reported_session_id: Option<&str>,
    reported_session_path: Option<&Path>,
) -> Option<String> {
    reported_session_id
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .or_else(|| reported_session_path.and_then(conversation_id_from_brain_path))
        .map(str::to_owned)
}

/// The conversation `.db` of the session `id` (else the one
/// `reported_path` lies under) found on disk without open-file evidence:
/// next to the reported `brain/<id>/...` path, else under the app data
/// directory `app_data_dir` yields, asked only when needed.
fn reported_conversation_db<P: AsRef<Path>>(
    id: Option<&str>,
    reported_path: Option<&Path>,
    app_data_dir: impl FnOnce() -> Option<P>,
) -> Option<PathBuf> {
    let exists = |path: &Path| path.is_file() || path.parent().is_some_and(Path::is_dir);
    if let Some(path) = reported_path.and_then(|path| conversation_db_from_brain_path(path, id)) {
        if exists(&path) {
            return Some(path);
        }
    }
    let id = id.filter(|id| is_valid_conversation_id(id))?;
    let path = app_data_dir()?
        .as_ref()
        .join("conversations")
        .join(format!("{id}.db"));
    exists(&path).then_some(path)
}

/// The conversation `.db` a pane's agy shows now, from positive descriptor
/// evidence only: the conversation whose presence lock (else whose `.db`)
/// the processes the pane's agy owns hold open: its foreground job (the
/// agy in front and the helpers in its process group) and the pane's own
/// process. `None` when none has one open, when the strongest evidence names
/// more than one conversation, or where open files cannot be inspected.
///
/// Other jobs of the pane's session (a suspended or background agy) are
/// never asked: a lock they hold belongs to a conversation the agy in front
/// does not show. Unlike [`resolve_db_path`], no reported, remembered or
/// launch-flag id picks or filters the conversation: agy can switch
/// conversations in the same process without telling herdr, so only what it
/// holds open now is trusted. Scans open files: call it off the app thread.
pub(crate) fn resolve_live_db_path(shell_pid: Option<u32>) -> Option<PathBuf> {
    let owned = ProcessDbEvidence::collect_owned(shell_pid?);
    if let Some(found) = sole_locked_conversation(&owned) {
        return found;
    }
    sole_open_conversation(&owned).flatten()
}

/// The conversation whose presence lock `evidence` holds: `None` without a
/// lock, `Some(None)` when locks name more than one conversation.
fn sole_locked_conversation(evidence: &OpenDbEvidence) -> Option<Option<PathBuf>> {
    let mut locks = evidence.presence_locks.iter();
    let (id, lock_db) = locks.next()?;
    if locks.next().is_some() {
        return Some(None);
    }
    let open_db = evidence
        .db_candidates
        .iter()
        .find(|(open_id, _)| open_id == id)
        .map(|(_, path)| path);
    Some(Some(open_db.unwrap_or(lock_db).clone()))
}

/// The one conversation `.db` `evidence` holds open: `None` without one,
/// `Some(None)` when it holds more than one open.
fn sole_open_conversation(evidence: &OpenDbEvidence) -> Option<Option<PathBuf>> {
    match evidence.db_candidates.as_slice() {
        [] => None,
        [(_, path)] => Some(Some(path.clone())),
        _ => Some(None),
    }
}

/// The pane's foreground processes, agy-looking ones first, and, with
/// `find_argv_id`, the conversation the first `--conversation`/`--resume`/`-r`
/// flag among their command lines names.
fn foreground_processes(shell_pid: u32, find_argv_id: bool) -> (Vec<u32>, Option<String>) {
    let Some(job) = crate::detect::foreground_job(shell_pid) else {
        return (Vec::new(), None);
    };
    let mut argv_id = None;
    let mut agy_procs = Vec::new();
    let mut other_procs = Vec::new();
    for proc_info in job.processes {
        if find_argv_id && argv_id.is_none() {
            argv_id = proc_info
                .argv
                .as_deref()
                .and_then(conversation_id_from_argv);
        }
        if is_agy_process(&proc_info.name, proc_info.argv0.as_deref()) {
            agy_procs.push(proc_info.pid);
        } else {
            other_procs.push(proc_info.pid);
        }
    }
    agy_procs.extend(other_procs);
    (agy_procs, argv_id)
}

/// Lazily acquired open-file evidence for a pane's foreground process group
/// and remaining session processes. [`resolve_db_path`] ranks both;
/// [`resolve_live_db_path`] asks only [`Self::collect_owned`]. Both collect
/// through [`foreground_processes`] and [`OpenDbEvidence::from_processes`]
/// while each resolver keeps its own selection policy.
struct ProcessDbEvidence {
    shell_pid: u32,
    fg_pids: Vec<u32>,
    fg: OpenDbEvidence,
}

impl ProcessDbEvidence {
    fn collect_foreground(shell_pid: u32, find_argv_id: bool) -> (Self, Option<String>) {
        let (fg_pids, argv_id) = foreground_processes(shell_pid, find_argv_id);
        let fg = OpenDbEvidence::from_processes(&fg_pids);
        (
            Self {
                shell_pid,
                fg_pids,
                fg,
            },
            argv_id,
        )
    }

    fn collect_session(&self) -> OpenDbEvidence {
        let seen: HashSet<u32> = self.fg_pids.iter().copied().collect();
        let others: Vec<u32> = crate::platform::session_processes(self.shell_pid)
            .into_iter()
            .filter(|proc_pid| !seen.contains(proc_pid))
            .collect();
        OpenDbEvidence::from_processes(&others)
    }

    /// Evidence from the processes whose descriptors belong to the pane's
    /// current agy: its foreground job, plus the pane's own process (agy
    /// itself when the pane was started with it).
    fn collect_owned(shell_pid: u32) -> OpenDbEvidence {
        let (mut pids, _) = foreground_processes(shell_pid, false);
        if !pids.contains(&shell_pid) {
            pids.push(shell_pid);
        }
        OpenDbEvidence::from_processes(&pids)
    }
}

/// Ranks foreground and session open-file evidence alongside an optional
/// reported root session, lazily collecting session descriptors only when no
/// foreground presence lock already decides the conversation:
/// 1. Confirmed live presence lock (foreground, then session) — beats a stale
///    reported ID.
/// 2. Foreground open `.db` descriptor matching the reported root ID.
/// 3. Sole foreground open conversation `.db` — foreground `agy` itself
///    switched conversations, beating a stale reported root and agreeing with
///    [`resolve_live_db_path`].
/// 4. Session open `.db` matching the reported root ID, else reported root
///    `.db` file existing on disk — outranks an unrelated unlocked `.db` held
///    only by a child/descendant process (or ambiguous multi-DB foreground
///    descriptors).
/// 5. Unlocked open `.db` fallback (foreground, then session), else
///    directory-only reported root fallback for newly created conversations.
fn rank_db_evidence<P: AsRef<Path>>(
    fg_evidence: &OpenDbEvidence,
    session_evidence: impl FnOnce() -> OpenDbEvidence,
    preferred_id: Option<&str>,
    reported_path: Option<&Path>,
    app_data_dir: impl FnOnce() -> Option<P>,
) -> Option<PathBuf> {
    if let Some(path) = fg_evidence.locked_db(preferred_id) {
        return Some(path);
    }
    let session = session_evidence();
    if let Some(path) = session.locked_db(preferred_id) {
        return Some(path);
    }
    if let Some(pref) = preferred_id {
        if let Some(path) = fg_evidence.open_db_matching(pref) {
            return Some(path);
        }
    }
    if let Some(Some(path)) = sole_open_conversation(fg_evidence) {
        return Some(path);
    }
    if let Some(pref) = preferred_id {
        if let Some(path) = session.open_db_matching(pref) {
            return Some(path);
        }
    }
    let reported = reported_conversation_db(preferred_id, reported_path, app_data_dir);
    if reported.as_ref().is_some_and(|path| path.is_file()) {
        return reported;
    }
    fg_evidence
        .any_open_db()
        .or_else(|| session.any_open_db())
        .or(reported)
}

/// Resolve the live Antigravity conversation ID for a pane from its open
/// conversation database path (or CLI flags / reported session).
pub(crate) fn resolve_conversation_id(
    shell_pid: Option<u32>,
    reported_session_id: Option<&str>,
    reported_session_path: Option<&Path>,
) -> Option<String> {
    let db_path = resolve_db_path(shell_pid, reported_session_id, reported_session_path)?;
    conversation_id_from_db_path(&db_path)
}

pub(crate) fn conversation_id_from_db_path(path: &Path) -> Option<String> {
    if path.extension().and_then(|e| e.to_str()) != Some("db") {
        return None;
    }
    let stem = path.file_stem()?.to_str()?.trim();
    is_valid_conversation_id(stem).then(|| stem.to_owned())
}

/// Extract `<id>` from `<app_data_dir>/brain/<id>/...`.
fn conversation_id_from_brain_path(path: &Path) -> Option<&str> {
    let mut iter = path.components();
    while let Some(comp) = iter.next() {
        if comp.as_os_str() == "brain" {
            let id = iter.next()?.as_os_str().to_str()?;
            return is_valid_conversation_id(id).then_some(id);
        }
    }
    None
}

/// Derive `<app_data_dir>/conversations/<id>.db` from a reported path under
/// `<app_data_dir>/brain/<id>/...` so custom app data directories work even
/// when open-file enumeration is unavailable (e.g. Windows).
pub(crate) fn conversation_db_from_brain_path(
    reported_path: &Path,
    preferred_id: Option<&str>,
) -> Option<PathBuf> {
    let mut app_dir = PathBuf::new();
    let mut iter = reported_path.components();
    let mut found_brain = false;
    let mut path_id = None;
    while let Some(comp) = iter.next() {
        if comp.as_os_str() == "brain" {
            found_brain = true;
            path_id = iter
                .next()
                .and_then(|c| c.as_os_str().to_str())
                .filter(|id| is_valid_conversation_id(id));
            break;
        }
        app_dir.push(comp);
    }
    if !found_brain || app_dir.as_os_str().is_empty() {
        return None;
    }
    let id = preferred_id
        .filter(|id| is_valid_conversation_id(id))
        .or(path_id)?;
    Some(app_dir.join("conversations").join(format!("{id}.db")))
}

fn is_agy_process(name: &str, argv0: Option<&str>) -> bool {
    let matches = |value: &str| {
        let lower = value.to_ascii_lowercase();
        lower == "agy" || lower.ends_with("/agy") || lower.contains("antigravity")
    };
    matches(name) || argv0.is_some_and(matches)
}

/// Parse `--conversation`, `--resume`, or `-r` from an `agy` command line.
pub(crate) fn conversation_id_from_argv(argv: &[String]) -> Option<String> {
    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        if let Some(val) = arg
            .strip_prefix("--conversation=")
            .or_else(|| arg.strip_prefix("--resume="))
            .or_else(|| arg.strip_prefix("-r="))
        {
            if is_valid_conversation_id(val) {
                return Some(val.to_owned());
            }
        } else if matches!(arg.as_str(), "--conversation" | "--resume" | "-r") {
            if let Some(next) = iter.next() {
                if is_valid_conversation_id(next) {
                    return Some(next.clone());
                }
            }
        }
    }
    None
}

fn is_valid_conversation_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.contains('/')
        && !value.contains('\\')
        && !value.contains("..")
        && !value.chars().any(char::is_control)
}

/// Single-pass parsed conversation `.db` and presence `.lock` evidence from a
/// list of open file descriptors.
#[derive(Debug, Default)]
struct OpenDbEvidence {
    db_candidates: Vec<(String, PathBuf)>,
    presence_locks: HashMap<String, PathBuf>,
}

impl OpenDbEvidence {
    /// The evidence the open files of `pids` carry.
    fn from_processes(pids: &[u32]) -> Self {
        let mut files = Vec::new();
        for &pid in pids {
            files.extend(crate::platform::process_open_files(pid));
        }
        Self::from_paths(&files)
    }

    fn from_paths(paths: &[PathBuf]) -> Self {
        let mut db_candidates: Vec<(String, PathBuf)> = Vec::new();
        let mut presence_locks: HashMap<String, PathBuf> = HashMap::new();

        for path in paths {
            let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let parent_name = path
                .parent()
                .and_then(Path::file_name)
                .and_then(|s| s.to_str());

            if parent_name == Some("conversations") {
                if let Some(stem) = file_name.strip_suffix(".db") {
                    if is_valid_conversation_id(stem)
                        && !db_candidates.iter().any(|(_, existing)| existing == path)
                    {
                        db_candidates.push((stem.to_owned(), path.clone()));
                    }
                }
            } else if parent_name == Some("presence") {
                if let Some(stem) = file_name.strip_suffix(".lock") {
                    if is_valid_conversation_id(stem) {
                        if let Some(app_dir) = path.parent().and_then(Path::parent) {
                            presence_locks.insert(
                                stem.to_owned(),
                                app_dir.join("conversations").join(format!("{stem}.db")),
                            );
                        }
                    }
                }
            }
        }
        Self {
            db_candidates,
            presence_locks,
        }
    }

    /// Picks a presence-locked conversation DB (confirmed live UI
    /// conversation), using `preferred_id` only to break ties among live locks.
    fn locked_db(&self, preferred_id: Option<&str>) -> Option<PathBuf> {
        if self.presence_locks.is_empty() {
            return None;
        }
        if let Some(pref) = preferred_id {
            if self.presence_locks.contains_key(pref) {
                if let Some((_, path)) = self.db_candidates.iter().find(|(id, _)| id == pref) {
                    return Some(path.clone());
                }
                return self.presence_locks.get(pref).cloned();
            }
        }
        if let Some((_, path)) = self
            .db_candidates
            .iter()
            .find(|(id, _)| self.presence_locks.contains_key(id))
        {
            return Some(path.clone());
        }
        // agy holds the presence lock of the conversation its UI shows.
        // Subagents run in the same process and keep their own `.db` open
        // without a lock, and the root's `.db` may be closed while one works,
        // so a lock outranks an unlocked open `.db`.
        self.presence_locks
            .iter()
            .min_by(|a, b| a.0.cmp(b.0))
            .map(|(_, path)| path.clone())
    }

    fn open_db_matching(&self, preferred_id: &str) -> Option<PathBuf> {
        self.db_candidates
            .iter()
            .find(|(id, _)| id == preferred_id)
            .map(|(_, path)| path.clone())
    }

    fn any_open_db(&self) -> Option<PathBuf> {
        self.db_candidates.first().map(|(_, path)| path.clone())
    }
}

/// Pick the conversation `.db` path from a list of open file paths.
///
/// Matches `<appDataDir>/conversations/<id>.db` (ignoring `-wal`, `-shm`, and
/// `<appDataDir>/conversation_summaries.db`), preferring confirmed live
/// presence locks over unlocked open `.db` descriptors and using `preferred_id`
/// only as a tie-breaker among equally strong live candidates (never letting a
/// stale reported ID discard a live open conversation).
#[cfg(test)]
pub(crate) fn extract_db_from_open_files(
    paths: &[PathBuf],
    preferred_id: Option<&str>,
) -> Option<PathBuf> {
    let evidence = OpenDbEvidence::from_paths(paths);
    evidence
        .locked_db(preferred_id)
        .or_else(|| preferred_id.and_then(|pref| evidence.open_db_matching(pref)))
        .or_else(|| evidence.any_open_db())
}

/// The Antigravity app data directory: `ANTIGRAVITY_APP_DATA_DIR`, else
/// `~/.gemini/antigravity-cli`.
fn antigravity_app_data_dir() -> Option<PathBuf> {
    if let Ok(app_dir) = std::env::var("ANTIGRAVITY_APP_DATA_DIR") {
        let trimmed = app_dir.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    Some(home.join(".gemini").join("antigravity-cli"))
}

// ---------------------------------------------------------------------------
// Minimal protobuf wire reader (read-only, zero panics)
// ---------------------------------------------------------------------------

enum PbVal<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed32,
    Fixed64,
}

struct PbField<'a> {
    num: u32,
    val: PbVal<'a>,
}

fn decode_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val: u64 = 0;
    let mut shift: u32 = 0;
    while *pos < buf.len() {
        let byte = buf[*pos];
        *pos += 1;
        if shift >= 64 {
            return None;
        }
        val |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn decode_pb(buf: &[u8]) -> Option<Vec<PbField<'_>>> {
    let mut pos = 0;
    let mut fields = Vec::new();
    while pos < buf.len() {
        let tag = decode_varint(buf, &mut pos)?;
        let num = u32::try_from(tag >> 3).ok()?;
        if num == 0 {
            return None;
        }
        let wire = tag & 0x7;
        let val = match wire {
            0 => PbVal::Varint(decode_varint(buf, &mut pos)?),
            1 => {
                if pos.checked_add(8)? > buf.len() {
                    return None;
                }
                pos += 8;
                PbVal::Fixed64
            }
            2 => {
                let len = usize::try_from(decode_varint(buf, &mut pos)?).ok()?;
                let end = pos.checked_add(len)?;
                if end > buf.len() {
                    return None;
                }
                let slice = &buf[pos..end];
                pos = end;
                PbVal::Bytes(slice)
            }
            5 => {
                if pos.checked_add(4)? > buf.len() {
                    return None;
                }
                pos += 4;
                PbVal::Fixed32
            }
            _ => return None,
        };
        fields.push(PbField { num, val });
    }
    Some(fields)
}

fn pb_str<'a>(fields: &'a [PbField<'a>], num: u32) -> Option<&'a str> {
    fields.iter().find_map(|field| {
        if field.num == num {
            if let PbVal::Bytes(bytes) = field.val {
                return std::str::from_utf8(bytes).ok();
            }
        }
        None
    })
}

fn pb_bytes<'a>(fields: &'a [PbField<'a>], num: u32) -> Option<&'a [u8]> {
    fields.iter().find_map(|field| {
        if field.num == num {
            if let PbVal::Bytes(bytes) = field.val {
                return Some(bytes);
            }
        }
        None
    })
}

fn pb_timestamp_ms(buf: &[u8]) -> Option<u64> {
    let fields = decode_pb(buf)?;
    let mut secs: u64 = 0;
    let mut nanos: u64 = 0;
    for field in fields {
        if let PbVal::Varint(v) = field.val {
            match field.num {
                1 => secs = v,
                2 => nanos = v,
                _ => {}
            }
        }
    }
    if secs == 0 && nanos == 0 {
        return None;
    }
    Some(secs.saturating_mul(1_000).saturating_add(nanos / 1_000_000))
}

// ---------------------------------------------------------------------------
// Decoded step representation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct DecodedStep {
    idx: u32,
    status: i64,
    step_id: String,
    created_ms: u64,
    completed_ms: Option<u64>,
    payload: StepPayload,
}

#[derive(Debug, Clone)]
enum StepPayload {
    User {
        text: String,
    },
    Planner {
        thinking: String,
        reply: String,
        has_tool_calls: bool,
    },
    Tool {
        call_id: String,
        tool: String,
        args_json: Option<Value>,
        kv_args: Vec<(String, String)>,
        ui_verb: Option<String>,
        error_message: Option<String>,
        ask_answer: Option<Vec<(usize, String)>>,
        spawned_subagent_id: Option<String>,
    },
    Ephemeral {
        tag: String,
        body: String,
    },
    Checkpoint {
        tokens_before: Option<u64>,
        tokens_after: Option<u64>,
    },
    Ignored,
}

impl DecodedStep {
    fn is_user(&self) -> bool {
        matches!(&self.payload, StepPayload::User { text } if !text.trim().is_empty())
    }

    fn is_rendered(&self) -> bool {
        match &self.payload {
            StepPayload::User { text } => !text.trim().is_empty(),
            StepPayload::Planner {
                thinking, reply, ..
            } => !thinking.trim().is_empty() || !reply.trim().is_empty(),
            StepPayload::Tool { .. } => true,
            StepPayload::Ephemeral { tag, body } => {
                tag != "work_efficiently_reminder" && !body.trim().is_empty()
            }
            StepPayload::Checkpoint { .. } => {
                !self.is_running() && !matches!(self.status, STATUS_CANCELED | STATUS_ERROR)
            }
            StepPayload::Ignored => false,
        }
    }

    fn is_running(&self) -> bool {
        matches!(
            self.status,
            STATUS_PENDING | STATUS_RUNNING | STATUS_GENERATING | STATUS_WAITING
        ) && matches!(
            self.payload,
            StepPayload::Tool { .. } | StepPayload::Planner { .. } | StepPayload::Checkpoint { .. }
        )
    }

    fn plan_items(&self) -> Option<Vec<TranscriptPlanItem>> {
        match &self.payload {
            StepPayload::Tool {
                tool, args_json, ..
            } if tool == "update_steps" => parse_update_steps_plan(args_json.as_ref()),
            _ => None,
        }
    }
}

struct ParsedMeta {
    created_ms: u64,
    completed_ms: Option<u64>,
    step_id: Option<String>,
    tool_call_id: Option<String>,
    tool_name: Option<String>,
    tool_args_json: Option<Value>,
    tokens_before: Option<u64>,
}

fn parse_metadata(buf: &[u8]) -> ParsedMeta {
    let mut meta = ParsedMeta {
        created_ms: 0,
        completed_ms: None,
        step_id: None,
        tool_call_id: None,
        tool_name: None,
        tool_args_json: None,
        tokens_before: None,
    };
    let Some(fields) = decode_pb(buf) else {
        return meta;
    };
    for field in fields {
        if let PbVal::Bytes(bytes) = field.val {
            match field.num {
                1 => {
                    if let Some(ms) = pb_timestamp_ms(bytes) {
                        meta.created_ms = ms;
                    }
                }
                4 => {
                    if let Some(tc) = decode_pb(bytes) {
                        meta.tool_call_id =
                            pb_str(&tc, 1).filter(|s| !s.is_empty()).map(str::to_owned);
                        meta.tool_name =
                            pb_str(&tc, 2).filter(|s| !s.is_empty()).map(str::to_owned);
                        meta.tool_args_json =
                            pb_str(&tc, 3).and_then(|raw| serde_json::from_str::<Value>(raw).ok());
                    }
                }
                8 => {
                    meta.completed_ms = pb_timestamp_ms(bytes);
                }
                9 => {
                    if let Some(usage) = decode_pb(bytes) {
                        let mut uncached: u64 = 0;
                        let mut cached: u64 = 0;
                        for u in usage {
                            if let PbVal::Varint(v) = u.val {
                                match u.num {
                                    2 => uncached = v,
                                    5 => cached = v,
                                    _ => {}
                                }
                            }
                        }
                        let total = uncached.saturating_add(cached);
                        if total > 0 {
                            meta.tokens_before = Some(total);
                        }
                    }
                }
                35 => {
                    if let Ok(id) = std::str::from_utf8(bytes) {
                        if !id.is_empty() {
                            meta.step_id = Some(id.to_owned());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    meta
}

fn parse_error_details(buf: &[u8]) -> Option<String> {
    let fields = decode_pb(buf)?;
    pb_str(&fields, 2)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| pb_str(&fields, 3).filter(|s| !s.trim().is_empty()))
        .map(str::to_owned)
}

fn decode_step_row(
    idx: u32,
    step_type: i64,
    status: i64,
    metadata_blob: Option<&[u8]>,
    error_blob: Option<&[u8]>,
    payload_blob: Option<&[u8]>,
) -> DecodedStep {
    decode_step_row_with_ci(
        idx,
        step_type,
        status,
        metadata_blob,
        error_blob,
        payload_blob,
    )
    .0
}

fn decode_step_row_with_ci(
    idx: u32,
    step_type: i64,
    status: i64,
    metadata_blob: Option<&[u8]>,
    error_blob: Option<&[u8]>,
    payload_blob: Option<&[u8]>,
) -> (
    DecodedStep,
    Vec<super::ci_checks::MentionSeed>,
    super::gitmoot_reviews::ExtractedRuns,
) {
    #[cfg(test)]
    AGY_STEP_DECODES.with(|decodes| decodes.set(decodes.get() + 1));
    let payload_fields = payload_blob.and_then(decode_pb).unwrap_or_default();
    let meta = metadata_blob
        .or_else(|| pb_bytes(&payload_fields, 5))
        .map(parse_metadata)
        .unwrap_or(ParsedMeta {
            created_ms: 0,
            completed_ms: None,
            step_id: None,
            tool_call_id: None,
            tool_name: None,
            tool_args_json: None,
            tokens_before: None,
        });
    let step_id = meta.step_id.unwrap_or_else(|| format!("agy-{idx}"));
    let mut ci_output_mentions = Vec::new();
    let mut review_output_runs = super::gitmoot_reviews::ExtractedRuns::default();

    let payload = match step_type {
        STEP_TYPE_USER_INPUT => {
            let text = pb_bytes(&payload_fields, 19)
                .and_then(decode_pb)
                .map(|u| {
                    if let Some(direct) = pb_str(&u, 2).filter(|s| !s.is_empty()) {
                        return direct.to_owned();
                    }
                    u.iter()
                        .filter(|f| f.num == 3)
                        .filter_map(|f| match f.val {
                            PbVal::Bytes(b) => decode_pb(b).and_then(|item| {
                                pb_str(&item, 1)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_owned)
                            }),
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                        .join("\n\n")
                })
                .unwrap_or_default();
            StepPayload::User { text }
        }
        STEP_TYPE_PLANNER_RESPONSE => {
            let (thinking, reply, has_tool_calls) = pb_bytes(&payload_fields, 20)
                .and_then(decode_pb)
                .map(|p| {
                    let thinking = pb_str(&p, 3).unwrap_or_default().to_owned();
                    let reply = pb_str(&p, 8)
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| pb_str(&p, 1).filter(|s| !s.trim().is_empty()))
                        .unwrap_or_default()
                        .to_owned();
                    let has_tool_calls = p.iter().any(|f| f.num == 7);
                    (thinking, reply, has_tool_calls)
                })
                .unwrap_or_default();
            StepPayload::Planner {
                thinking,
                reply,
                has_tool_calls,
            }
        }
        STEP_TYPE_GENERIC => {
            let mut kv_args = Vec::new();
            let mut ui_verb = None;
            let mut ask_answer = None;
            let mut spawned_subagent_id = None;
            let is_ask = meta.tool_name.as_deref() == Some("ask_question");
            let is_invoke_subagent = meta.tool_name.as_deref() == Some("invoke_subagent");
            let is_shell = meta
                .tool_name
                .as_deref()
                .is_some_and(super::ci_checks::is_shell_tool);
            if let Some(g_fields) = pb_bytes(&payload_fields, 140).and_then(decode_pb) {
                for field in &g_fields {
                    if field.num == 1 {
                        if let PbVal::Bytes(b) = field.val {
                            if let Some(kv) = decode_pb(b) {
                                if let (Some(k), Some(v)) = (pb_str(&kv, 1), pb_str(&kv, 2)) {
                                    kv_args.push((k.to_owned(), v.to_owned()));
                                }
                            }
                        }
                    } else if field.num == 2 {
                        if let PbVal::Bytes(b) = field.val {
                            if let Some(res) = decode_pb(b) {
                                if is_ask {
                                    if let Some(text) = pb_str(&res, 1) {
                                        ask_answer = parse_agy_ask_answers_numbered(text);
                                    }
                                } else if is_invoke_subagent {
                                    if let Some(text) = pb_str(&res, 1) {
                                        spawned_subagent_id = extract_spawned_subagent_id(text);
                                    }
                                } else if is_shell {
                                    if let Some(text) = pb_str(&res, 1) {
                                        ci_output_mentions
                                            .extend(super::ci_checks::extract_from_output(text));
                                        let extracted =
                                            super::gitmoot_reviews::extract_requested_runs(text);
                                        for run_id in extracted.plain {
                                            if !review_output_runs.plain.contains(&run_id) {
                                                review_output_runs.plain.push(run_id);
                                            }
                                        }
                                        for run_id in extracted.json {
                                            if !review_output_runs.json.contains(&run_id) {
                                                review_output_runs.json.push(run_id);
                                            }
                                        }
                                    }
                                }
                                if let Some(ui) = pb_bytes(&res, 3).and_then(decode_pb) {
                                    ui_verb = pb_str(&ui, 5)
                                        .filter(|s| !s.trim().is_empty())
                                        .map(str::to_owned);
                                }
                            }
                        }
                    }
                }
            }
            let error_message = error_blob
                .or_else(|| pb_bytes(&payload_fields, 31))
                .and_then(parse_error_details);
            StepPayload::Tool {
                call_id: meta.tool_call_id.unwrap_or_else(|| step_id.clone()),
                tool: meta.tool_name.unwrap_or_else(|| "tool".to_owned()),
                args_json: meta.tool_args_json,
                kv_args,
                ui_verb,
                error_message,
                ask_answer,
                spawned_subagent_id,
            }
        }
        STEP_TYPE_CHECKPOINT => StepPayload::Checkpoint {
            tokens_before: meta.tokens_before,
            tokens_after: None,
        },
        STEP_TYPE_EPHEMERAL => {
            let (tag, body) = pb_bytes(&payload_fields, 114)
                .and_then(decode_pb)
                .map(|e| {
                    let body = pb_str(&e, 1).unwrap_or_default().to_owned();
                    let tag = pb_str(&e, 3).unwrap_or_default().to_owned();
                    (tag, body)
                })
                .unwrap_or_default();
            StepPayload::Ephemeral { tag, body }
        }
        _ => StepPayload::Ignored,
    };

    (
        DecodedStep {
            idx,
            status,
            step_id,
            created_ms: meta.created_ms,
            completed_ms: meta.completed_ms,
            payload,
        },
        ci_output_mentions,
        review_output_runs,
    )
}

// ---------------------------------------------------------------------------
// Cursors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "k")]
enum AgyCursor {
    #[serde(rename = "b")]
    Before { idx: u32, id: String },
    #[serde(rename = "a")]
    After {
        seen_next_idx: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tip: Option<(u32, String)>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        running: Vec<u32>,
        /// Entry ids already emitted for steps in `running`, so when a
        /// generating planner step later finishes with a brand-new `:reply`
        /// entry, only previously-emitted ids go into `resent` (clients drop
        /// unknown ids listed in `resent`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        running_emitted: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origins: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        floor: Option<u32>,
        /// The origins the client holds (see [`HeldOrigins`]). Absent in a
        /// cursor from before origin updates, whose `replay`, `replay_end`
        /// and `revisit` fields are ignored: every held user entry then owes
        /// its origin.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        held: Option<String>,
        /// `(reply_idx, was_final, end_at_idx)` for the newest planner reply
        /// in the latest turn before `seen_next_idx`. `end_at_idx` is `Some(idx)`
        /// when `{step_id}:end` (`TurnEnd`) was emitted at step `idx`, so an
        /// `after` poll can expire the cursor if a late tool/planner extends an
        /// already-closed turn (clients merge by id in place and cannot move a
        /// previously sent `TurnEnd`), or emit `TurnEnd` once after trailing
        /// tools settle.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tip_reply: Option<(u32, bool, Option<u32>)>,
    },
}

#[derive(Serialize, Deserialize)]
struct CursorEnvelope {
    v: String,
    s: String,
    #[serde(flatten)]
    cursor: AgyCursor,
}

impl AgyCursor {
    fn encode(&self, session_id: &str) -> String {
        let env = CursorEnvelope {
            v: CURSOR_VERSION.to_owned(),
            s: session_id.to_owned(),
            cursor: self.clone(),
        };
        let raw = serde_json::to_vec(&env).unwrap_or_default();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    }

    fn decode(token: &str, session_id: &str) -> Result<Self, TranscriptError> {
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| TranscriptError::CursorExpired)?;
        let env: CursorEnvelope =
            serde_json::from_slice(&bytes).map_err(|_| TranscriptError::CursorExpired)?;
        if env.v != CURSOR_VERSION || env.s != session_id {
            return Err(TranscriptError::CursorExpired);
        }
        Ok(env.cursor)
    }
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

#[cfg(test)]
std::thread_local! {
    static TEST_SUPPRESS_CI_CHECKS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn ci_checks_eligible(request: &PageRequest) -> bool {
    #[cfg(test)]
    if TEST_SUPPRESS_CI_CHECKS.with(|flag| flag.get()) {
        return false;
    }
    !request.skip_ci_checks && request.subagent.is_none() && request.review.is_none()
}

fn reviews_eligible(request: &PageRequest) -> bool {
    request.subagent.is_none() && request.review.is_none()
}

/// Read one page of an `agy` conversation SQLite `.db`, matching the wire and
/// paging contract of `agent_transcript::read_page`.
pub(crate) fn read_page(path: &Path, request: &PageRequest) -> Result<Page, TranscriptError> {
    let page = read_page_uncounted(path, request)?;
    super::background_work::record_page(path, request, &page);
    Ok(page)
}

enum ResolvedAgyScope<'a> {
    Review {
        requests: Vec<super::gitmoot_reviews::Request>,
        run_id: &'a str,
    },
    Subagent {
        child_path: PathBuf,
    },
    EmptyRoot,
    Root,
}

fn resolve_agy_scope<'a>(
    path: &Path,
    topic: Option<&str>,
    subagent: Option<&str>,
    review: Option<&'a str>,
) -> Result<ResolvedAgyScope<'a>, TranscriptError> {
    if topic.is_some() {
        return Err(TranscriptError::TopicNotFound);
    }
    if let Some(run_id) = review {
        if subagent.is_some() {
            return Err(TranscriptError::InvalidRequest(
                "pass either subagent or review, not both",
            ));
        }
        if !path.exists() {
            return Err(TranscriptError::ReviewNotFound);
        }
        let requests = with_conversation(path, |conv| Ok(conv.collect_review_requests().0))?;
        return Ok(ResolvedAgyScope::Review { requests, run_id });
    }
    if let Some(sub_id) = subagent {
        if !is_valid_subagent_id(sub_id) || !path.exists() {
            return Err(TranscriptError::SubagentNotFound);
        }
        let allowed = with_conversation(path, |parent| {
            Ok(sub_id != parent.session_id && has_spawned_subagent(&parent.steps, sub_id))
        })?;
        if !allowed {
            return Err(TranscriptError::SubagentNotFound);
        }
        let child_path = child_db_path(path, sub_id).ok_or(TranscriptError::SubagentNotFound)?;
        return Ok(ResolvedAgyScope::Subagent { child_path });
    }
    if !path.exists() {
        if path.parent().is_some_and(Path::is_dir) {
            return Ok(ResolvedAgyScope::EmptyRoot);
        }
        return Err(TranscriptError::Unavailable(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("conversation database not found: {}", path.display()),
        )));
    }
    Ok(ResolvedAgyScope::Root)
}

/// Whether any assistant `reply` entry in an `agy` conversation (or its
/// selected `subagent` or `review`) explicitly references `target_path`.
pub(crate) fn contains_reply_image(
    path: &Path,
    scope: &super::ImageScope,
    target_path: &Path,
) -> Result<bool, TranscriptError> {
    match resolve_agy_scope(
        path,
        scope.topic.as_deref(),
        scope.subagent.as_deref(),
        scope.review.as_deref(),
    )? {
        ResolvedAgyScope::Review { requests, run_id } => {
            super::gitmoot_reviews::checked_review_contains_reply_image_with(
                super::gitmoot_reviews::default_gitmoot(),
                &requests,
                run_id,
                target_path,
            )
        }
        ResolvedAgyScope::Subagent { child_path } => with_conversation(&child_path, |child| {
            Ok(steps_contain_reply_image(&child.steps, target_path))
        }),
        ResolvedAgyScope::EmptyRoot => Ok(false),
        ResolvedAgyScope::Root => with_conversation(path, |conv| {
            Ok(steps_contain_reply_image(&conv.steps, target_path))
        }),
    }
}

fn steps_contain_reply_image(steps: &[Arc<CachedDecodedStep>], target_path: &Path) -> bool {
    for step in steps.iter().rev() {
        if let StepPayload::Planner { reply, .. } = &step.payload {
            if !reply.trim().is_empty()
                && super::inline_images::reply_may_contain_image(reply)
                && super::inline_images::extract_local_image_paths(reply)
                    .iter()
                    .any(|p| p == target_path)
            {
                return true;
            }
        }
    }
    false
}

/// The background work an `agy` conversation `.db` still runs: its running
/// subagents, gitmoot reviews, and CI checks.
pub(super) fn background_work(
    path: &Path,
) -> Result<super::background_work::BackgroundCount, TranscriptError> {
    background_work_with(path, super::gitmoot_reviews::default_gitmoot())
}

fn background_work_with(
    path: &Path,
    gitmoot: &Arc<super::gitmoot_reviews::Gitmoot>,
) -> Result<super::background_work::BackgroundCount, TranscriptError> {
    if !path.exists() {
        return Ok(super::background_work::BackgroundCount::default());
    }
    with_conversation(path, |conv| {
        let (_, subagents) = current_subagents(&conv.session_id, &conv.steps, Some(path));
        let (requests, review_prompt, review_ms) = conv.collect_review_requests();
        let (_, reviews) = super::gitmoot_reviews::select_reviews_with(
            gitmoot,
            requests,
            review_prompt,
            review_ms,
        );
        let (mentions, newest_prompt, newest_record_ms) = conv.collect_ci_mentions();
        let (_, ci_checks) = super::ci_checks::current_agy_checks_background(
            mentions,
            newest_prompt,
            newest_record_ms,
        );
        Ok(super::background_work::BackgroundCount::of(
            subagents, reviews, ci_checks,
        ))
    })
}

/// [`read_page`] without recording the page's background work.
fn read_page_uncounted(path: &Path, request: &PageRequest) -> Result<Page, TranscriptError> {
    read_page_uncounted_with(path, request, super::gitmoot_reviews::default_gitmoot())
}

fn read_page_uncounted_with(
    path: &Path,
    request: &PageRequest,
    gitmoot: &Arc<super::gitmoot_reviews::Gitmoot>,
) -> Result<Page, TranscriptError> {
    if request.before.is_some() && request.after.is_some() {
        return Err(TranscriptError::InvalidRequest(
            "pass either before or after, not both",
        ));
    }

    let limit = request.limit.unwrap_or(DEFAULT_TURNS).clamp(1, MAX_TURNS) as usize;
    match resolve_agy_scope(
        path,
        request.topic.as_deref(),
        request.subagent.as_deref(),
        request.review.as_deref(),
    )? {
        ResolvedAgyScope::Review { requests, run_id } => {
            super::gitmoot_reviews::checked_review_page_with(
                gitmoot, &requests, run_id, request, limit,
            )
        }
        ResolvedAgyScope::Subagent { child_path } => {
            let child_request = PageRequest {
                subagent: None,
                brokered_prompts: Vec::new(),
                ..request.clone()
            };
            with_conversation(&child_path, |child| {
                page_steps_with_db(
                    &child.session_id,
                    &child.steps,
                    &child_request,
                    limit,
                    Some(&child_path),
                    child.model.clone(),
                    PrecomputedPageData::default(),
                )
            })
        }
        ResolvedAgyScope::EmptyRoot => empty_page(path, request),
        ResolvedAgyScope::Root => with_conversation(path, |conv| {
            let precomputed = PrecomputedPageData {
                ci: ci_checks_eligible(request).then(|| conv.collect_ci_mentions()),
                reviews: reviews_eligible(request).then(|| {
                    let (requests, newest_prompt, newest_record_ms) =
                        conv.collect_review_requests();
                    PrecomputedReviewInputs {
                        requests,
                        newest_prompt,
                        newest_record_ms,
                        gitmoot,
                    }
                }),
            };
            // The model goes in before the page admits origin updates, so the reply
            // it measures is the reply sent.
            page_steps_with_db(
                &conv.session_id,
                &conv.steps,
                request,
                limit,
                Some(path),
                conv.model.clone(),
                precomputed,
            )
        }),
    }
}

/// The newest pending `ask_question` in an `agy` conversation `.db`.
pub(crate) fn pending_ask(db_path: &Path) -> std::io::Result<Option<PendingAsk>> {
    with_conversation(db_path, |conv| Ok(current_pending_ask(&conv.steps))).map_err(|err| match err
    {
        TranscriptError::Unavailable(io) => io,
        other => std::io::Error::other(other.message()),
    })
}

/// Recorded outcome of an `agy` `ask_question` call once it settles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AgyAskOutcome {
    Answered {
        answers: Vec<AskFormAnswer>,
        raw_answers: Vec<(usize, String)>,
    },
    Cancelled,
}

/// The settled outcome of `ask_id` in an `agy` conversation `.db`; `None` while
/// the step is still pending/running or not present.
pub(crate) fn ask_outcome(db_path: &Path, ask_id: &str) -> std::io::Result<Option<AgyAskOutcome>> {
    with_conversation(db_path, |conv| Ok(step_ask_outcome(&conv.steps, ask_id))).map_err(|err| {
        match err {
            TranscriptError::Unavailable(io) => io,
            other => std::io::Error::other(other.message()),
        }
    })
}

/// Whether `ask_id` in an `agy` conversation `.db` settled as cancelled/skipped
/// (`Some(true)`), settled with answers (`Some(false)`), or is still pending (`None`).
pub(crate) fn ask_cancelled(db_path: &Path, ask_id: &str) -> std::io::Result<Option<bool>> {
    Ok(ask_outcome(db_path, ask_id)?.map(|outcome| matches!(outcome, AgyAskOutcome::Cancelled)))
}

fn empty_page(path: &Path, request: &PageRequest) -> Result<Page, TranscriptError> {
    let session_id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_owned();
    let valid = match (&request.before, &request.after) {
        (Some(_), _) => false,
        (None, Some(token)) => matches!(
            AgyCursor::decode(token, &session_id)?,
            AgyCursor::After {
                seen_next_idx: 0,
                tip: None,
                ..
            }
        ),
        (None, None) => true,
    };
    if !valid {
        return Err(TranscriptError::CursorExpired);
    }
    let after = AgyCursor::After {
        seen_next_idx: 0,
        tip: None,
        running: Vec::new(),
        running_emitted: Vec::new(),
        origins: Some(request.fingerprint(&request.brokered_prompts)),
        floor: Some(0),
        held: Some(HeldOrigins::default().encode()),
        tip_reply: None,
    }
    .encode(&session_id);
    Ok(Page {
        session_id,
        entries: Vec::new(),
        before: None,
        after,
        pending_ask: None,
        working: None,
        compacting: request.compacting.clone(),
        model: None,
        plan: None,
        recap: None,
        subagents: None,
        reviews: None,
        ci_checks: Vec::new(),
        resent: request.after.as_ref().map(|_| Vec::new()),
        origin_updates: Vec::new(),
        relay_entries: false,
        background_work: super::background_work::BackgroundCount::default(),
    })
}

// ---------------------------------------------------------------------------
// Incremental conversation cache (shared SQLite change detection + per-row
// fingerprint merge + snapshot Arc released outside per-DB mutex)
// ---------------------------------------------------------------------------

/// Exact per-row content fingerprint for a `step_format = 0` row in `steps`.
///
/// Compared during incremental refreshes inside a single `BEGIN DEFERRED`
/// snapshot so unchanged rows skip protobuf decoding while any mutation —
/// balanced delete+backfill, same-status same-length payload rewrite, metadata
/// edit, compaction, or format change — is detected with 100% fidelity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StepRowFingerprint {
    idx: u32,
    step_type: i64,
    status: i64,
    meta_len: usize,
    err_len: usize,
    payload_len: usize,
    digest: [u8; 32],
}

fn blob_ref<'a>(row: &'a rusqlite::Row<'_>, col: usize) -> rusqlite::Result<Option<&'a [u8]>> {
    match row.get_ref(col)? {
        rusqlite::types::ValueRef::Null => Ok(None),
        rusqlite::types::ValueRef::Blob(bytes) => Ok(Some(bytes)),
        rusqlite::types::ValueRef::Text(bytes) => Ok(Some(bytes)),
        _ => Ok(None),
    }
}

fn step_row_fingerprint(
    idx: u32,
    step_type: i64,
    status: i64,
    metadata: Option<&[u8]>,
    error_details: Option<&[u8]>,
    step_payload: Option<&[u8]>,
) -> StepRowFingerprint {
    let mut hasher = Sha256::new();
    hasher.update(idx.to_le_bytes());
    hasher.update(step_type.to_le_bytes());
    hasher.update(status.to_le_bytes());
    for field in [metadata, error_details, step_payload] {
        match field {
            Some(bytes) => {
                hasher.update([1u8]);
                hasher.update((bytes.len() as u64).to_le_bytes());
                hasher.update(bytes);
            }
            None => {
                hasher.update([0u8]);
            }
        }
    }
    StepRowFingerprint {
        idx,
        step_type,
        status,
        meta_len: metadata.map_or(0, <[u8]>::len),
        err_len: error_details.map_or(0, <[u8]>::len),
        payload_len: step_payload.map_or(0, <[u8]>::len),
        digest: hasher.finalize().into(),
    }
}

/// Immutable cached decoded step + pre-extracted CI/review seeds shared across
/// `CachedConversation` snapshots via `Arc` so unchanged rows on an incremental
/// reload clone only an `Arc` pointer (zero payload or seed deep clones).
struct CachedDecodedStep {
    step: DecodedStep,
    output_ci_seeds: Vec<super::ci_checks::MentionSeed>,
    command_ci_seeds: Vec<super::ci_checks::MentionSeed>,
    /// Run ids extracted separately from plain-text vs `--json` output of this
    /// step (`Tool`) or background task completion body (`Ephemeral` `task_notification`).
    review_output_runs: super::gitmoot_reviews::ExtractedRuns,
    /// Parsed `gitmoot review request` command metadata when this step is a
    /// shell tool invocation running `gitmoot review request`.
    review_request_cmd: Option<super::gitmoot_reviews::RequestCommand>,
    /// Originating shell step `idx` referenced by a `task_notification`
    /// ephemeral step (`<session_id>/task-<idx>`).
    review_task_origin_idx: Option<u32>,
}

impl CachedDecodedStep {
    fn has_ci_seeds(&self) -> bool {
        !self.output_ci_seeds.is_empty() || !self.command_ci_seeds.is_empty()
    }

    fn has_review_output(&self) -> bool {
        !self.review_output_runs.is_empty()
    }

    #[cfg(test)]
    fn wrap_steps(steps: &[DecodedStep]) -> Vec<Arc<Self>> {
        steps
            .iter()
            .cloned()
            .map(|step| {
                Arc::new(Self {
                    step,
                    output_ci_seeds: Vec::new(),
                    command_ci_seeds: Vec::new(),
                    review_output_runs: super::gitmoot_reviews::ExtractedRuns::default(),
                    review_request_cmd: None,
                    review_task_origin_idx: None,
                })
            })
            .collect()
    }
}

impl std::ops::Deref for CachedDecodedStep {
    type Target = DecodedStep;

    fn deref(&self) -> &Self::Target {
        &self.step
    }
}

struct CachedConversation {
    session_id: String,
    model: Option<TranscriptModel>,
    /// Shared immutable `step_format = 0` steps with valid `u32` idx, sorted by `idx`.
    steps: Vec<Arc<CachedDecodedStep>>,
    /// Exact row fingerprints parallel to `steps` (same length and `idx` order).
    fingerprints: Vec<StepRowFingerprint>,
    /// Ascending positions in `steps` that have non-empty CI seeds.
    ci_step_positions: Vec<usize>,
    /// Ascending positions in `steps` that have non-empty review output runs.
    review_step_positions: Vec<usize>,
}

impl CachedConversation {
    fn collect_ci_mentions(&self) -> (Vec<super::ci_checks::Mention>, Option<usize>, u64) {
        if self.ci_step_positions.is_empty() {
            return (Vec::new(), None, 0);
        }
        let mut mentions = Vec::new();
        for &pos in &self.ci_step_positions {
            let cached = &self.steps[pos];
            let ts_ms = cached.completed_ms.unwrap_or(cached.created_ms);
            for seed in &cached.output_ci_seeds {
                mentions.push(super::ci_checks::Mention {
                    key: seed.key.clone(),
                    head_sha: seed.head_sha.clone(),
                    updated_ms: ts_ms,
                    position: pos,
                });
            }
        }
        for &pos in &self.ci_step_positions {
            let cached = &self.steps[pos];
            let ts_ms = cached.completed_ms.unwrap_or(cached.created_ms);
            for seed in &cached.command_ci_seeds {
                mentions.push(super::ci_checks::Mention {
                    key: seed.key.clone(),
                    head_sha: seed.head_sha.clone(),
                    updated_ms: ts_ms,
                    position: pos,
                });
            }
        }
        let newest_prompt = self.steps.iter().rposition(|s| s.is_user());
        let newest_record_ms = self
            .steps
            .iter()
            .map(|s| s.completed_ms.unwrap_or(s.created_ms))
            .max()
            .unwrap_or(0);
        (mentions, newest_prompt, newest_record_ms)
    }

    fn collect_review_requests(
        &self,
    ) -> (Vec<super::gitmoot_reviews::Request>, Option<usize>, u64) {
        if self.review_step_positions.is_empty() {
            return (Vec::new(), None, 0);
        }
        let mut requests: Vec<super::gitmoot_reviews::Request> = Vec::new();
        for &pos in &self.review_step_positions {
            let cached = &self.steps[pos];
            let (cmd_opt, requested_ms) = if let Some(cmd) = cached.review_request_cmd.as_ref() {
                let ts = if cached.created_ms > 0 {
                    cached.created_ms
                } else {
                    cached.completed_ms.unwrap_or(0)
                };
                (Some(cmd), ts)
            } else if let Some(origin_idx) = cached.review_task_origin_idx {
                let origin = self
                    .steps
                    .binary_search_by_key(&origin_idx, |s| s.idx)
                    .ok()
                    .map(|idx_pos| &self.steps[idx_pos]);
                let cmd = origin.and_then(|o| o.review_request_cmd.as_ref());
                let ts = origin
                    .map(|o| {
                        if o.created_ms > 0 {
                            o.created_ms
                        } else {
                            cached.created_ms
                        }
                    })
                    .unwrap_or(cached.created_ms);
                (cmd, ts)
            } else {
                (None, 0)
            };
            let Some(cmd) = cmd_opt else {
                continue;
            };
            for (run_id, parsed_args) in cached.review_output_runs.select(cmd) {
                requests.retain(|req| req.run_id != run_id);
                requests.push(super::gitmoot_reviews::Request {
                    run_id,
                    args: parsed_args,
                    requested_ms,
                    position: pos,
                });
            }
        }
        if requests.is_empty() {
            return (Vec::new(), None, 0);
        }
        let newest_prompt = self.steps.iter().rposition(|s| s.is_user());
        let newest_record_ms = self
            .steps
            .iter()
            .map(|s| s.completed_ms.unwrap_or(s.created_ms))
            .max()
            .unwrap_or(0);
        (requests, newest_prompt, newest_record_ms)
    }
}

struct AgyCacheEntry {
    db: SqliteReadCache,
    state: Option<Arc<CachedConversation>>,
}

struct AgyCacheSlot {
    path: PathBuf,
    entry: Arc<Mutex<AgyCacheEntry>>,
}

static AGY_CONVERSATION_CACHE: LazyLock<Mutex<Vec<AgyCacheSlot>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

/// Bounded LRU lookup keyed by `PathBuf` outside the per-DB mutex so concurrent
/// reads on two different `agy` DBs never block each other.
fn cached_conversation_slot(path: &Path) -> Arc<Mutex<AgyCacheEntry>> {
    let mut cache = AGY_CONVERSATION_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let slot = match cache.iter().position(|slot| slot.path == path) {
        Some(pos) => cache.remove(pos),
        None => AgyCacheSlot {
            path: path.to_path_buf(),
            entry: Arc::new(Mutex::new(AgyCacheEntry {
                db: SqliteReadCache::new(path.to_path_buf(), Duration::from_millis(250)),
                state: None,
            })),
        },
    };
    let entry = slot.entry.clone();
    cache.push(slot);
    if cache.len() > CACHED_CONVERSATIONS {
        cache.remove(0);
    }
    entry
}

/// Refresh the cached conversation under its per-DB mutex, then drop the mutex
/// and return an immutable `Arc<CachedConversation>` snapshot so page assembly
/// and child subagent DB I/O never stall concurrent `pending_ask`/`ask_outcome`
/// reads on the same parent conversation.
fn load_conversation_snapshot(path: &Path) -> Result<Arc<CachedConversation>, TranscriptError> {
    let slot = cached_conversation_slot(path);
    let mut entry = slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Err(err) = refresh_cached_conversation(path, &mut entry) {
        entry.state = None;
        entry.db.invalidate();
        return Err(err);
    }
    entry.state.clone().ok_or_else(|| {
        TranscriptError::Unavailable(std::io::Error::other(
            "agy conversation state missing after refresh",
        ))
    })
}

fn with_conversation<T>(
    path: &Path,
    read: impl FnOnce(&CachedConversation) -> Result<T, TranscriptError>,
) -> Result<T, TranscriptError> {
    let conv = load_conversation_snapshot(path)?;
    read(&conv)
}

fn refresh_cached_conversation(
    path: &Path,
    entry: &mut AgyCacheEntry,
) -> Result<(), TranscriptError> {
    let has_cached = entry.state.is_some();
    let prev_state = entry.state.clone();
    let check = entry.db.read_if_changed(
        has_cached,
        |conn, file_replaced| {
            let session_id = load_session_id(conn, path);
            let model = load_conversation_model(conn);
            let reuse = (!file_replaced)
                .then_some(prev_state.as_deref())
                .flatten()
                .filter(|prev| prev.session_id == session_id);
            load_conversation_from_conn(conn, session_id, model, reuse)
        },
        |err| TranscriptError::Unavailable(std::io::Error::other(err.to_string())),
        TranscriptError::Unavailable,
    )?;
    if let CacheCheck::Reloaded(conv) = check {
        entry.state = Some(Arc::new(conv));
    }
    Ok(())
}

fn load_session_id(conn: &Connection, path: &Path) -> String {
    let fallback_session = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_owned();
    conn.query_row(
        "SELECT cascade_id FROM trajectory_meta LIMIT 1",
        [],
        |row| row.get::<_, String>(0),
    )
    .ok()
    .filter(|s| !s.is_empty())
    .unwrap_or(fallback_session)
}

fn load_conversation_from_conn(
    conn: &Connection,
    session_id: String,
    model: Option<TranscriptModel>,
    prev: Option<&CachedConversation>,
) -> Result<CachedConversation, TranscriptError> {
    let mut stmt = conn
        .prepare(
            "SELECT idx, step_type, status, metadata, error_details, step_payload \
             FROM steps WHERE step_format = 0 ORDER BY idx ASC",
        )
        .map_err(|err| TranscriptError::Unavailable(std::io::Error::other(err.to_string())))?;

    let initial_cap = prev.map_or(0, |p| p.steps.len());
    let mut conv = CachedConversation {
        session_id,
        model,
        steps: Vec::with_capacity(initial_cap),
        fingerprints: Vec::with_capacity(initial_cap),
        ci_step_positions: Vec::new(),
        review_step_positions: Vec::new(),
    };

    let mut prev_cursor = 0usize;
    let mut rows = stmt
        .query([])
        .map_err(|err| TranscriptError::Unavailable(std::io::Error::other(err.to_string())))?;
    while let Some(row) = rows
        .next()
        .map_err(|err| TranscriptError::Unavailable(std::io::Error::other(err.to_string())))?
    {
        let idx_i64: i64 = row
            .get(0)
            .map_err(|err| TranscriptError::Unavailable(std::io::Error::other(err.to_string())))?;
        let Ok(idx) = u32::try_from(idx_i64) else {
            continue;
        };
        let step_type: i64 = row
            .get(1)
            .map_err(|err| TranscriptError::Unavailable(std::io::Error::other(err.to_string())))?;
        let status: i64 = row
            .get(2)
            .map_err(|err| TranscriptError::Unavailable(std::io::Error::other(err.to_string())))?;
        let metadata = blob_ref(row, 3)
            .map_err(|err| TranscriptError::Unavailable(std::io::Error::other(err.to_string())))?;
        let error_details = blob_ref(row, 4)
            .map_err(|err| TranscriptError::Unavailable(std::io::Error::other(err.to_string())))?;
        let step_payload = blob_ref(row, 5)
            .map_err(|err| TranscriptError::Unavailable(std::io::Error::other(err.to_string())))?;

        let fp = step_row_fingerprint(
            idx,
            step_type,
            status,
            metadata,
            error_details,
            step_payload,
        );

        if let Some(old) = prev {
            while prev_cursor < old.fingerprints.len() && old.fingerprints[prev_cursor].idx < idx {
                prev_cursor += 1;
            }
            if prev_cursor < old.fingerprints.len() && old.fingerprints[prev_cursor] == fp {
                let shared = Arc::clone(&old.steps[prev_cursor]);
                let pos = conv.steps.len();
                if shared.has_ci_seeds() {
                    conv.ci_step_positions.push(pos);
                }
                if shared.has_review_output() {
                    conv.review_step_positions.push(pos);
                }
                conv.steps.push(shared);
                conv.fingerprints.push(fp);
                prev_cursor += 1;
                continue;
            }
        }

        let (step, output_ci_seeds, mut review_output_runs) = decode_step_row_with_ci(
            idx,
            step_type,
            status,
            metadata,
            error_details,
            step_payload,
        );
        let command_ci_seeds = extract_step_command_ci_seeds(&step);
        let review_request_cmd = extract_step_review_request_command(&step);
        let mut review_task_origin_idx = None;
        if let StepPayload::Ephemeral { tag, body } = &step.payload {
            if let Some((origin_idx, result_body)) =
                extract_task_notification_result(&conv.session_id, tag, body)
            {
                let runs = super::gitmoot_reviews::extract_requested_runs(result_body);
                if !runs.is_empty() {
                    review_task_origin_idx = Some(origin_idx);
                    review_output_runs = runs;
                }
            }
        }
        let cached = Arc::new(CachedDecodedStep {
            step,
            output_ci_seeds,
            command_ci_seeds,
            review_output_runs,
            review_request_cmd,
            review_task_origin_idx,
        });
        let pos = conv.steps.len();
        if cached.has_ci_seeds() {
            conv.ci_step_positions.push(pos);
        }
        if cached.has_review_output() {
            conv.review_step_positions.push(pos);
        }
        conv.steps.push(cached);
        conv.fingerprints.push(fp);
    }

    Ok(conv)
}

#[cfg(test)]
fn read_page_uncached(path: &Path, request: &PageRequest) -> Result<Page, TranscriptError> {
    let limit = request.limit.unwrap_or(DEFAULT_TURNS).clamp(1, MAX_TURNS) as usize;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|err| TranscriptError::Unavailable(std::io::Error::other(err.to_string())))?;
    let _ = conn.busy_timeout(Duration::from_millis(250));
    let session_id = load_session_id(&conn, path);
    let model = load_conversation_model(&conn);
    let conv = load_conversation_from_conn(&conn, session_id, model, None)?;
    let precomputed = PrecomputedPageData {
        ci: ci_checks_eligible(request).then(|| conv.collect_ci_mentions()),
        reviews: reviews_eligible(request).then(|| {
            let (requests, newest_prompt, newest_record_ms) = conv.collect_review_requests();
            PrecomputedReviewInputs {
                requests,
                newest_prompt,
                newest_record_ms,
                gitmoot: super::gitmoot_reviews::default_gitmoot(),
            }
        }),
    };
    page_steps_with_db(
        &conv.session_id,
        &conv.steps,
        request,
        limit,
        Some(path),
        conv.model.clone(),
        precomputed,
    )
}

/// Extract the active model from the conversation's `gen_metadata` table:
/// picks the newest usable row (`ORDER BY idx DESC`), preferring within that
/// row field `1.21` (display label like `"Gemini 4 Neon (High)"`), then `1.19`
/// (slug like `"gemini-4-neon"`), then `3.28` (`"gemini-4-neon-high"`).
fn load_conversation_model(conn: &Connection) -> Option<TranscriptModel> {
    let mut stmt = conn
        .prepare("SELECT data FROM gen_metadata ORDER BY idx DESC LIMIT 16")
        .ok()?;
    let rows = stmt
        .query_map([], |row| row.get::<_, Option<Vec<u8>>>(0))
        .ok()?;
    for row in rows.flatten() {
        let Some(blob) = row else { continue };
        if let Some(model) = decode_gen_metadata_model(&blob) {
            return Some(model);
        }
    }
    None
}

fn decode_gen_metadata_model(blob: &[u8]) -> Option<TranscriptModel> {
    let fields = decode_pb(blob)?;
    if let Some(f1_bytes) = pb_bytes(&fields, 1) {
        if let Some(f1) = decode_pb(f1_bytes) {
            if let Some(label) = pb_str(&f1, 21) {
                if let Some((id, thinking_level)) = parse_agy_model_label(label) {
                    return Some(agy_transcript_model(id, thinking_level));
                }
            }
            if let Some(slug) = pb_str(&f1, 19) {
                if let Some((id, thinking_level)) = parse_agy_model_slug(slug) {
                    return Some(agy_transcript_model(id, thinking_level));
                }
            }
        }
    }
    if let Some(f3_bytes) = pb_bytes(&fields, 3) {
        if let Some(f3) = decode_pb(f3_bytes) {
            if let Some(slug) = pb_str(&f3, 28) {
                if let Some((id, thinking_level)) = parse_agy_model_slug(slug) {
                    return Some(agy_transcript_model(id, thinking_level));
                }
            }
        }
    }
    None
}

fn agy_transcript_model(id: String, thinking_level: Option<String>) -> TranscriptModel {
    TranscriptModel {
        provider: "antigravity".to_owned(),
        id,
        harness: Some("agy".to_owned()),
        thinking_level,
        thinking_auto: false,
    }
}

fn parse_agy_effort(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    ["minimal", "low", "medium", "high", "xhigh", "max"]
        .iter()
        .find(|&&level| trimmed.eq_ignore_ascii_case(level))
        .map(|&level| level.to_owned())
}

fn parse_agy_model_label(raw: &str) -> Option<(String, Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((base, rest)) = trimmed.rsplit_once(" (") {
        if let Some(inner) = rest.strip_suffix(')') {
            if let Some(effort) = parse_agy_effort(inner) {
                let base = base.trim();
                if !base.is_empty() {
                    return Some((base.to_owned(), Some(effort)));
                }
            }
        }
    }
    Some((trimmed.to_owned(), None))
}

fn parse_agy_model_slug(raw: &str) -> Option<(String, Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((base, suffix)) = trimmed.rsplit_once('-') {
        if let Some(effort) = parse_agy_effort(suffix) {
            let base = base.trim();
            if !base.is_empty() {
                return Some((base.to_owned(), Some(effort)));
            }
        }
    }
    Some((trimmed.to_owned(), None))
}

type PrecomputedCiInputs = (Vec<super::ci_checks::Mention>, Option<usize>, u64);

struct PrecomputedReviewInputs<'a> {
    requests: Vec<super::gitmoot_reviews::Request>,
    newest_prompt: Option<usize>,
    newest_record_ms: u64,
    gitmoot: &'a Arc<super::gitmoot_reviews::Gitmoot>,
}

#[derive(Default)]
struct PrecomputedPageData<'a> {
    ci: Option<PrecomputedCiInputs>,
    reviews: Option<PrecomputedReviewInputs<'a>>,
}

#[cfg(test)]
fn page_steps(
    session_id: &str,
    steps: &[DecodedStep],
    request: &PageRequest,
    limit: usize,
) -> Result<Page, TranscriptError> {
    let shared = CachedDecodedStep::wrap_steps(steps);
    page_steps_with_db(
        session_id,
        &shared,
        request,
        limit,
        None,
        None,
        PrecomputedPageData::default(),
    )
}

fn page_steps_with_db(
    session_id: &str,
    steps: &[Arc<CachedDecodedStep>],
    request: &PageRequest,
    limit: usize,
    db_path: Option<&Path>,
    model: Option<TranscriptModel>,
    precomputed: PrecomputedPageData<'_>,
) -> Result<Page, TranscriptError> {
    let brokered_prompts = request.brokered_prompts.as_slice();
    let origins = request.fingerprint(brokered_prompts);
    let marked = || request.visible(marked_user_turns(steps, brokered_prompts));
    let max_next_idx = steps.last().map_or(0, |s| s.idx.saturating_add(1));

    let pos_of_idx = |target_idx: u32| -> Option<usize> {
        steps.binary_search_by_key(&target_idx, |s| s.idx).ok()
    };

    let (
        start,
        end,
        is_after,
        prev_running,
        prev_running_emitted,
        served_origins,
        served_floor,
        prev_tip_reply,
        held,
    ) = match (&request.before, &request.after) {
        (Some(token), _) => {
            let AgyCursor::Before { idx, id } = AgyCursor::decode(token, session_id)? else {
                return Err(TranscriptError::CursorExpired);
            };
            let end = pos_of_idx(idx)
                .filter(|&pos| steps[pos].step_id == id)
                .ok_or(TranscriptError::CursorExpired)?;
            (
                page_start(steps, end, limit),
                end,
                false,
                Vec::new(),
                Vec::new(),
                None,
                None,
                None,
                None,
            )
        }
        (None, Some(token)) => {
            let AgyCursor::After {
                seen_next_idx,
                tip,
                running,
                running_emitted,
                origins: prev_origins,
                floor,
                held,
                tip_reply,
            } = AgyCursor::decode(token, session_id)?
            else {
                return Err(TranscriptError::CursorExpired);
            };
            if seen_next_idx > max_next_idx {
                return Err(TranscriptError::CursorExpired);
            }
            if let Some((tip_idx, tip_id)) = tip {
                pos_of_idx(tip_idx)
                    .filter(|&pos| steps[pos].step_id == tip_id)
                    .ok_or(TranscriptError::CursorExpired)?;
            }
            let start = steps.partition_point(|s| s.idx < seen_next_idx);
            let served_floor = held_floor(steps, request.held_from.as_deref(), session_id, floor);
            let held = held
                .as_deref()
                .and_then(HeldOrigins::decode)
                .unwrap_or_else(|| HeldOrigins::unknown_before(seen_next_idx));
            (
                start,
                budget_end(steps, start),
                true,
                running,
                running_emitted,
                prev_origins,
                served_floor,
                tip_reply,
                Some(held),
            )
        }
        (None, None) => {
            let end = steps.len();
            (
                page_start(steps, end, limit),
                end,
                false,
                Vec::new(),
                Vec::new(),
                None,
                None,
                None,
                None,
            )
        }
    };

    let mut entries = Vec::new();
    let mut resent_ids = Vec::new();
    let mut marks: Option<Vec<MarkedTurn>> = None;
    let mut pending_turn_end: Option<usize> = None;

    if is_after {
        // If the previous `after` cursor already emitted `TurnEnd` for the
        // turn-tip reply and a late tool or planner has since extended that
        // same turn (either RUNNING or DONE), expire the cursor so the client
        // reloads cleanly: client-side `mergeTranscript` updates by id in place
        // and cannot delete or relocate an earlier `TurnEnd` in front of new
        // steps.
        if let Some((reply_idx, _, Some(prev_end_idx))) = prev_tip_reply {
            if let Some(pos) = pos_of_idx(reply_idx) {
                if pos < start {
                    let now_final = is_reply_final(steps, pos);
                    let now_close_idx = turn_close_pos_for_reply(steps, pos).map(|p| steps[p].idx);
                    if !now_final || now_close_idx != Some(prev_end_idx) {
                        return Err(TranscriptError::CursorExpired);
                    }
                }
            }
        }

        // Re-send any previously-running/generating tool or planner step before
        // `start` that has now finished (excluding update_steps, handled below
        // per turn). Only entry ids already emitted while running go into
        // `resent_ids`; brand-new entries (e.g. a generating planner's newly
        // populated `:reply`) are omitted from `resent_ids` so incremental
        // clients append them instead of dropping them as unloaded history.
        let prev_emitted_set: HashSet<&str> =
            prev_running_emitted.iter().map(String::as_str).collect();
        let mut resent_planners = HashSet::new();
        let mut resent_plan_turns = HashSet::new();
        for run_idx in prev_running {
            let Some(pos) = pos_of_idx(run_idx) else {
                continue;
            };
            if pos >= start || steps[pos].is_running() {
                continue;
            }
            // If a previously running/pending step settles at or after an
            // earlier turn's tip reply (so it held that reply open) and that
            // turn's reply is no longer tracked by `prev_tip_reply` (e.g. a
            // newer turn already started before `start`), incremental replay
            // cannot insert its `TurnEnd` ahead of the later turn's entries.
            // Expire the cursor so the client reloads in order. A background
            // command strictly before `reply_pos` never held `TurnEnd` open,
            // so it simply resends its settled status in place.
            let (turn_start, turn_end) = turn_bounds(steps, pos);
            if turn_end < start {
                if let Some(reply_pos) = last_nonblank_planner_reply(steps, turn_start..turn_end) {
                    let tracked = prev_tip_reply
                        .is_some_and(|(reply_idx, _, _)| reply_idx == steps[reply_pos].idx);
                    if pos >= reply_pos && !tracked && is_reply_final(steps, reply_pos) {
                        return Err(TranscriptError::CursorExpired);
                    }
                }
            }
            if steps[pos].plan_items().is_some() {
                if resent_plan_turns.insert(turn_start) {
                    if let Some(plan_entry) = build_turn_plan(steps, turn_start, turn_end) {
                        resent_ids.push(plan_entry.id().to_owned());
                        entries.push(plan_entry);
                    }
                }
                continue;
            }
            let before_len = entries.len();
            render_step(steps, pos, false, &mut entries);
            let has_brand_new = entries[before_len..]
                .iter()
                .any(|entry| !prev_emitted_set.contains(entry.id()));
            if has_brand_new && pos + 1 < start {
                // Appending a brand-new entry (like `:reply`) from an earlier
                // step after later steps already sent in `(pos + 1)..start`
                // would violate entry order; expire the cursor to reload cleanly.
                return Err(TranscriptError::CursorExpired);
            }
            for entry in &entries[before_len..] {
                if prev_emitted_set.contains(entry.id()) {
                    resent_ids.push(entry.id().to_owned());
                }
            }
            if matches!(steps[pos].payload, StepPayload::Planner { .. }) {
                resent_planners.insert(pos);
                if is_reply_final(steps, pos)
                    && prev_tip_reply
                        .is_none_or(|(idx, _, end_at)| idx != steps[pos].idx || end_at.is_none())
                {
                    pending_turn_end = Some(pos);
                }
            }
        }

        // Re-send `{turn_id}:plan` when a new `update_steps` in `start..end`
        // updates a turn whose plan owner was already sent before `start`.
        for pos in start..end {
            if steps[pos].plan_items().is_none() {
                continue;
            }
            let (turn_start, turn_end) = turn_bounds(steps, pos);
            if turn_plan_owner(steps, turn_start, turn_end).is_some_and(|owner| owner < start)
                && resent_plan_turns.insert(turn_start)
            {
                if let Some(plan_entry) = build_turn_plan(steps, turn_start, turn_end) {
                    resent_ids.push(plan_entry.id().to_owned());
                    entries.push(plan_entry);
                }
            }
        }

        // Re-send the previous turn-tip reply if its `final` state flipped
        // (e.g. a trailing tool finished), and defer emitting `TurnEnd` until
        // after `start..end` so `TurnEnd` always appears after any new steps.
        if let Some((reply_idx, was_final, end_at_idx)) = prev_tip_reply {
            if let Some(pos) = pos_of_idx(reply_idx) {
                if pos < start {
                    if let StepPayload::Planner { reply, .. } = &steps[pos].payload {
                        if !reply.trim().is_empty() {
                            let now_final = is_reply_final(steps, pos);
                            if !resent_planners.contains(&pos) && now_final != was_final {
                                let reply_id = format!("{}:reply", steps[pos].step_id);
                                resent_ids.push(reply_id.clone());
                                entries.push(TranscriptEntry::Reply {
                                    id: reply_id,
                                    ts_ms: steps[pos].created_ms,
                                    text: reply.clone(),
                                    is_final: now_final,
                                });
                            }
                            if now_final && end_at_idx.is_none() {
                                pending_turn_end = Some(pos);
                            }
                        }
                    }
                }
            }
        }
    }

    let resent = is_after.then_some(resent_ids);

    // If a previously unsettled turn-tip reply (`pos < start`) has now settled
    // AND its closing step is also `< start` (e.g. its trailing tool or planner
    // transitioned RUNNING -> DONE in place), append its `TurnEnd` here — AFTER
    // snapshotting `resent` (it is a brand-new entry) and strictly BEFORE any
    // new steps in `start..end` (which may begin with the next user turn).
    // When `close_pos >= start`, `render_step` emits `TurnEnd` right after the
    // closing step inside `start..end`, still before any subsequent user turn.
    if let Some(reply_pos) = pending_turn_end {
        if turn_close_pos_for_reply(steps, reply_pos).is_some_and(|close_pos| close_pos < start) {
            entries.push(TranscriptEntry::TurnEnd {
                id: format!("{}:end", steps[reply_pos].step_id),
                ts_ms: turn_completed_ms(steps, reply_pos),
                status: turn_end_status(steps, reply_pos),
                error: None,
            });
        }
    }

    let start = match request.max_bytes {
        Some(max_bytes) if !is_after => {
            let matched = marked();
            let kept = render_within(
                steps,
                start,
                end,
                max_bytes as usize,
                &matched,
                &mut entries,
            );
            marks = Some(matched);
            kept
        }
        _ => {
            for pos in start..end {
                render_step(steps, pos, true, &mut entries);
            }
            start
        }
    };
    // The origin updates this poll owes (see the generic reader's `page`).
    let held_end = steps.get(start).map_or(max_next_idx, |s| s.idx);
    let owed = match held {
        Some(held) => {
            let held = held.prepare(served_floor.unwrap_or(0), held_end, request.guest);
            let new_user = steps[start..]
                .iter()
                .any(|step| matches!(step.payload, StepPayload::User { .. }));
            Some(
                if served_origins != Some(origins) || new_user || held.owes() {
                    let now = marks.take().unwrap_or_else(marked);
                    let owed = held.plan(&now, &HeldSteps(steps))?;
                    marks = Some(now);
                    owed
                } else {
                    held.settled()
                },
            )
        }
        None => None,
    };
    let has_user = entries
        .iter()
        .any(|entry| matches!(entry, TranscriptEntry::User { .. }));
    if marks.is_none() && has_user {
        marks = Some(marked());
    }
    let marks = marks.unwrap_or_default();
    mark_origins(&mut entries, &marks);

    let before = (!is_after && start > 0).then(|| {
        let step = &steps[start];
        AgyCursor::Before {
            idx: step.idx,
            id: step.step_id.clone(),
        }
        .encode(session_id)
    });

    let seen_next_idx = if is_after && end < steps.len() {
        steps[end].idx
    } else {
        max_next_idx
    };
    let seen_end_pos = steps.partition_point(|s| s.idx < seen_next_idx);
    let tip = seen_end_pos
        .checked_sub(1)
        .map(|pos| (steps[pos].idx, steps[pos].step_id.clone()));
    let mut running = Vec::new();
    let mut running_emitted = Vec::new();
    let mut scratch = Vec::new();
    let prev_emitted_set: HashSet<&str> = prev_running_emitted.iter().map(String::as_str).collect();
    for (pos, step) in steps[..seen_end_pos].iter().enumerate() {
        if step.is_running() {
            running.push(step.idx);
            scratch.clear();
            render_step(steps, pos, false, &mut scratch);
            for entry in &scratch {
                // On an `after` poll, a still-running step strictly before `start`
                // was skipped above (not sent in `entries`), so only carry forward
                // entry ids that were already emitted to the client on a prior poll.
                if is_after && pos < start && !prev_emitted_set.contains(entry.id()) {
                    continue;
                }
                running_emitted.push(entry.id().to_owned());
            }
        }
    }
    let tip_reply = latest_tip_reply_state(steps, seen_end_pos);
    let floor = if is_after {
        served_floor
    } else {
        Some(steps.get(start).map_or(max_next_idx, |s| s.idx))
    };
    // What the client holds once it has this page (see the generic reader's
    // `page`).
    let (owed, delivered_from) = match owed {
        Some(owed) => (owed, Some(held_end)),
        None if request.before.is_none() => {
            let floor = floor.unwrap_or(0);
            (
                OwedUpdates::none(HeldOrigins::unknown_before(floor)),
                Some(floor),
            )
        }
        None => (
            OwedUpdates::none(HeldOrigins::unknown_before(seen_next_idx)),
            None,
        ),
    };
    let (ci_checks, ci_tally) = match precomputed.ci {
        Some((mentions, newest_prompt, newest_record_ms)) => {
            super::ci_checks::current_agy_checks(mentions, newest_prompt, newest_record_ms)
        }
        None => Default::default(),
    };
    let (reviews, review_tally) = match precomputed.reviews {
        Some(PrecomputedReviewInputs {
            requests,
            newest_prompt,
            newest_record_ms,
            gitmoot,
        }) => super::gitmoot_reviews::select_reviews_with(
            gitmoot,
            requests,
            newest_prompt,
            newest_record_ms,
        ),
        None => Default::default(),
    };
    let (subagents, subagent_tally) = current_subagents(session_id, steps, db_path);
    let mut page = Page {
        session_id: session_id.to_owned(),
        entries,
        before,
        after: String::new(),
        pending_ask: current_pending_ask(steps),
        working: current_working(steps),
        compacting: current_compacting(steps).or_else(|| request.compacting.clone()),
        model,
        plan: current_plan(steps),
        recap: None,
        subagents,
        reviews,
        ci_checks,
        resent,
        origin_updates: Vec::new(),
        relay_entries: false,
        background_work: super::background_work::BackgroundCount::of(
            subagent_tally,
            review_tally,
            ci_tally,
        ),
    };
    owed.fill(&mut page, request.reply.as_ref(), |mut held| {
        if let Some(from) = delivered_from {
            held.deliver(&marks, &HeldSteps(steps), from, seen_next_idx);
        }
        AgyCursor::After {
            seen_next_idx,
            tip: tip.clone(),
            running: running.clone(),
            running_emitted: running_emitted.clone(),
            origins: Some(origins),
            floor,
            held: Some(held.encode()),
            tip_reply,
        }
        .encode(session_id)
    });
    Ok(page)
}

fn extract_step_shell_command(step: &DecodedStep) -> Option<&str> {
    let StepPayload::Tool {
        tool,
        args_json,
        kv_args,
        ..
    } = &step.payload
    else {
        return None;
    };
    if !super::ci_checks::is_shell_tool(tool) {
        return None;
    }
    args_json
        .as_ref()
        .and_then(|v| {
            v.get("CommandLine")
                .or_else(|| v.get("command"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            kv_args
                .iter()
                .find(|(k, _)| k == "CommandLine" || k == "command")
                .map(|(_, v)| v.as_str())
        })
}

fn extract_step_command_ci_seeds(step: &DecodedStep) -> Vec<super::ci_checks::MentionSeed> {
    extract_step_shell_command(step)
        .map(super::ci_checks::extract_from_command)
        .unwrap_or_default()
}

fn extract_step_review_request_command(
    step: &DecodedStep,
) -> Option<super::gitmoot_reviews::RequestCommand> {
    let cmd = extract_step_shell_command(step)?;
    super::gitmoot_reviews::RequestCommand::parse(cmd)
}

/// Extracts the originating `run_command` step index and completion result body
/// from an `agy` `task_notification` ephemeral step belonging to `session_id`.
///
/// Only accepts `tag == "task_notification"` with a structured completion header
/// naming `<session_id>/task-<idx>`:
/// - `[Message] ... sender=<session_id>/task-<idx> ... content=Task id "<session_id>/task-<idx>" finished with result:\n<body>`
/// - `Task id "<session_id>/task-<idx>" finished with result:\n<body>`
///
/// Rejects non-task notice tags, foreign conversation IDs, mismatched `sender`
/// vs `Task id`, and arbitrary text mentioning `finished with result:` later in
/// the body.
fn extract_task_notification_result<'a>(
    session_id: &str,
    tag: &str,
    body: &'a str,
) -> Option<(u32, &'a str)> {
    if tag != "task_notification" || session_id.is_empty() {
        return None;
    }
    let trimmed_start = body.trim_start_matches(['\r', '\n']);
    let (first_line, rest) = match trimmed_start.split_once('\n') {
        Some((line, rest)) => (line.trim_end_matches('\r'), rest),
        None => (trimmed_start.trim_end_matches('\r'), ""),
    };

    let (sender_task_id, content_line) =
        if let Some(msg_rest) = first_line.strip_prefix("[Message] ") {
            let content_pos = msg_rest.find(" content=")?;
            let header = &msg_rest[..content_pos];
            let sender = header
                .split_whitespace()
                .find_map(|tok| tok.strip_prefix("sender="));
            (sender, &msg_rest[content_pos + " content=".len()..])
        } else {
            (None, first_line)
        };

    let after_prefix = content_line.strip_prefix("Task id \"")?;
    let quoted_task_id = after_prefix
        .trim_end()
        .strip_suffix("\" finished with result:")?;
    if let Some(sender) = sender_task_id {
        if sender != quoted_task_id {
            return None;
        }
    }

    let (conv_part, idx_part) = quoted_task_id.rsplit_once("/task-")?;
    if conv_part != session_id
        || idx_part.is_empty()
        || !idx_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let idx = idx_part.parse::<u32>().ok()?;
    Some((idx, rest))
}

/// The steps as origin updates walk them.
struct HeldSteps<'a>(&'a [Arc<CachedDecodedStep>]);

impl HeldUsers for HeldSteps<'_> {
    fn position(&self, number: u32) -> usize {
        self.0.partition_point(|step| step.idx < number)
    }

    fn number(&self, position: usize) -> u32 {
        self.0[position].idx
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn user_id(&self, position: usize) -> Result<Option<String>, TranscriptError> {
        let step = &self.0[position];
        Ok(match &step.payload {
            StepPayload::User { text } if !text.trim().is_empty() => Some(step.step_id.clone()),
            _ => None,
        })
    }
}

fn held_floor(
    steps: &[Arc<CachedDecodedStep>],
    held_from: Option<&str>,
    session_id: &str,
    floor: Option<u32>,
) -> Option<u32> {
    let held = match held_from {
        None => return floor,
        Some("") => 0,
        Some(token) => match AgyCursor::decode(token, session_id) {
            Ok(AgyCursor::Before { idx, id })
                if steps
                    .binary_search_by_key(&idx, |s| s.idx)
                    .ok()
                    .is_some_and(|pos| steps[pos].step_id == id) =>
            {
                idx
            }
            _ => return floor,
        },
    };
    floor.map(|f| f.min(held))
}

fn page_start(steps: &[Arc<CachedDecodedStep>], end: usize, limit: usize) -> usize {
    let mut turns = 0;
    let mut cost = 0;
    let mut last_turn_start = None;
    let mut pos = end;
    while pos > 0 {
        pos -= 1;
        if steps[pos].is_rendered() {
            cost += 1;
        }
        if steps[pos].is_user() {
            turns += 1;
            last_turn_start = Some(pos);
            if turns == limit {
                return pos;
            }
        }
        if cost >= PAGE_RECORD_BUDGET {
            return last_turn_start.unwrap_or(pos);
        }
    }
    0
}

fn budget_end(steps: &[Arc<CachedDecodedStep>], start: usize) -> usize {
    let mut cost = 0;
    for (offset, step) in steps[start..].iter().enumerate() {
        if step.is_rendered() {
            cost += 1;
            if cost > PAGE_RECORD_BUDGET {
                return start + offset;
            }
        }
    }
    steps.len()
}

fn marked_user_turns(
    steps: &[Arc<CachedDecodedStep>],
    prompts: &[BrokeredPrompt],
) -> Vec<MarkedTurn> {
    let Some(earliest_ms) = origin::earliest_turn_ms(prompts) else {
        return Vec::new();
    };
    let mut positions = Vec::new();
    let mut turns = Vec::new();
    for pos in (0..steps.len()).rev() {
        let StepPayload::User { text } = &steps[pos].payload else {
            continue;
        };
        if text.trim().is_empty() {
            continue;
        }
        let ts_ms = steps[pos].created_ms;
        if ts_ms < earliest_ms {
            break;
        }
        positions.push(pos);
        turns.push(origin::UserTurn {
            id: steps[pos].step_id.clone(),
            ts_ms,
            sha256: origin::text_digest(text),
        });
    }
    positions.reverse();
    turns.reverse();
    let mut matched = origin::matched_turns(prompts, &turns);
    positions
        .into_iter()
        .zip(turns)
        .filter_map(|(pos, turn)| {
            let origin = matched.remove(&turn.id)?;
            Some((pos, turn.id, origin))
        })
        .collect()
}

fn render_within(
    steps: &[Arc<CachedDecodedStep>],
    start: usize,
    end: usize,
    max_bytes: usize,
    marks: &[MarkedTurn],
    entries: &mut Vec<TranscriptEntry>,
) -> usize {
    if start == end {
        return start;
    }
    let mut total = 1;
    let mut kept_any = false;
    let mut kept = end;
    let mut rendered: Vec<Vec<TranscriptEntry>> = Vec::new();
    for pos in (start..end).rev() {
        let mut one = Vec::new();
        render_step(steps, pos, true, &mut one);
        mark_origins(&mut one, marks);
        let size: usize = one.iter().map(|entry| json_len(entry) + 1).sum();
        if size > 0 && kept_any && total + size > max_bytes {
            break;
        }
        total += size;
        kept_any |= size > 0;
        kept = pos;
        rendered.push(one);
    }
    entries.extend(rendered.into_iter().rev().flatten());
    kept
}

fn turn_bounds(steps: &[Arc<CachedDecodedStep>], pos: usize) -> (usize, usize) {
    let start = (0..=pos).rev().find(|&p| steps[p].is_user()).unwrap_or(0);
    let end = ((pos + 1)..steps.len())
        .find(|&p| steps[p].is_user())
        .unwrap_or(steps.len());
    (start, end)
}

fn turn_id_for(steps: &[Arc<CachedDecodedStep>], pos: usize) -> &str {
    (0..=pos)
        .rev()
        .find(|&p| steps[p].is_user())
        .map_or(steps[pos].step_id.as_str(), |p| steps[p].step_id.as_str())
}

fn turn_plan_owner(
    steps: &[Arc<CachedDecodedStep>],
    turn_start: usize,
    turn_end: usize,
) -> Option<usize> {
    (turn_start..turn_end).find(|&p| steps[p].plan_items().is_some())
}

fn build_turn_plan(
    steps: &[Arc<CachedDecodedStep>],
    turn_start: usize,
    turn_end: usize,
) -> Option<TranscriptEntry> {
    let turn_id = turn_id_for(steps, turn_start);
    for p in (turn_start..turn_end).rev() {
        if let Some(items) = steps[p].plan_items() {
            return Some(TranscriptEntry::Plan {
                id: format!("{turn_id}:plan"),
                ts_ms: steps[p].created_ms,
                items,
            });
        }
    }
    None
}

/// A planner reply at `pos` is final when:
/// - the step itself is not still running,
/// - no later planner step exists in the same turn,
/// - nothing after it in the same turn is still running, and
/// - if the planner explicitly requested tool calls (`has_tool_calls`), those
///   tool steps have already landed (and none are still running).
fn is_reply_final(steps: &[Arc<CachedDecodedStep>], pos: usize) -> bool {
    let step = &steps[pos];
    let StepPayload::Planner {
        reply,
        has_tool_calls,
        ..
    } = &step.payload
    else {
        return false;
    };
    if reply.trim().is_empty() || step.is_running() {
        return false;
    }
    let (_, turn_end) = turn_bounds(steps, pos);
    let tail = &steps[(pos + 1)..turn_end];
    if tail.iter().any(|s| {
        matches!(s.payload, StepPayload::Planner { .. })
            || (s.is_running() && !matches!(s.payload, StepPayload::Checkpoint { .. }))
    }) {
        return false;
    }
    if *has_tool_calls
        && !tail
            .iter()
            .any(|s| matches!(s.payload, StepPayload::Tool { .. }))
    {
        return false;
    }
    true
}

fn turn_completed_ms(steps: &[Arc<CachedDecodedStep>], pos: usize) -> u64 {
    let (_, turn_end) = turn_bounds(steps, pos);
    steps[pos..turn_end]
        .iter()
        .filter(|s| !matches!(s.payload, StepPayload::Checkpoint { .. }))
        .filter_map(|s| s.completed_ms.or(Some(s.created_ms)))
        .max()
        .unwrap_or(steps[pos].created_ms)
}

fn turn_end_status(steps: &[Arc<CachedDecodedStep>], pos: usize) -> TranscriptTurnStatus {
    let (_, turn_end) = turn_bounds(steps, pos);
    let last_status = steps[pos..turn_end]
        .iter()
        .rev()
        .find(|s| {
            matches!(
                s.payload,
                StepPayload::Planner { .. } | StepPayload::Tool { .. }
            )
        })
        .map(|s| s.status)
        .unwrap_or(steps[pos].status);
    match last_status {
        STATUS_CANCELED => TranscriptTurnStatus::Aborted,
        STATUS_ERROR => TranscriptTurnStatus::Error,
        _ => TranscriptTurnStatus::Done,
    }
}

/// The step position that closes a settled turn owned by the planner reply at
/// `reply_pos`: the last trailing tool step (if any) in the turn, otherwise
/// `reply_pos` itself. `TurnEnd` is attached here so it always appears after
/// any trailing tool steps.
fn turn_close_pos_for_reply(steps: &[Arc<CachedDecodedStep>], reply_pos: usize) -> Option<usize> {
    if !is_reply_final(steps, reply_pos) {
        return None;
    }
    let (_, turn_end) = turn_bounds(steps, reply_pos);
    let last_tool = ((reply_pos + 1)..turn_end).rev().find(|&p| {
        matches!(steps[p].payload, StepPayload::Tool { .. }) && steps[p].plan_items().is_none()
    });
    Some(last_tool.unwrap_or(reply_pos))
}

fn last_nonblank_planner_reply(
    steps: &[Arc<CachedDecodedStep>],
    range: std::ops::Range<usize>,
) -> Option<usize> {
    range.rev().find(|&p| {
        matches!(
            &steps[p].payload,
            StepPayload::Planner { reply, .. } if !reply.trim().is_empty()
        )
    })
}

/// If `pos` is the closing step of a settled turn, return the `reply_pos` that
/// owns that turn's `{step_id}:end` entry.
fn settled_turn_reply_for_close_pos(steps: &[Arc<CachedDecodedStep>], pos: usize) -> Option<usize> {
    let (turn_start, turn_end) = turn_bounds(steps, pos);
    let reply_pos = last_nonblank_planner_reply(steps, turn_start..turn_end)?;
    (turn_close_pos_for_reply(steps, reply_pos) == Some(pos)).then_some(reply_pos)
}

fn latest_tip_reply_state(
    steps: &[Arc<CachedDecodedStep>],
    seen_end_pos: usize,
) -> Option<(u32, bool, Option<u32>)> {
    if seen_end_pos == 0 {
        return None;
    }
    let last_turn_start = (0..seen_end_pos)
        .rev()
        .find(|&p| steps[p].is_user())
        .unwrap_or(0);
    let reply_pos = last_nonblank_planner_reply(steps, last_turn_start..seen_end_pos)?;
    let reply_idx = steps[reply_pos].idx;
    let now_final = is_reply_final(steps, reply_pos);
    let end_at_idx = turn_close_pos_for_reply(steps, reply_pos)
        .filter(|&close_pos| close_pos < seen_end_pos)
        .map(|close_pos| steps[close_pos].idx);
    Some((reply_idx, now_final, end_at_idx))
}

fn render_step(
    steps: &[Arc<CachedDecodedStep>],
    pos: usize,
    include_turn_end: bool,
    out: &mut Vec<TranscriptEntry>,
) {
    let step = &steps[pos];
    match &step.payload {
        StepPayload::User { text } => {
            if !text.trim().is_empty() {
                out.push(user_entry(step.step_id.clone(), step.created_ms, text));
            }
        }
        StepPayload::Planner {
            thinking, reply, ..
        } => {
            if !thinking.trim().is_empty() {
                out.push(TranscriptEntry::Thinking {
                    id: format!("{}:thinking", step.step_id),
                    ts_ms: step.created_ms,
                    text: thinking.clone(),
                });
            }
            if !reply.trim().is_empty() {
                let is_final = is_reply_final(steps, pos);
                out.push(TranscriptEntry::Reply {
                    id: format!("{}:reply", step.step_id),
                    ts_ms: step.created_ms,
                    text: reply.clone(),
                    is_final,
                });
            }
        }
        StepPayload::Tool {
            call_id,
            tool,
            args_json,
            kv_args,
            ui_verb,
            error_message,
            ask_answer,
            ..
        } => {
            if step.plan_items().is_some() {
                let (turn_start, turn_end) = turn_bounds(steps, pos);
                if turn_plan_owner(steps, turn_start, turn_end) == Some(pos) {
                    if let Some(plan_entry) = build_turn_plan(steps, turn_start, turn_end) {
                        out.push(plan_entry);
                    }
                }
                return;
            }
            if tool == "ask_question" {
                let questions = agy_ask_questions(args_json.as_ref(), kv_args);
                if !questions.is_empty() {
                    let form = agy_ask_form(&questions);
                    let (answer, form_answer, form_status) = if step.is_running() {
                        (None, None, None)
                    } else {
                        match classify_agy_ask_outcome(
                            step.status,
                            &questions,
                            ask_answer.as_deref(),
                        ) {
                            AgyAskOutcome::Answered { answers, .. } => {
                                let lines = normalize::form_answer_lines(&form, &answers);
                                (
                                    (!lines.is_empty()).then_some(lines),
                                    Some(answers),
                                    Some(AskFormStatus::Answered),
                                )
                            }
                            AgyAskOutcome::Cancelled => {
                                (None, Some(Vec::new()), Some(AskFormStatus::Cancelled))
                            }
                        }
                    };
                    out.push(TranscriptEntry::Ask {
                        id: format!("{}:{call_id}", step.step_id),
                        ts_ms: step.created_ms,
                        questions,
                        answer,
                        form: Some(form),
                        form_answer,
                        form_status,
                    });
                    if include_turn_end {
                        if let Some(reply_pos) = settled_turn_reply_for_close_pos(steps, pos) {
                            out.push(TranscriptEntry::TurnEnd {
                                id: format!("{}:end", steps[reply_pos].step_id),
                                ts_ms: turn_completed_ms(steps, reply_pos),
                                status: turn_end_status(steps, reply_pos),
                                error: None,
                            });
                        }
                    }
                    return;
                }
            }
            let status = match step.status {
                STATUS_PENDING | STATUS_RUNNING | STATUS_GENERATING | STATUS_WAITING => {
                    TranscriptStepStatus::Running
                }
                STATUS_CANCELED | STATUS_ERROR => TranscriptStepStatus::Error,
                STATUS_DONE => TranscriptStepStatus::Ok,
                _ => TranscriptStepStatus::Ok,
            };
            let intent = agy_step_intent(tool, args_json.as_ref(), kv_args, ui_verb.as_deref());
            let detail = agy_step_detail(args_json.as_ref(), kv_args, error_message.as_deref());
            out.push(TranscriptEntry::Step {
                id: format!("{}:{call_id}", step.step_id),
                ts_ms: step.created_ms,
                tool: tool.clone(),
                intent,
                status,
                detail,
                messages_sent: Vec::new(),
            });
        }
        StepPayload::Ephemeral { tag, body } => {
            if tag == "work_efficiently_reminder" || body.trim().is_empty() {
                return;
            }
            let (source, title) = if tag == "task_notification" {
                (TranscriptNoteSource::AsyncResult, "Task notification")
            } else {
                (TranscriptNoteSource::Other, "System notice")
            };
            out.push(TranscriptEntry::Note {
                id: step.step_id.clone(),
                ts_ms: step.created_ms,
                source,
                title: title.to_owned(),
                from: None,
                body: truncate_chars(body.trim(), NOTE_BODY_MAX_CHARS),
                message_ids: Vec::new(),
                job_statuses: Vec::new(),
            });
        }
        StepPayload::Checkpoint {
            tokens_before,
            tokens_after,
        } => {
            if !step.is_running() && !matches!(step.status, STATUS_CANCELED | STATUS_ERROR) {
                out.push(TranscriptEntry::Summary {
                    id: step.step_id.clone(),
                    ts_ms: step.completed_ms.unwrap_or(step.created_ms),
                    text: SUMMARY_TEXT.to_owned(),
                    tokens_before: *tokens_before,
                    tokens_after: *tokens_after,
                });
            }
        }
        StepPayload::Ignored => {}
    }

    if include_turn_end {
        if let Some(reply_pos) = settled_turn_reply_for_close_pos(steps, pos) {
            out.push(TranscriptEntry::TurnEnd {
                id: format!("{}:end", steps[reply_pos].step_id),
                ts_ms: turn_completed_ms(steps, reply_pos),
                status: turn_end_status(steps, reply_pos),
                error: None,
            });
        }
    }
}

fn agy_ask_questions(args_json: Option<&Value>, kv_args: &[(String, String)]) -> Vec<AskQuestion> {
    let mut questions = normalize::ask_questions(args_json);
    if questions.is_empty() {
        if let Some((_, raw)) = kv_args.iter().find(|(k, _)| k == "questions") {
            if let Ok(arr @ Value::Array(_)) = serde_json::from_str::<Value>(raw) {
                questions =
                    normalize::ask_questions(Some(&serde_json::json!({ "questions": arr })));
            }
        }
    }
    for question in &mut questions {
        if question.recommended.is_none() {
            question.recommended = detect_recommended_option(&question.options)
                .and_then(|idx| u32::try_from(idx).ok());
        }
    }
    questions
}

fn detect_recommended_option(options: &[String]) -> Option<usize> {
    options.iter().position(|opt| {
        let trimmed = opt.trim();
        let lower = trimmed.to_ascii_lowercase();
        lower.starts_with("(recommended)") || lower.ends_with("(recommended)")
    })
}

/// Synthesize an [`AskForm`] for every `agy` `ask_question` call (single-select,
/// multi-select, single-question, and multi-question) so HerdrUp's
/// `ChatAskFormCard` renders radio/checkbox/Other controls and structured
/// per-question Q→A history identically to `omp` 19.2+ HTML forms.
pub(crate) fn agy_ask_form(questions: &[AskQuestion]) -> AskForm {
    let fields = questions
        .iter()
        .enumerate()
        .map(|(i, q)| {
            let rec_idx = q
                .recommended
                .and_then(|idx| usize::try_from(idx).ok())
                .filter(|&idx| idx < q.options.len())
                .or_else(|| detect_recommended_option(&q.options));
            AskFormField {
                name: format!("q{}", i + 1),
                kind: AskFormFieldKind::Choice,
                title: Some(q.question.clone()),
                description: None,
                description_markdown: None,
                multi: q.multi,
                select: false,
                other: true,
                required: true,
                options: q
                    .options
                    .iter()
                    .enumerate()
                    .map(|(j, opt)| AskFormOption {
                        value: opt.clone(),
                        label: opt.clone(),
                        checked: rec_idx == Some(j),
                        disabled: false,
                    })
                    .collect(),
                input_type: None,
                placeholder: None,
                value: None,
                min: None,
                max: None,
                minlength: None,
                maxlength: None,
                pattern: None,
            }
        })
        .collect();
    AskForm {
        intro: None,
        intro_markdown: None,
        fields,
    }
}

/// Whether `agent.answer_form` can reliably drive an `agy` `ask_question` with
/// these questions: at least one question, each with at least one non-empty
/// option and distinct option labels (so `AskFormOption.value` identifies the
/// exact row without ambiguity).
pub(crate) fn agy_form_drivable(questions: &[AskQuestion]) -> bool {
    if questions.is_empty() {
        return false;
    }
    questions.iter().all(|q| {
        if q.options.is_empty() {
            return false;
        }
        let mut seen = HashSet::with_capacity(q.options.len());
        q.options.iter().all(|opt| {
            let trimmed = opt.trim();
            !trimmed.is_empty() && seen.insert(opt.as_str())
        })
    })
}

fn classify_agy_ask_outcome(
    status: i64,
    questions: &[AskQuestion],
    raw_answers: Option<&[(usize, String)]>,
) -> AgyAskOutcome {
    if matches!(status, STATUS_CANCELED | STATUS_ERROR) {
        return AgyAskOutcome::Cancelled;
    }
    let Some(pairs) = raw_answers else {
        return AgyAskOutcome::Cancelled;
    };
    if pairs.is_empty()
        || pairs
            .iter()
            .all(|(_, ans)| ans.trim().eq_ignore_ascii_case(AGY_USER_SKIPPED))
    {
        return AgyAskOutcome::Cancelled;
    }
    let answers = pairs
        .iter()
        .map(|(num, ans)| {
            let question = num
                .checked_sub(1)
                .and_then(|idx| questions.get(idx))
                .map(|q| q.question.clone())
                .unwrap_or_else(|| format!("Question {num}"));
            AskFormAnswer {
                name: format!("q{num}"),
                question,
                answer: ans.clone(),
            }
        })
        .collect();
    AgyAskOutcome::Answered {
        answers,
        raw_answers: pairs.to_vec(),
    }
}

fn step_ask_outcome(steps: &[Arc<CachedDecodedStep>], ask_id: &str) -> Option<AgyAskOutcome> {
    for step in steps.iter().rev() {
        if let StepPayload::Tool {
            call_id,
            tool,
            args_json,
            kv_args,
            ask_answer,
            ..
        } = &step.payload
        {
            if tool == "ask_question" && format!("{}:{call_id}", step.step_id) == ask_id {
                if step.is_running() {
                    return None;
                }
                let questions = agy_ask_questions(args_json.as_ref(), kv_args);
                return Some(classify_agy_ask_outcome(
                    step.status,
                    &questions,
                    ask_answer.as_deref(),
                ));
            }
        }
    }
    None
}

fn parse_agy_ask_answers_numbered(raw: &str) -> Option<Vec<(usize, String)>> {
    let mut answers: Vec<(usize, String)> = Vec::new();
    let mut current: Option<(usize, String)> = None;
    let flush = |current: &mut Option<(usize, String)>, answers: &mut Vec<(usize, String)>| {
        if let Some((num, buf)) = current.take() {
            let trimmed = buf.trim_matches(|c| c == '\n' || c == '\r');
            if !trimmed.trim().is_empty() {
                answers.push((num, trimmed.to_owned()));
            }
        }
    };
    for line in raw.lines() {
        if let Some((num, rest)) = strip_agy_answer_prefix(line) {
            flush(&mut current, &mut answers);
            let first = rest.strip_prefix(' ').unwrap_or(rest).trim_end();
            current = Some((num, first.to_owned()));
        } else if let Some((_, buf)) = current.as_mut() {
            if !buf.is_empty() {
                buf.push('\n');
            }
            buf.push_str(line.trim_end());
        }
    }
    flush(&mut current, &mut answers);
    (!answers.is_empty()).then_some(answers)
}

#[cfg(test)]
fn parse_agy_ask_answers(raw: &str) -> Option<Vec<String>> {
    parse_agy_ask_answers_numbered(raw).map(|pairs| pairs.into_iter().map(|(_, s)| s).collect())
}

fn strip_agy_answer_prefix(line: &str) -> Option<(usize, &str)> {
    let rest = line.strip_prefix('A')?;
    let (digits, after) = rest.split_once(':')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let num = digits.parse::<usize>().ok()?;
    (num >= 1).then_some((num, after))
}

fn current_pending_ask(steps: &[Arc<CachedDecodedStep>]) -> Option<PendingAsk> {
    let last_user = steps.iter().rposition(|s| s.is_user()).unwrap_or(0);
    for step in steps[last_user..].iter().rev() {
        if !step.is_running() {
            continue;
        }
        if let StepPayload::Tool {
            call_id,
            tool,
            args_json,
            kv_args,
            ..
        } = &step.payload
        {
            if tool == "ask_question" {
                let questions = agy_ask_questions(args_json.as_ref(), kv_args);
                if !questions.is_empty() {
                    let drivable = agy_form_drivable(&questions);
                    let form = agy_ask_form(&questions);
                    return Some(PendingAsk {
                        id: format!("{}:{call_id}", step.step_id),
                        questions,
                        answerable: false,
                        form: Some(form),
                        form_answerable: drivable,
                        dismissable: true,
                    });
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Subagents lifecycle + child .db inspection
// ---------------------------------------------------------------------------

/// Strict validation for `agy` subagent conversation IDs used as filenames
/// (`<conversations_dir>/<id>.db`). Matches `subagents.rs::child_path`: ASCII
/// alphanumerics, `-`, and `_` only, so path traversal is impossible.
pub(crate) fn is_valid_subagent_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Extract the child `conversationId` from `invoke_subagent`'s tool result text.
fn extract_spawned_subagent_id(result_text: &str) -> Option<String> {
    // Prefer parsing the JSON object printed after "Created the following subagent:".
    for (start, _) in result_text.match_indices('{') {
        let slice = &result_text[start..];
        let mut de = serde_json::Deserializer::from_str(slice).into_iter::<Value>();
        if let Some(Ok(Value::Object(map))) = de.next() {
            if let Some(id) = map.get("conversationId").and_then(Value::as_str) {
                let id = id.trim();
                if is_valid_subagent_id(id) {
                    return Some(id.to_owned());
                }
            }
        }
    }
    None
}

/// Extract all token-bounded `sender=<id>` conversation IDs from a message step.
/// Background shell tasks use `sender=<parent>/task-N` (contains `/`), which
/// fails `is_valid_subagent_id` and is cleanly ignored.
fn extract_sender_ids(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for (idx, _) in text.match_indices("sender=") {
        if idx > 0 {
            let prev = text.as_bytes()[idx - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-' {
                continue;
            }
        }
        let after = &text[idx + "sender=".len()..];
        let token = after
            .split(|c: char| c.is_whitespace() || matches!(c, ']' | ')' | ',' | ';' | '"' | '\''))
            .next()
            .unwrap_or_default();
        if is_valid_subagent_id(token) {
            out.push(token);
        }
    }
    out
}

fn has_spawned_subagent(steps: &[Arc<CachedDecodedStep>], target_id: &str) -> bool {
    steps.iter().any(|step| {
        matches!(
            &step.payload,
            StepPayload::Tool {
                tool,
                spawned_subagent_id: Some(id),
                ..
            } if tool == "invoke_subagent" && id == target_id
        )
    })
}

fn kill_conversation_ids(args_json: Option<&Value>, kv_args: &[(String, String)]) -> Vec<String> {
    if let Some(arr) = args_json
        .and_then(|v| v.get("ConversationIds"))
        .and_then(Value::as_array)
    {
        return arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|id| is_valid_subagent_id(id))
            .map(str::to_owned)
            .collect();
    }
    if let Some((_, raw)) = kv_args.iter().find(|(k, _)| k == "ConversationIds") {
        if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(raw) {
            return arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|id| is_valid_subagent_id(id))
                .map(str::to_owned)
                .collect();
        }
    }
    Vec::new()
}

fn child_db_path(parent_db_path: &Path, subagent_id: &str) -> Option<PathBuf> {
    if !is_valid_subagent_id(subagent_id)
        || parent_db_path.extension().and_then(|e| e.to_str()) != Some("db")
    {
        return None;
    }
    let dir = parent_db_path.parent()?;
    let candidate = dir.join(format!("{subagent_id}.db"));
    if candidate == parent_db_path {
        return None;
    }
    candidate.is_file().then_some(candidate)
}

#[derive(Debug, Clone, Default)]
struct ChildDbSummary {
    last_intent: Option<String>,
    last_ms: Option<u64>,
    ended: Option<(TranscriptSubagentStatus, u64)>,
}

type FileStamp = Option<(u64, SystemTime)>;
type ChildCacheKey = (FileStamp, FileStamp);

static CHILD_DB_CACHE: LazyLock<Mutex<HashMap<PathBuf, (ChildCacheKey, ChildDbSummary)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn file_stamp(path: &Path) -> FileStamp {
    let meta = std::fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    Some((meta.len(), modified))
}

fn wal_path_for(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push("-wal");
    PathBuf::from(os)
}

fn inspect_child_db(child_path: &Path) -> Option<ChildDbSummary> {
    let db_stamp = file_stamp(child_path)?;
    let wal_stamp = file_stamp(&wal_path_for(child_path));
    let key = (Some(db_stamp), wal_stamp);
    {
        let cache = CHILD_DB_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((seen_key, summary)) = cache.get(child_path) {
            if *seen_key == key {
                return Some(summary.clone());
            }
        }
    }
    let summary = read_child_db_summary(child_path)?;
    let mut cache = CHILD_DB_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if cache.len() >= CACHED_CHILD_DBS {
        cache.clear();
    }
    cache.insert(child_path.to_path_buf(), (key, summary.clone()));
    Some(summary)
}

fn read_child_db_summary(child_path: &Path) -> Option<ChildDbSummary> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(child_path, flags).ok()?;
    let _ = conn.busy_timeout(Duration::from_millis(100));

    let active_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM steps \
             WHERE step_format = 0 AND status IN (1, 2, 8, 9) AND step_type IN (15, 132)",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);

    let mut stmt = conn
        .prepare(
            "SELECT idx, step_type, status, metadata, error_details, step_payload \
             FROM steps WHERE step_format = 0 ORDER BY idx DESC LIMIT 16",
        )
        .ok()?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<Vec<u8>>>(3)?,
                row.get::<_, Option<Vec<u8>>>(4)?,
                row.get::<_, Option<Vec<u8>>>(5)?,
            ))
        })
        .ok()?;
    let mut tail = Vec::new();
    for row in rows.flatten() {
        let Ok(idx) = u32::try_from(row.0) else {
            continue;
        };
        tail.push(decode_step_row(
            idx,
            row.1,
            row.2,
            row.3.as_deref(),
            row.4.as_deref(),
            row.5.as_deref(),
        ));
    }
    tail.reverse();

    // If an active step exists earlier than the last 16 rows (e.g. long-running
    // background command while planner waited), fetch the newest active row too.
    let extra_active = if active_count > 0 && !tail.iter().any(DecodedStep::is_running) {
        conn.query_row(
            "SELECT idx, step_type, status, metadata, error_details, step_payload \
             FROM steps WHERE step_format = 0 AND status IN (1, 2, 8, 9) AND step_type IN (15, 132) \
             ORDER BY idx DESC LIMIT 1",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, Option<Vec<u8>>>(4)?,
                    row.get::<_, Option<Vec<u8>>>(5)?,
                ))
            },
        )
        .ok()
        .and_then(|row| {
            let idx = u32::try_from(row.0).ok()?;
            Some(decode_step_row(
                idx,
                row.1,
                row.2,
                row.3.as_deref(),
                row.4.as_deref(),
                row.5.as_deref(),
            ))
        })
    } else {
        None
    };

    Some(summarize_child_steps(
        &tail,
        extra_active.as_ref(),
        active_count > 0,
    ))
}

fn summarize_child_steps(
    tail: &[DecodedStep],
    extra_active: Option<&DecodedStep>,
    has_active: bool,
) -> ChildDbSummary {
    let mut summary = ChildDbSummary::default();

    // 1) Active tool or planner gives live `last_intent` & `last_ms`.
    let active_tool = tail
        .iter()
        .rev()
        .find(|s| {
            s.is_running()
                && matches!(
                    &s.payload,
                    StepPayload::Tool { tool, .. }
                        if tool != "schedule" && tool != "ask_question"
                )
        })
        .or_else(|| {
            extra_active.filter(|s| {
                matches!(
                    &s.payload,
                    StepPayload::Tool { tool, .. }
                        if tool != "schedule" && tool != "ask_question"
                )
            })
        });

    if let Some(step) = active_tool {
        if let StepPayload::Tool {
            tool,
            args_json,
            kv_args,
            ui_verb,
            ..
        } = &step.payload
        {
            summary.last_intent = Some(agy_step_intent(
                tool,
                args_json.as_ref(),
                kv_args,
                ui_verb.as_deref(),
            ));
            summary.last_ms = (step.created_ms > 0).then_some(step.created_ms);
        }
    } else if let Some(step) = tail
        .iter()
        .rev()
        .find(|s| s.is_running() && matches!(s.payload, StepPayload::Planner { .. }))
        .or_else(|| extra_active.filter(|s| matches!(s.payload, StepPayload::Planner { .. })))
    {
        summary.last_intent = Some("Thinking".to_owned());
        summary.last_ms = (step.created_ms > 0).then_some(step.created_ms);
    } else if let Some(step) = tail
        .iter()
        .rev()
        .find(|s| matches!(s.payload, StepPayload::Tool { .. }))
    {
        if let StepPayload::Tool {
            tool,
            args_json,
            kv_args,
            ui_verb,
            ..
        } = &step.payload
        {
            summary.last_intent = Some(agy_step_intent(
                tool,
                args_json.as_ref(),
                kv_args,
                ui_verb.as_deref(),
            ));
            let ms = step.completed_ms.unwrap_or(step.created_ms);
            summary.last_ms = (ms > 0).then_some(ms);
        }
    } else if let Some(step) = tail
        .iter()
        .rev()
        .find(|s| matches!(s.payload, StepPayload::Planner { .. }))
    {
        let ms = step.completed_ms.unwrap_or(step.created_ms);
        summary.last_ms = (ms > 0).then_some(ms);
    }

    // 2) Settlement fallback: only when ZERO steps in the entire child DB are
    //    PENDING/RUNNING/GENERATING/WAITING AND the newest substantive step is a final
    //    planner response (`has_tool_calls == false`) or errored/canceled planner.
    if !has_active {
        let newest_substantive = tail.iter().rev().find(|s| {
            matches!(
                s.payload,
                StepPayload::Planner { .. } | StepPayload::Tool { .. } | StepPayload::User { .. }
            )
        });
        if let Some(step) = newest_substantive {
            if let StepPayload::Planner { has_tool_calls, .. } = &step.payload {
                let end_ms = step.completed_ms.unwrap_or(step.created_ms);
                let ended_status = match step.status {
                    STATUS_DONE if !*has_tool_calls => Some(TranscriptSubagentStatus::Completed),
                    STATUS_ERROR => Some(TranscriptSubagentStatus::Failed),
                    STATUS_CANCELED => Some(TranscriptSubagentStatus::Aborted),
                    _ => None,
                };
                if let Some(status) = ended_status {
                    summary.ended = Some((status, end_ms));
                }
            }
        }
    }

    summary
}

struct AgySpawn {
    subagent: TranscriptSubagent,
    position: usize,
    last_activity_pos: usize,
    resumed_ms: Option<u64>,
}

fn settle_agy_subagent(
    subagent: &mut TranscriptSubagent,
    status: TranscriptSubagentStatus,
    at_ms: u64,
) {
    subagent.status = status;
    subagent.finished_ms = Some(at_ms);
    subagent.duration_ms = Some(at_ms.saturating_sub(subagent.started_ms));
}

/// Subagents spawned by this `agy` conversation via `invoke_subagent`: every
/// still-running subagent plus those spawned or settled in the newest turn,
/// running first, newest first, capped at [`MAX_SUBAGENTS`]; and the tally of
/// every running one, before the cap.
fn current_subagents(
    session_id: &str,
    steps: &[Arc<CachedDecodedStep>],
    parent_db_path: Option<&Path>,
) -> (
    Option<Vec<TranscriptSubagent>>,
    super::background_work::Tally,
) {
    let newest_prompt = steps.iter().rposition(|s| s.is_user());
    let in_newest_turn = |pos: usize| newest_prompt.is_none_or(|prompt| pos > prompt);

    let mut spawns: Vec<AgySpawn> = Vec::new();
    let mut by_id: HashMap<String, usize> = HashMap::new();

    for (pos, step) in steps.iter().enumerate() {
        let at_ms = step.completed_ms.unwrap_or(step.created_ms);
        match &step.payload {
            StepPayload::Tool {
                tool,
                args_json,
                kv_args,
                spawned_subagent_id,
                ..
            } if tool == "invoke_subagent" => {
                let Some(id) = spawned_subagent_id.as_deref() else {
                    continue;
                };
                if id == session_id || !is_valid_subagent_id(id) {
                    continue;
                }
                let agent = lookup_arg(args_json.as_ref(), kv_args, "TypeName")
                    .map(str::trim)
                    .unwrap_or_default()
                    .to_owned();
                let label = lookup_arg(args_json.as_ref(), kv_args, "Role")
                    .map(|role| truncate_chars(role.trim(), 120))
                    .filter(|role| !role.is_empty())
                    .or_else(|| Some(id.to_owned()));
                let task = lookup_arg(args_json.as_ref(), kv_args, "Prompt")
                    .map(|prompt| truncate_chars(prompt.trim(), DETAIL_MAX_CHARS))
                    .filter(|prompt| !prompt.is_empty());
                let mut subagent = TranscriptSubagent {
                    id: id.to_owned(),
                    agent,
                    label,
                    task,
                    status: TranscriptSubagentStatus::Running,
                    started_ms: step.created_ms,
                    finished_ms: None,
                    duration_ms: None,
                    last_intent: None,
                    last_ms: None,
                    has_transcript: false,
                };
                if matches!(step.status, STATUS_CANCELED | STATUS_ERROR) {
                    settle_agy_subagent(&mut subagent, TranscriptSubagentStatus::Failed, at_ms);
                }
                let entry = AgySpawn {
                    subagent,
                    position: pos,
                    last_activity_pos: pos,
                    resumed_ms: None,
                };
                match by_id.get(id) {
                    Some(&slot) => spawns[slot] = entry,
                    None => {
                        by_id.insert(id.to_owned(), spawns.len());
                        spawns.push(entry);
                    }
                }
            }
            StepPayload::Tool {
                tool,
                args_json,
                kv_args,
                ..
            } if tool == "send_message" => {
                if step.status != STATUS_DONE && !step.is_running() {
                    continue;
                }
                let Some(recipient) = lookup_arg(args_json.as_ref(), kv_args, "Recipient") else {
                    continue;
                };
                let recipient = recipient.trim();
                if let Some(&slot) = by_id.get(recipient) {
                    let spawn = &mut spawns[slot];
                    spawn.subagent.status = TranscriptSubagentStatus::Running;
                    spawn.subagent.finished_ms = None;
                    spawn.subagent.duration_ms = None;
                    spawn.last_activity_pos = pos;
                    spawn.resumed_ms = Some(at_ms);
                }
            }
            StepPayload::Tool {
                tool,
                args_json,
                kv_args,
                ..
            } if tool == "manage_subagents" => {
                if step.status != STATUS_DONE {
                    continue;
                }
                let action = lookup_arg(args_json.as_ref(), kv_args, "Action").map(str::trim);
                match action {
                    Some("kill") => {
                        for id in kill_conversation_ids(args_json.as_ref(), kv_args) {
                            if let Some(&slot) = by_id.get(&id) {
                                let spawn = &mut spawns[slot];
                                if spawn.subagent.status == TranscriptSubagentStatus::Running {
                                    settle_agy_subagent(
                                        &mut spawn.subagent,
                                        TranscriptSubagentStatus::Aborted,
                                        at_ms,
                                    );
                                    spawn.last_activity_pos = pos;
                                }
                            }
                        }
                    }
                    Some("kill_all") => {
                        for spawn in &mut spawns {
                            if spawn.subagent.status == TranscriptSubagentStatus::Running {
                                settle_agy_subagent(
                                    &mut spawn.subagent,
                                    TranscriptSubagentStatus::Aborted,
                                    at_ms,
                                );
                                spawn.last_activity_pos = pos;
                            }
                        }
                    }
                    _ => {}
                }
            }
            StepPayload::Ephemeral { body, .. } | StepPayload::User { text: body } => {
                if body.contains(SERVER_RESTART_NOTICE) {
                    for spawn in &mut spawns {
                        if spawn.subagent.status == TranscriptSubagentStatus::Running {
                            settle_agy_subagent(
                                &mut spawn.subagent,
                                TranscriptSubagentStatus::Aborted,
                                at_ms,
                            );
                            spawn.last_activity_pos = pos;
                        }
                    }
                }
                for sender in extract_sender_ids(body) {
                    if let Some(&slot) = by_id.get(sender) {
                        let spawn = &mut spawns[slot];
                        if spawn.subagent.status == TranscriptSubagentStatus::Running {
                            settle_agy_subagent(
                                &mut spawn.subagent,
                                TranscriptSubagentStatus::Completed,
                                at_ms,
                            );
                            spawn.last_activity_pos = pos;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    spawns.retain(|spawn| {
        spawn.subagent.status == TranscriptSubagentStatus::Running
            || in_newest_turn(spawn.last_activity_pos)
    });

    if let Some(parent_path) = parent_db_path {
        for spawn in &mut spawns {
            let Some(child_path) = child_db_path(parent_path, &spawn.subagent.id) else {
                continue;
            };
            spawn.subagent.has_transcript = true;
            let Some(summary) = inspect_child_db(&child_path) else {
                continue;
            };
            spawn.subagent.last_intent = summary.last_intent;
            spawn.subagent.last_ms = summary.last_ms;
            if spawn.subagent.status != TranscriptSubagentStatus::Running {
                continue;
            }
            if let Some((status, end_ms)) = summary.ended {
                if spawn
                    .resumed_ms
                    .is_none_or(|resumed| end_ms >= resumed && end_ms > 0)
                {
                    let finish_ms = if end_ms > 0 {
                        end_ms
                    } else {
                        spawn.subagent.started_ms
                    };
                    settle_agy_subagent(&mut spawn.subagent, status, finish_ms);
                }
            }
        }
    }

    // Re-filter after child `.db` fallback settlement: older subagents that
    // finished in their own DB are no longer listed in a newer turn.
    spawns.retain(|spawn| {
        spawn.subagent.status == TranscriptSubagentStatus::Running
            || in_newest_turn(spawn.last_activity_pos)
    });

    spawns.sort_by(|a, b| {
        let running = |s: &AgySpawn| s.subagent.status == TranscriptSubagentStatus::Running;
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
    let subagents = (!spawns.is_empty()).then(|| spawns.into_iter().map(|s| s.subagent).collect());
    (subagents, tally)
}

fn current_compacting(steps: &[Arc<CachedDecodedStep>]) -> Option<TranscriptCompacting> {
    steps
        .iter()
        .rev()
        .find(|s| s.is_running() && matches!(s.payload, StepPayload::Checkpoint { .. }))
        .map(|s| TranscriptCompacting {
            since_ms: s.created_ms,
            reason: None,
            manual: false,
        })
}

fn current_working(steps: &[Arc<CachedDecodedStep>]) -> Option<TranscriptWorking> {
    let last_user = steps.iter().rposition(|s| s.is_user()).unwrap_or(0);
    // Prefer any active tool step (running or queued) in the current turn, even
    // if a planner reply has already been emitted; otherwise surface a
    // generating planner in the current turn, or a background command/workflow
    // still running from an earlier turn.
    let active_tool = steps[last_user..]
        .iter()
        .rev()
        .find(|s| {
            s.is_running()
                && matches!(
                    &s.payload,
                    StepPayload::Tool { tool, .. }
                        if tool != "schedule" && tool != "ask_question"
                )
        })
        .or_else(|| {
            steps[..last_user].iter().rev().find(|s| {
                matches!(s.status, STATUS_RUNNING | STATUS_WAITING)
                    && matches!(
                        &s.payload,
                        StepPayload::Tool { tool, .. }
                            if matches!(tool.as_str(), "run_command" | "run_workflow")
                    )
            })
        });
    if let Some(active) = active_tool {
        if let StepPayload::Tool {
            tool,
            args_json,
            kv_args,
            ui_verb,
            ..
        } = &active.payload
        {
            return Some(TranscriptWorking {
                intent: agy_step_intent(tool, args_json.as_ref(), kv_args, ui_verb.as_deref()),
                tool: tool.clone(),
                since_ms: active.created_ms,
            });
        }
    }
    // If a pending ask_question is waiting for the user, show the ask card
    // rather than spinning "Thinking".
    if current_pending_ask(steps).is_some() {
        return None;
    }
    steps[last_user..]
        .iter()
        .rev()
        .find(|s| s.is_running() && matches!(s.payload, StepPayload::Planner { .. }))
        .map(|s| TranscriptWorking {
            intent: "Thinking".to_owned(),
            tool: "planner".to_owned(),
            since_ms: s.created_ms,
        })
}

fn current_plan(steps: &[Arc<CachedDecodedStep>]) -> Option<Vec<TranscriptPlanItem>> {
    for step in steps.iter().rev() {
        if let StepPayload::Tool {
            tool, args_json, ..
        } = &step.payload
        {
            if tool == "update_steps" {
                if let Some(items) = parse_update_steps_plan(args_json.as_ref()) {
                    return Some(items);
                }
            }
        }
    }
    None
}

fn parse_update_steps_plan(args: Option<&Value>) -> Option<Vec<TranscriptPlanItem>> {
    let arr = args?.get("steps")?.as_array()?;
    let items: Vec<TranscriptPlanItem> = arr
        .iter()
        .filter_map(|item| {
            let text = item.get("title")?.as_str()?.trim();
            if text.is_empty() {
                return None;
            }
            let status_str = item.get("status").and_then(Value::as_str).unwrap_or("");
            let (done, status) = match status_str {
                "done" => (true, TranscriptTaskStatus::Completed),
                "in_progress" => (false, TranscriptTaskStatus::InProgress),
                "pending" => (false, TranscriptTaskStatus::Pending),
                "failed" => (false, TranscriptTaskStatus::Blocked),
                "skipped" => (true, TranscriptTaskStatus::Completed),
                _ => (false, TranscriptTaskStatus::Unknown),
            };
            Some(TranscriptPlanItem {
                text: text.to_owned(),
                done,
                status,
                phase: None,
                blocker: None,
            })
        })
        .collect();
    (!items.is_empty()).then_some(items)
}

fn agy_step_intent(
    tool: &str,
    args_json: Option<&Value>,
    kv_args: &[(String, String)],
    ui_verb: Option<&str>,
) -> String {
    if let Some(summary) = lookup_arg(args_json, kv_args, "toolSummary") {
        return truncate_chars(summary.trim(), 120);
    }
    if let Some(desc) = lookup_arg(args_json, kv_args, "Description") {
        return truncate_chars(desc.trim(), 120);
    }
    if let Some(verb) = ui_verb.map(str::trim).filter(|v| !v.is_empty()) {
        if let Some(path) = lookup_arg(args_json, kv_args, "Path") {
            let base = Path::new(path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(path);
            return format!("{verb} {base}");
        }
        return verb.to_owned();
    }
    match tool {
        "read_file" => "Read file",
        "write_file" => "Write file",
        "edit_file" => "Edit file",
        "run_command" => "Run command",
        "search_web" => "Search web",
        "manage_task" => "Manage task",
        "schedule" => "Schedule",
        other => other,
    }
    .to_owned()
}

fn agy_step_detail(
    args_json: Option<&Value>,
    kv_args: &[(String, String)],
    error_message: Option<&str>,
) -> Option<String> {
    for &key in AGY_DETAIL_KEYS {
        if let Some(val) = lookup_arg(args_json, kv_args, key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(truncate_chars(trimmed, DETAIL_MAX_CHARS));
            }
        }
    }
    if let Some(err) = error_message.map(str::trim).filter(|e| !e.is_empty()) {
        return Some(truncate_chars(err, DETAIL_MAX_CHARS));
    }
    // Reuse omp's fallback helper if JSON has other keys.
    normalize::step_detail("tool", args_json)
}

fn lookup_arg<'a>(
    args_json: Option<&'a Value>,
    kv_args: &'a [(String, String)],
    key: &str,
) -> Option<&'a str> {
    if let Some(val) = args_json
        .and_then(|obj| obj.get(key))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        return Some(val);
    }
    kv_args
        .iter()
        .find(|(k, v)| k == key && !v.trim().is_empty())
        .map(|(_, v)| v.as_str())
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut iter = text.char_indices();
    if let Some((idx, _)) = iter.nth(max_chars) {
        let mut out = text[..idx].to_owned();
        out.push('…');
        out
    } else {
        text.to_owned()
    }
}

/// Writes conversation `cascade_id` at `path`. With `running_subagent`, the
/// conversation spawned that subagent, whose own database (beside `path`)
/// still runs a command: one running subagent. Without, no background work.
#[cfg(test)]
pub(crate) fn write_test_conversation_db(
    path: &Path,
    cascade_id: &str,
    running_subagent: Option<&str>,
) {
    let conn = tests::init_agy_db(path, cascade_id);
    tests::insert_user_step(&conn, 0, "u0", 1_000, "Delegate the tests");
    let Some(child_id) = running_subagent else {
        return;
    };
    tests::insert_tool_step(
        &conn,
        1,
        "g1",
        "c1",
        "invoke_subagent",
        STATUS_DONE,
        1_050,
        Some(1_060),
        &serde_json::json!({
            "Role": "Test Runner",
            "TypeName": "self",
            "Prompt": "Run cargo test",
        }),
        Some(&format!(
            "Created the following subagent:\n{{\"conversationId\":\"{child_id}\"}}"
        )),
    );
    let child_path = path.with_file_name(format!("{child_id}.db"));
    let child = tests::init_agy_db(&child_path, child_id);
    tests::insert_user_step(&child, 0, "cu0", 1_100, "Run tests");
    tests::insert_tool_step(
        &child,
        1,
        "cg1",
        "cc1",
        "run_command",
        STATUS_RUNNING,
        1_200,
        None,
        &serde_json::json!({ "CommandLine": "cargo test" }),
        None,
    );
}

#[cfg(test)]
pub(crate) fn write_test_reply_db(
    path: &Path,
    cascade_id: &str,
    user_text: &str,
    reply_text: &str,
) {
    let conn = tests::init_agy_db(path, cascade_id);
    tests::insert_user_step(&conn, 0, "u0", 1_000, user_text);
    tests::insert_planner_step(
        &conn,
        1,
        "p1",
        STATUS_DONE,
        1_100,
        Some(1_200),
        reply_text,
        false,
    );
}

#[cfg(test)]
pub(crate) fn write_test_ask_db(
    path: &Path,
    cascade_id: &str,
    step_id: &str,
    call_id: &str,
    questions: &Value,
) {
    let conn = tests::init_agy_db(path, cascade_id);
    tests::insert_user_step(&conn, 0, "u0", 1_000, "Ask me");
    tests::insert_tool_step(
        &conn,
        1,
        step_id,
        call_id,
        "ask_question",
        STATUS_RUNNING,
        1_100,
        None,
        &serde_json::json!({ "questions": questions }),
        None,
    );
}

#[cfg(test)]
pub(crate) fn settle_test_ask_db(
    path: &Path,
    step_id: &str,
    call_id: &str,
    questions: &Value,
    status: i64,
    result_text: Option<&str>,
) {
    let conn = Connection::open(path).unwrap();
    let args = serde_json::json!({ "questions": questions });
    let meta = tests::encode_meta(
        step_id,
        1_100,
        Some(1_500),
        Some((call_id, "ask_question", &args)),
    );
    let mut f140 = Vec::new();
    if let Some(text) = result_text {
        let res = tests::pb_len_delim(1, text.as_bytes());
        f140.extend(tests::pb_len_delim(2, &res));
    }
    let mut payload = tests::pb_len_delim(5, &meta);
    payload.extend(tests::pb_len_delim(140, &f140));
    conn.execute(
        "UPDATE steps SET status = ?1, metadata = ?2, step_payload = ?3 WHERE idx = 1",
        rusqlite::params![status, meta, payload],
    )
    .unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::schema::TranscriptOriginUpdate;

    fn fixture_copy(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "herdr-agy-test-{}-{}-{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("conv-fixture-0001.db");
        std::fs::write(&path, include_bytes!("agy_fixture.db")).unwrap();
        path
    }

    #[test]
    fn decodes_scrubbed_real_fixture_db_into_user_thinking_steps_and_replies() {
        let path = fixture_copy("decode");
        let page = read_page(&path, &PageRequest::default()).unwrap();
        assert_eq!(page.session_id, "conv-fixture-0001");
        assert!(page.before.is_none());
        assert!(page.pending_ask.is_none());
        assert!(page.resent.is_none());

        // Fixture has 2 user prompts, 1 thinking, 2 replies, 4 tool steps (ok, error,
        // canceled->error, running), and 1 internal reminder (which must be skipped).
        let users: Vec<&str> = page
            .entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::User { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(users, ["Hey", "Check README.md and run tests"]);

        let replies: Vec<(&str, bool)> = page
            .entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::Reply { text, is_final, .. } => Some((text.as_str(), *is_final)),
                _ => None,
            })
            .collect();
        assert_eq!(
            replies,
            [
                ("Hey! How can I help?", true),
                (
                    "I read README.md; writing out.txt was denied and cargo test was canceled.",
                    false
                ),
            ]
        );

        let thinking: Vec<&str> = page
            .entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::Thinking { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            thinking,
            ["Reading the README first, then running the test suite."]
        );

        let steps: Vec<(&str, TranscriptStepStatus, &str, Option<&str>)> = page
            .entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::Step {
                    tool,
                    status,
                    intent,
                    detail,
                    ..
                } => Some((tool.as_str(), *status, intent.as_str(), detail.as_deref())),
                _ => None,
            })
            .collect();
        assert_eq!(
            steps,
            [
                (
                    "read_file",
                    TranscriptStepStatus::Ok,
                    "Analyzed README.md",
                    Some("/workspace/README.md")
                ),
                (
                    "write_file",
                    TranscriptStepStatus::Error,
                    "Write file",
                    Some("/workspace/out.txt")
                ),
                (
                    "run_command",
                    TranscriptStepStatus::Error,
                    "Run unit tests",
                    Some("cargo test")
                ),
                (
                    "run_command",
                    TranscriptStepStatus::Running,
                    "Check build",
                    Some("cargo check")
                ),
            ]
        );

        // Internal work_efficiently_reminder must not appear as a Note.
        assert!(!page
            .entries
            .iter()
            .any(|e| matches!(e, TranscriptEntry::Note { .. })));

        // Step 9 is RUNNING so `working` reports it.
        let working = page.working.expect("running step populates working");
        assert_eq!(working.tool, "run_command");
        assert_eq!(working.intent, "Check build");

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn paging_with_limit_before_max_bytes_and_after_resend_matches_contract() {
        let path = fixture_copy("paging");

        // Newest 1 turn -> only the second user prompt and its follow-up steps.
        let newest = read_page(
            &path,
            &PageRequest {
                limit: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(newest.before.is_some());
        assert!(newest.entries.iter().any(|e| matches!(
            e,
            TranscriptEntry::User { text, .. } if text == "Check README.md and run tests"
        )));
        assert!(!newest
            .entries
            .iter()
            .any(|e| matches!(e, TranscriptEntry::User { text, .. } if text == "Hey")));

        // Page older with `before` -> returns the first turn ("Hey").
        let older = read_page(
            &path,
            &PageRequest {
                before: newest.before.clone(),
                limit: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(older.before.is_none());
        assert!(older
            .entries
            .iter()
            .any(|e| matches!(e, TranscriptEntry::User { text, .. } if text == "Hey")));

        // `max_bytes` trims from the older end while keeping at least one step.
        let small = read_page(
            &path,
            &PageRequest {
                max_bytes: Some(250),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!small.entries.is_empty());
        assert!(small.before.is_some());

        // `after` with no changes returns empty entries and empty resent.
        let quiet = read_page(
            &path,
            &PageRequest {
                after: Some(newest.after.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(quiet.entries.is_empty());
        assert_eq!(quiet.resent, Some(Vec::new()));

        // Update step idx=9 from RUNNING (2) to DONE (3) in place: the next
        // `after` poll must re-send that step under the same id, clear `working`,
        // flip step 8's reply to `final: true` (resent), and emit `TurnEnd` once.
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute("UPDATE steps SET status = 3 WHERE idx = 9", [])
                .unwrap();
        }
        let updated = read_page(
            &path,
            &PageRequest {
                after: Some(newest.after.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(updated.working.is_none());
        assert_eq!(updated.entries.len(), 3, "{:?}", updated.entries);
        assert!(matches!(
            &updated.entries[0],
            TranscriptEntry::Step {
                id,
                tool,
                status: TranscriptStepStatus::Ok,
                ..
            } if id == "step-g9:call_cmd_4" && tool == "run_command"
        ));
        assert!(matches!(
            &updated.entries[1],
            TranscriptEntry::Reply {
                id,
                is_final: true,
                ..
            } if id == "step-p8:reply"
        ));
        assert!(matches!(
            &updated.entries[2],
            TranscriptEntry::TurnEnd {
                id,
                status: TranscriptTurnStatus::Done,
                ..
            } if id == "step-p8:end"
        ));
        assert_eq!(
            updated.resent,
            Some(vec![
                "step-g9:call_cmd_4".to_owned(),
                "step-p8:reply".to_owned(),
            ])
        );

        // Once settled, a subsequent `after` poll returns nothing and a fresh
        // read shows `final: true` + `TurnEnd` on the turn ending with a tool.
        let settled = read_page(
            &path,
            &PageRequest {
                after: Some(updated.after.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(settled.entries.is_empty());
        assert_eq!(settled.resent, Some(Vec::new()));

        let fresh_done = read_page(&path, &PageRequest::default()).unwrap();
        assert!(fresh_done.entries.iter().any(|e| matches!(
            e,
            TranscriptEntry::Reply { id, is_final: true, .. } if id == "step-p8:reply"
        )));
        assert!(fresh_done.entries.iter().any(|e| matches!(
            e,
            TranscriptEntry::TurnEnd { id, status: TranscriptTurnStatus::Done, .. }
                if id == "step-p8:end"
        )));

        // Both before and after is invalid_request.
        let err = read_page(
            &path,
            &PageRequest {
                before: newest.before,
                after: Some(newest.after),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), "invalid_request");

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn extracts_conversation_db_from_open_files_and_argv() {
        let files = vec![
            PathBuf::from("/root/.gemini/antigravity-cli/conversation_summaries.db"),
            PathBuf::from("/root/.gemini/antigravity-cli/conversations/abc-123.db-wal"),
            PathBuf::from("/root/.gemini/antigravity-cli/conversations/abc-123.db-shm"),
            PathBuf::from("/root/.gemini/antigravity-cli/conversations/abc-123.db"),
            PathBuf::from("/root/.gemini/antigravity-cli/presence/abc-123.lock"),
        ];
        assert_eq!(
            extract_db_from_open_files(&files, None),
            Some(PathBuf::from(
                "/root/.gemini/antigravity-cli/conversations/abc-123.db"
            ))
        );

        // Confirmed live open DB + presence lock beats a stale preferred_id
        // (e.g. after an in-process conversation switch before the next report).
        assert_eq!(
            extract_db_from_open_files(&files, Some("other-conv")),
            Some(PathBuf::from(
                "/root/.gemini/antigravity-cli/conversations/abc-123.db"
            ))
        );

        // A live presence lock also beats an unlocked open DB even when
        // preferred_id matches the unlocked DB (e.g. old DB fd not yet closed).
        let stale_unlocked = vec![
            PathBuf::from("/root/.gemini/antigravity-cli/conversations/stale-old.db"),
            PathBuf::from("/root/.gemini/antigravity-cli/presence/live-new.lock"),
        ];
        assert_eq!(
            extract_db_from_open_files(&stale_unlocked, Some("stale-old")),
            Some(PathBuf::from(
                "/root/.gemini/antigravity-cli/conversations/live-new.db"
            ))
        );

        // When preferred_id matches a presence lock even without its .db open,
        // return that preferred conversation's DB path.
        let mixed = vec![
            PathBuf::from("/root/.gemini/antigravity-cli/conversations/other-b.db"),
            PathBuf::from("/root/.gemini/antigravity-cli/presence/wanted-a.lock"),
        ];
        assert_eq!(
            extract_db_from_open_files(&mixed, Some("wanted-a")),
            Some(PathBuf::from(
                "/root/.gemini/antigravity-cli/conversations/wanted-a.db"
            ))
        );

        // Falls back to presence lock if only lock is open and no preferred id.
        let lock_only = vec![PathBuf::from(
            "/home/u/.gemini/antigravity-cli/presence/def-456.lock",
        )];
        assert_eq!(
            extract_db_from_open_files(&lock_only, None),
            Some(PathBuf::from(
                "/home/u/.gemini/antigravity-cli/conversations/def-456.db"
            ))
        );

        // While a subagent works, agy keeps the subagent's `.db` open without
        // a lock and may close the root's; the root's presence lock wins.
        let subagent_open = vec![
            PathBuf::from("/root/.gemini/antigravity-cli/conversations/sub-1.db"),
            PathBuf::from("/root/.gemini/antigravity-cli/conversations/sub-2.db"),
            PathBuf::from("/root/.gemini/antigravity-cli/presence/root-1.lock"),
        ];
        assert_eq!(
            extract_db_from_open_files(&subagent_open, None),
            Some(PathBuf::from(
                "/root/.gemini/antigravity-cli/conversations/root-1.db"
            ))
        );

        // Reported brain/ transcript path resolves sibling conversations/<id>.db.
        assert_eq!(
            conversation_db_from_brain_path(
                Path::new("/custom/app-data/brain/conv-42/.system_generated/logs/transcript.jsonl"),
                None,
            ),
            Some(PathBuf::from("/custom/app-data/conversations/conv-42.db"))
        );
        assert_eq!(
            conversation_db_from_brain_path(
                Path::new("/custom/app-data/brain/conv-42/transcript.jsonl"),
                Some("conv-99"),
            ),
            Some(PathBuf::from("/custom/app-data/conversations/conv-99.db"))
        );

        assert_eq!(
            conversation_id_from_argv(&[
                "agy".into(),
                "--dangerously-skip-permissions".into(),
                "--conversation=080fb2b3-f965-484b-8c38-a6d66bd35979".into(),
            ]),
            Some("080fb2b3-f965-484b-8c38-a6d66bd35979".into())
        );
        assert_eq!(
            conversation_id_from_argv(&["agy".into(), "-r".into(), "conv-99".into()]),
            Some("conv-99".into())
        );
        assert_eq!(
            conversation_id_from_argv(&["agy".into(), "--conversation".into(), "../escape".into()]),
            None
        );
    }

    #[test]
    fn plan_updates_emit_one_entry_per_turn_and_resend_on_after() {
        let make_plan_step = |idx: u32, id: &str, ts: u64, status: &str| DecodedStep {
            idx,
            status: STATUS_DONE,
            step_id: id.into(),
            created_ms: ts,
            completed_ms: Some(ts),
            payload: StepPayload::Tool {
                call_id: format!("c{idx}"),
                tool: "update_steps".into(),
                args_json: Some(serde_json::json!({
                    "steps": [
                        { "title": "Build", "status": status },
                        { "title": "Test", "status": "pending" }
                    ]
                })),
                kv_args: Vec::new(),
                ui_verb: None,
                error_message: None,
                ask_answer: None,
                spawned_subagent_id: None,
            },
        };
        let mut steps = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1000,
                completed_ms: Some(1000),
                payload: StepPayload::User {
                    text: "Ship it".into(),
                },
            },
            make_plan_step(1, "p1", 1100, "in_progress"),
            DecodedStep {
                idx: 2,
                status: STATUS_DONE,
                step_id: "g2".into(),
                created_ms: 1150,
                completed_ms: Some(1150),
                payload: StepPayload::Tool {
                    call_id: "c2".into(),
                    tool: "run_command".into(),
                    args_json: None,
                    kv_args: Vec::new(),
                    ui_verb: Some("Ran build".into()),
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: None,
                },
            },
            make_plan_step(3, "p3", 1200, "done"),
        ];

        // Full read: only ONE `{turn_id}:plan` entry, holding the newest items.
        let page = page_steps("sess-plan", &steps, &PageRequest::default(), 20).unwrap();
        let plans: Vec<_> = page
            .entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::Plan { id, items, .. } => Some((id.as_str(), items)),
                _ => None,
            })
            .collect();
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].0, "u0:plan");
        assert_eq!(plans[0].1[0].status, TranscriptTaskStatus::Completed);

        // A page sliced after the plan owner (idx 1) covers idx 2..=3 without
        // repeating `u0:plan` for the second `update_steps` at idx 3.
        let sliced = page_steps(
            "sess-plan",
            &steps,
            &PageRequest {
                max_bytes: Some(1),
                ..Default::default()
            },
            20,
        )
        .unwrap();
        assert_eq!(sliced.entries.len(), 1);
        assert!(matches!(
            &sliced.entries[0],
            TranscriptEntry::Step { id, .. } if id == "g2:c2"
        ));

        // Appending a 3rd update_steps re-sends `u0:plan` on an `after` poll.
        steps.push(DecodedStep {
            idx: 4,
            status: STATUS_DONE,
            step_id: "p4".into(),
            created_ms: 1300,
            completed_ms: Some(1300),
            payload: StepPayload::Tool {
                call_id: "c4".into(),
                tool: "update_steps".into(),
                args_json: Some(serde_json::json!({
                    "steps": [
                        { "title": "Build", "status": "done" },
                        { "title": "Test", "status": "done" }
                    ]
                })),
                kv_args: Vec::new(),
                ui_verb: None,
                error_message: None,
                ask_answer: None,
                spawned_subagent_id: None,
            },
        });
        let after = page_steps(
            "sess-plan",
            &steps,
            &PageRequest {
                after: Some(page.after),
                ..Default::default()
            },
            20,
        )
        .unwrap();
        assert_eq!(after.resent, Some(vec!["u0:plan".to_owned()]));
        assert_eq!(after.entries.len(), 1);
        match &after.entries[0] {
            TranscriptEntry::Plan { id, items, .. } => {
                assert_eq!(id, "u0:plan");
                assert_eq!(items[1].status, TranscriptTaskStatus::Completed);
            }
            other => panic!("expected resent Plan, got {other:?}"),
        }
    }

    #[test]
    fn cursor_round_trips_delimiters_and_reply_flips_on_late_tool() {
        let weird_sess = "sess\nwith spaces";
        let weird_id = "step\nwith spaces";
        let cur = AgyCursor::After {
            seen_next_idx: 2,
            tip: Some((1, weird_id.into())),
            running: vec![1],
            running_emitted: vec!["p1:thinking".into()],
            origins: Some(7),
            floor: Some(0),
            held: Some("2+ ".into()),
            tip_reply: Some((1, true, Some(1))),
        };
        let encoded = cur.encode(weird_sess);
        assert_eq!(AgyCursor::decode(&encoded, weird_sess).unwrap(), cur);

        // Planner with `has_tool_calls: true` must not emit premature TurnEnd
        // before its tool lands; once the tool arrives DONE, the after page
        // order must be [Reply(final: true), Step(Ok), TurnEnd] (TurnEnd AFTER Step).
        let mut steps = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1000,
                completed_ms: Some(1000),
                payload: StepPayload::User { text: "Run".into() },
            },
            DecodedStep {
                idx: 1,
                status: STATUS_DONE,
                step_id: "p1".into(),
                created_ms: 1100,
                completed_ms: Some(1100),
                payload: StepPayload::Planner {
                    thinking: String::new(),
                    reply: "Running now".into(),
                    has_tool_calls: true,
                },
            },
        ];
        let p1 = page_steps("s1", &steps, &PageRequest::default(), 20).unwrap();
        assert!(p1.entries.iter().any(|e| matches!(
            e,
            TranscriptEntry::Reply { id, is_final: false, .. } if id == "p1:reply"
        )));
        assert!(!p1
            .entries
            .iter()
            .any(|e| matches!(e, TranscriptEntry::TurnEnd { .. })));

        // Tool lands DONE -> reply settles (resent `final: true`), Step lands,
        // and TurnEnd is emitted ONCE strictly AFTER Step.
        steps.push(DecodedStep {
            idx: 2,
            status: STATUS_DONE,
            step_id: "g2".into(),
            created_ms: 1200,
            completed_ms: Some(1250),
            payload: StepPayload::Tool {
                call_id: "c2".into(),
                tool: "run_command".into(),
                args_json: None,
                kv_args: Vec::new(),
                ui_verb: Some("Ran check".into()),
                error_message: None,
                ask_answer: None,
                spawned_subagent_id: None,
            },
        });
        let p2 = page_steps(
            "s1",
            &steps,
            &PageRequest {
                after: Some(p1.after),
                ..Default::default()
            },
            20,
        )
        .unwrap();
        assert_eq!(p2.resent, Some(vec!["p1:reply".to_owned()]));
        let kinds: Vec<&str> = p2.entries.iter().map(|e| e.id()).collect();
        assert_eq!(kinds, ["p1:reply", "g2:c2", "p1:end"]);
        assert!(matches!(
            &p2.entries[0],
            TranscriptEntry::Reply { is_final: true, .. }
        ));
        assert!(matches!(
            &p2.entries[2],
            TranscriptEntry::TurnEnd {
                status: TranscriptTurnStatus::Done,
                ..
            }
        ));

        // Fresh read also puts TurnEnd strictly AFTER the trailing tool step.
        let fresh = page_steps("s1", &steps, &PageRequest::default(), 20).unwrap();
        let fresh_ids: Vec<&str> = fresh.entries.iter().map(|e| e.id()).collect();
        assert_eq!(fresh_ids, ["u0", "p1:reply", "g2:c2", "p1:end"]);

        // Fixture shape: reply with NO field 7 (`has_tool_calls: false`) read
        // BEFORE a later tool is inserted closes the turn with TurnEnd; if a
        // late tool is then inserted (RUNNING or DONE), the after poll expires
        // the cursor so the client reloads without a stale TurnEnd in front of
        // the tool. A normal new user turn does NOT expire the cursor.
        let base_steps = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1000,
                completed_ms: Some(1000),
                payload: StepPayload::User { text: "Go".into() },
            },
            DecodedStep {
                idx: 1,
                status: STATUS_DONE,
                step_id: "p1".into(),
                created_ms: 1100,
                completed_ms: Some(1100),
                payload: StepPayload::Planner {
                    thinking: String::new(),
                    reply: "Summary".into(),
                    has_tool_calls: false,
                },
            },
        ];
        let closed = page_steps("s2", &base_steps, &PageRequest::default(), 20).unwrap();
        let closed_ids: Vec<&str> = closed.entries.iter().map(|e| e.id()).collect();
        assert_eq!(closed_ids, ["u0", "p1:reply", "p1:end"]);

        // Normal next turn (new User step) continues cleanly without expiring.
        let mut next_turn = base_steps.clone();
        next_turn.push(DecodedStep {
            idx: 2,
            status: STATUS_DONE,
            step_id: "u2".into(),
            created_ms: 2000,
            completed_ms: Some(2000),
            payload: StepPayload::User {
                text: "Next".into(),
            },
        });
        let cont = page_steps(
            "s2",
            &next_turn,
            &PageRequest {
                after: Some(closed.after.clone()),
                ..Default::default()
            },
            20,
        )
        .unwrap();
        assert_eq!(cont.entries.len(), 1);
        assert_eq!(cont.entries[0].id(), "u2");

        // Late RUNNING or DONE tool in the same turn expires the closed cursor,
        // and the fresh reload places TurnEnd only when settled and after Step.
        for tool_status in [STATUS_RUNNING, STATUS_DONE] {
            let mut late = base_steps.clone();
            late.push(DecodedStep {
                idx: 2,
                status: tool_status,
                step_id: "g2".into(),
                created_ms: 1200,
                completed_ms: (tool_status == STATUS_DONE).then_some(1250),
                payload: StepPayload::Tool {
                    call_id: "c2".into(),
                    tool: "run_command".into(),
                    args_json: None,
                    kv_args: Vec::new(),
                    ui_verb: Some("Late tool".into()),
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: None,
                },
            });
            let err = page_steps(
                "s2",
                &late,
                &PageRequest {
                    after: Some(closed.after.clone()),
                    ..Default::default()
                },
                20,
            )
            .unwrap_err();
            assert_eq!(err.code(), "cursor_expired");

            let reloaded = page_steps("s2", &late, &PageRequest::default(), 20).unwrap();
            let ids: Vec<&str> = reloaded.entries.iter().map(|e| e.id()).collect();
            if tool_status == STATUS_RUNNING {
                assert_eq!(ids, ["u0", "p1:reply", "g2:c2"]);
                assert!(matches!(
                    &reloaded.entries[1],
                    TranscriptEntry::Reply {
                        is_final: false,
                        ..
                    }
                ));
            } else {
                assert_eq!(ids, ["u0", "p1:reply", "g2:c2", "p1:end"]);
                assert!(matches!(
                    &reloaded.entries[1],
                    TranscriptEntry::Reply { is_final: true, .. }
                ));
            }
        }
    }

    #[test]
    fn inplace_settlement_with_next_user_turn_places_turn_end_before_next_user() {
        // Turn 1 starts with a reply + RUNNING tool; on the next `after` poll,
        // the tool settles RUNNING -> DONE in place AND Turn 2 (User + Reply)
        // lands in the same poll. Turn 1's TurnEnd must appear BEFORE Turn 2's
        // User entry (and not in `resent`).
        let mut steps = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1000,
                completed_ms: Some(1000),
                payload: StepPayload::User {
                    text: "Turn 1".into(),
                },
            },
            DecodedStep {
                idx: 1,
                status: STATUS_DONE,
                step_id: "p1".into(),
                created_ms: 1100,
                completed_ms: Some(1100),
                payload: StepPayload::Planner {
                    thinking: String::new(),
                    reply: "Running command".into(),
                    has_tool_calls: true,
                },
            },
            DecodedStep {
                idx: 2,
                status: STATUS_RUNNING,
                step_id: "g2".into(),
                created_ms: 1200,
                completed_ms: None,
                payload: StepPayload::Tool {
                    call_id: "c2".into(),
                    tool: "run_command".into(),
                    args_json: None,
                    kv_args: Vec::new(),
                    ui_verb: Some("Check".into()),
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: None,
                },
            },
        ];
        let p1 = page_steps("s-order", &steps, &PageRequest::default(), 20).unwrap();
        assert_eq!(
            p1.entries.iter().map(|e| e.id()).collect::<Vec<_>>(),
            ["u0", "p1:reply", "g2:c2"]
        );

        // Settle g2 in place AND append Turn 2 (u3 + p4) in the same poll.
        steps[2].status = STATUS_DONE;
        steps[2].completed_ms = Some(1300);
        steps.push(DecodedStep {
            idx: 3,
            status: STATUS_DONE,
            step_id: "u3".into(),
            created_ms: 2000,
            completed_ms: Some(2000),
            payload: StepPayload::User {
                text: "Turn 2".into(),
            },
        });
        steps.push(DecodedStep {
            idx: 4,
            status: STATUS_DONE,
            step_id: "p4".into(),
            created_ms: 2100,
            completed_ms: Some(2100),
            payload: StepPayload::Planner {
                thinking: String::new(),
                reply: "Done with turn 2".into(),
                has_tool_calls: false,
            },
        });

        let p2 = page_steps(
            "s-order",
            &steps,
            &PageRequest {
                after: Some(p1.after),
                ..Default::default()
            },
            20,
        )
        .unwrap();
        assert_eq!(
            p2.resent,
            Some(vec!["g2:c2".to_owned(), "p1:reply".to_owned()])
        );
        assert_eq!(
            p2.entries.iter().map(|e| e.id()).collect::<Vec<_>>(),
            ["g2:c2", "p1:reply", "p1:end", "u3", "p4:reply", "p4:end"]
        );
    }

    pub(super) fn pb_len_delim(field_num: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut tag = ((field_num as u64) << 3) | 2;
        loop {
            let mut b = (tag & 0x7f) as u8;
            tag >>= 7;
            if tag != 0 {
                b |= 0x80;
            }
            out.push(b);
            if tag == 0 {
                break;
            }
        }
        let mut len = payload.len() as u64;
        loop {
            let mut b = (len & 0x7f) as u8;
            len >>= 7;
            if len != 0 {
                b |= 0x80;
            }
            out.push(b);
            if len == 0 {
                break;
            }
        }
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn gen_metadata_model_prefers_newest_row_handles_utf8_and_omits_unlinked_log() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-agy-model-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let conv_dir = dir.join("conversations");
        std::fs::create_dir_all(&conv_dir).unwrap();
        let missing_db = conv_dir.join("new-conv.db");
        std::fs::write(
            dir.join("cli.log"),
            "I1127 12:34:02 model_config_manager.go:375] Propagating selected model override to backend: label=\"Gemini 4 Neon (High)\"\n",
        )
        .unwrap();

        // Empty conversation does NOT attribute unrelated app-wide cli.log overrides.
        let empty = read_page(&missing_db, &PageRequest::default()).unwrap();
        assert_eq!(empty.model, None);

        // Conversation with older field 1.19 + newer field 3.28 prefers the newer row (recency).
        let slug_db = conv_dir.join("slug-conv.db");
        let conn = Connection::open(&slug_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER NOT NULL DEFAULT 0, status INTEGER NOT NULL DEFAULT 0, metadata BLOB, error_details BLOB, step_payload BLOB, step_format INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
        )
        .unwrap();
        let f1_old = pb_len_delim(19, b"gemini-old");
        conn.execute(
            "INSERT INTO gen_metadata (idx, data) VALUES (0, ?1)",
            [&pb_len_delim(1, &f1_old)],
        )
        .unwrap();
        let f3_new = pb_len_delim(28, b"gemini-4-neon-medium");
        conn.execute(
            "INSERT INTO gen_metadata (idx, data) VALUES (1, ?1)",
            [&pb_len_delim(3, &f3_new)],
        )
        .unwrap();
        drop(conn);
        let slug_page = read_page(&slug_db, &PageRequest::default()).unwrap();
        assert_eq!(
            slug_page.model,
            Some(TranscriptModel {
                provider: "antigravity".into(),
                id: "gemini-4-neon".into(),
                harness: Some("agy".into()),
                thinking_level: Some("medium".into()),
                thinking_auto: false,
            })
        );

        // Non-ASCII UTF-8 slug never panics during suffix parsing.
        assert_eq!(
            parse_agy_model_slug("é1234567"),
            Some(("é1234567".into(), None))
        );
        assert_eq!(
            parse_agy_model_slug("café-model-HIGH"),
            Some(("café-model".into(), Some("high".into())))
        );

        // Newer gen_metadata row with field 1.21 display label wins within that row.
        let conn = Connection::open(&slug_db).unwrap();
        let mut f1 = pb_len_delim(19, b"gemini-4-neon");
        f1.extend(pb_len_delim(21, b"Gemini 4 Neon (Low)"));
        conn.execute(
            "INSERT INTO gen_metadata (idx, data) VALUES (2, ?1)",
            [&pb_len_delim(1, &f1)],
        )
        .unwrap();
        drop(conn);
        let label_page = read_page(&slug_db, &PageRequest::default()).unwrap();
        assert_eq!(
            label_page.model,
            Some(TranscriptModel {
                provider: "antigravity".into(),
                id: "Gemini 4 Neon".into(),
                harness: Some("agy".into()),
                thinking_level: Some("low".into()),
                thinking_auto: false,
            })
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn current_working_tracks_background_running_command_after_reply_and_across_turns() {
        let mut steps = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1000,
                completed_ms: Some(1000),
                payload: StepPayload::User {
                    text: "Run tests".into(),
                },
            },
            DecodedStep {
                idx: 1,
                status: STATUS_RUNNING,
                step_id: "g1".into(),
                created_ms: 1100,
                completed_ms: None,
                payload: StepPayload::Tool {
                    call_id: "c1".into(),
                    tool: "run_command".into(),
                    args_json: Some(serde_json::json!({"CommandLine": "cargo test --secret-flag"})),
                    kv_args: Vec::new(),
                    ui_verb: None,
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: None,
                },
            },
            DecodedStep {
                idx: 2,
                status: STATUS_DONE,
                step_id: "p2".into(),
                created_ms: 1200,
                completed_ms: Some(1200),
                payload: StepPayload::Planner {
                    thinking: String::new(),
                    reply: "Started tests in background.".into(),
                    has_tool_calls: false,
                },
            },
        ];

        // Even after a non-tool planner reply, the backgrounded run_command is still working,
        // and raw CommandLine args stay out of shared intent (kept in owner-only detail).
        let working = current_working(&CachedDecodedStep::wrap_steps(&steps))
            .expect("background run_command still working");
        assert_eq!(working.tool, "run_command");
        assert_eq!(working.intent, "Run command");

        // A later turn with only a waiting `schedule` timer still surfaces the earlier running command.
        steps.push(DecodedStep {
            idx: 3,
            status: STATUS_DONE,
            step_id: "u3".into(),
            created_ms: 2000,
            completed_ms: Some(2000),
            payload: StepPayload::User {
                text: "Any updates?".into(),
            },
        });
        steps.push(DecodedStep {
            idx: 4,
            status: STATUS_RUNNING,
            step_id: "g4".into(),
            created_ms: 2100,
            completed_ms: None,
            payload: StepPayload::Tool {
                call_id: "c4".into(),
                tool: "schedule".into(),
                args_json: Some(serde_json::json!({"DurationSeconds": 60})),
                kv_args: Vec::new(),
                ui_verb: None,
                error_message: None,
                ask_answer: None,
                spawned_subagent_id: None,
            },
        });
        let still = current_working(&CachedDecodedStep::wrap_steps(&steps))
            .expect("earlier background command still working");
        assert_eq!(still.tool, "run_command");
        assert_eq!(still.intent, "Run command");

        // Once the command settles, the waiting schedule timer alone is not reported as working.
        steps[1].status = STATUS_DONE;
        assert!(current_working(&CachedDecodedStep::wrap_steps(&steps)).is_none());
    }

    #[test]
    fn pending_tool_step_keeps_turn_open_until_settled_and_keeps_raw_command_in_detail_only() {
        let mut steps = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1000,
                completed_ms: Some(1000),
                payload: StepPayload::User {
                    text: "Check".into(),
                },
            },
            DecodedStep {
                idx: 1,
                status: STATUS_DONE,
                step_id: "p1".into(),
                created_ms: 1050,
                completed_ms: Some(1050),
                payload: StepPayload::Planner {
                    thinking: String::new(),
                    reply: "Checking status.".into(),
                    has_tool_calls: true,
                },
            },
            DecodedStep {
                idx: 2,
                status: STATUS_PENDING,
                step_id: "g2".into(),
                created_ms: 1100,
                completed_ms: None,
                payload: StepPayload::Tool {
                    call_id: "c2".into(),
                    tool: "run_command".into(),
                    args_json: Some(
                        serde_json::json!({"CommandLine": "git status --private-token"}),
                    ),
                    kv_args: Vec::new(),
                    ui_verb: None,
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: None,
                },
            },
        ];
        let p1 = page_steps("s-pending", &steps, &PageRequest::default(), 20).unwrap();
        let working = p1.working.expect("pending tool reports working");
        assert_eq!(working.intent, "Run command");
        assert!(!working.intent.contains("--private-token"));
        assert!(
            p1.entries
                .iter()
                .all(|e| !matches!(e, TranscriptEntry::TurnEnd { .. })),
            "pending tool must keep turn open"
        );
        assert!(matches!(
            p1.entries.iter().find(|e| e.id() == "p1:reply"),
            Some(TranscriptEntry::Reply {
                is_final: false,
                ..
            })
        ));
        assert!(matches!(
            p1.entries.last(),
            Some(TranscriptEntry::Step {
                status: TranscriptStepStatus::Running,
                intent,
                detail: Some(detail),
                ..
            }) if intent == "Run command" && detail.contains("--private-token")
        ));

        // Transitioning pending -> running must NOT expire the after cursor.
        steps[2].status = STATUS_RUNNING;
        let p2 = page_steps(
            "s-pending",
            &steps,
            &PageRequest {
                after: Some(p1.after),
                ..Default::default()
            },
            20,
        )
        .unwrap();
        assert!(p2.working.is_some());
    }

    #[test]
    fn earlier_turn_pending_command_settling_after_next_turn_expires_cursor() {
        let mut steps = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1000,
                completed_ms: Some(1000),
                payload: StepPayload::User {
                    text: "Turn A".into(),
                },
            },
            DecodedStep {
                idx: 1,
                status: STATUS_DONE,
                step_id: "p1".into(),
                created_ms: 1050,
                completed_ms: Some(1050),
                payload: StepPayload::Planner {
                    thinking: String::new(),
                    reply: "Running command in turn A.".into(),
                    has_tool_calls: true,
                },
            },
            DecodedStep {
                idx: 2,
                status: STATUS_PENDING,
                step_id: "g2".into(),
                created_ms: 1100,
                completed_ms: None,
                payload: StepPayload::Tool {
                    call_id: "c2".into(),
                    tool: "run_command".into(),
                    args_json: Some(serde_json::json!({"CommandLine": "sleep 1"})),
                    kv_args: Vec::new(),
                    ui_verb: None,
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: None,
                },
            },
        ];
        // Poll 1: turn A has reply (not final) + pending command.
        let p1 = page_steps("s-multi", &steps, &PageRequest::default(), 20).unwrap();
        assert!(matches!(
            p1.entries.iter().find(|e| e.id() == "p1:reply"),
            Some(TranscriptEntry::Reply {
                is_final: false,
                ..
            })
        ));

        // Turn B starts while turn A's command is still pending.
        steps.push(DecodedStep {
            idx: 3,
            status: STATUS_DONE,
            step_id: "u3".into(),
            created_ms: 2000,
            completed_ms: Some(2000),
            payload: StepPayload::User {
                text: "Turn B".into(),
            },
        });
        steps.push(DecodedStep {
            idx: 4,
            status: STATUS_DONE,
            step_id: "p4".into(),
            created_ms: 2050,
            completed_ms: Some(2050),
            payload: StepPayload::Planner {
                thinking: String::new(),
                reply: "Done with turn B.".into(),
                has_tool_calls: false,
            },
        });
        // Poll 2: cursor advances past turn B while turn A's command is still tracked as running.
        let p2 = page_steps(
            "s-multi",
            &steps,
            &PageRequest {
                after: Some(p1.after),
                ..Default::default()
            },
            20,
        )
        .unwrap();

        // Turn A's command now finishes -> reply p1:reply becomes final and needs p1:end
        // BEFORE turn B, so incremental replay must expire the cursor rather than leave
        // p1:reply permanently non-final.
        steps[2].status = STATUS_DONE;
        steps[2].completed_ms = Some(2100);
        let err = page_steps(
            "s-multi",
            &steps,
            &PageRequest {
                after: Some(p2.after),
                ..Default::default()
            },
            20,
        )
        .unwrap_err();
        assert!(matches!(err, TranscriptError::CursorExpired));

        // Fresh read after CursorExpired includes p1:reply (final=true) and p1:end in order.
        let fresh = page_steps("s-multi", &steps, &PageRequest::default(), 20).unwrap();
        assert!(matches!(
            fresh.entries.iter().find(|e| e.id() == "p1:reply"),
            Some(TranscriptEntry::Reply { is_final: true, .. })
        ));
        let p1_end_idx = fresh
            .entries
            .iter()
            .position(|e| e.id() == "p1:end")
            .expect("p1:end present on fresh reload");
        let u3_idx = fresh
            .entries
            .iter()
            .position(|e| matches!(e, TranscriptEntry::User { text, .. } if text == "Turn B"))
            .expect("Turn B present");
        assert!(p1_end_idx < u3_idx, "p1:end must precede Turn B");
    }

    #[test]
    fn earlier_turn_pre_reply_background_command_resends_without_expiring_cursor() {
        // Turn A starts a background command BEFORE its already-final planner reply.
        let mut steps = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1000,
                completed_ms: Some(1000),
                payload: StepPayload::User {
                    text: "Start background build".into(),
                },
            },
            DecodedStep {
                idx: 1,
                status: STATUS_RUNNING,
                step_id: "g1".into(),
                created_ms: 1050,
                completed_ms: None,
                payload: StepPayload::Tool {
                    call_id: "c1".into(),
                    tool: "run_command".into(),
                    args_json: Some(serde_json::json!({"CommandLine": "cargo build"})),
                    kv_args: Vec::new(),
                    ui_verb: None,
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: None,
                },
            },
            DecodedStep {
                idx: 2,
                status: STATUS_DONE,
                step_id: "p2".into(),
                created_ms: 1100,
                completed_ms: Some(1100),
                payload: StepPayload::Planner {
                    thinking: String::new(),
                    reply: "Build running in background.".into(),
                    has_tool_calls: false,
                },
            },
        ];

        // Poll 1: Turn A already closed with p2:end even though g1 is still running.
        let p1 = page_steps("s-prereply", &steps, &PageRequest::default(), 20).unwrap();
        assert_eq!(
            p1.entries.iter().map(|e| e.id()).collect::<Vec<_>>(),
            ["u0", "g1:c1", "p2:reply", "p2:end"]
        );

        // Turn B lands while g1 is still running.
        steps.push(DecodedStep {
            idx: 3,
            status: STATUS_DONE,
            step_id: "u3".into(),
            created_ms: 2000,
            completed_ms: Some(2000),
            payload: StepPayload::User {
                text: "Next question".into(),
            },
        });
        steps.push(DecodedStep {
            idx: 4,
            status: STATUS_DONE,
            step_id: "p4".into(),
            created_ms: 2050,
            completed_ms: Some(2050),
            payload: StepPayload::Planner {
                thinking: String::new(),
                reply: "Answered.".into(),
                has_tool_calls: false,
            },
        });
        let p2 = page_steps(
            "s-prereply",
            &steps,
            &PageRequest {
                after: Some(p1.after),
                ..Default::default()
            },
            20,
        )
        .unwrap();

        // Turn A's pre-reply background command finishes while Turn C appends:
        // cursor must NOT expire; g1:c1 resends as Ok and Turn C appends cleanly.
        steps[1].status = STATUS_DONE;
        steps[1].completed_ms = Some(2500);
        steps.push(DecodedStep {
            idx: 5,
            status: STATUS_DONE,
            step_id: "u5".into(),
            created_ms: 3000,
            completed_ms: Some(3000),
            payload: StepPayload::User {
                text: "Turn C".into(),
            },
        });
        let p3 = page_steps(
            "s-prereply",
            &steps,
            &PageRequest {
                after: Some(p2.after),
                ..Default::default()
            },
            20,
        )
        .unwrap();
        assert_eq!(p3.resent, Some(vec!["g1:c1".to_owned()]));
        assert_eq!(
            p3.entries.iter().map(|e| e.id()).collect::<Vec<_>>(),
            ["g1:c1", "u5"]
        );
        assert!(matches!(
            &p3.entries[0],
            TranscriptEntry::Step {
                status: TranscriptStepStatus::Ok,
                ..
            }
        ));
    }

    #[test]
    fn generating_planner_delivers_reply_not_in_resent_and_reports_thinking_working() {
        let mut steps = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1000,
                completed_ms: Some(1000),
                payload: StepPayload::User {
                    text: "Explain the bug".into(),
                },
            },
            DecodedStep {
                idx: 1,
                status: STATUS_GENERATING,
                step_id: "p1".into(),
                created_ms: 1100,
                completed_ms: None,
                payload: StepPayload::Planner {
                    thinking: "Inspecting live transcript...".into(),
                    reply: String::new(),
                    has_tool_calls: false,
                },
            },
        ];

        // Poll 1 while planner is still STATUS_GENERATING (8): only `:thinking`
        // exists yet, no `:reply` or `:end`, and `working` reports "Thinking".
        let p1 = page_steps("s-gen", &steps, &PageRequest::default(), 20).unwrap();
        assert_eq!(
            p1.entries.iter().map(|e| e.id()).collect::<Vec<_>>(),
            ["u0", "p1:thinking"]
        );
        let working = p1
            .working
            .expect("generating planner should report working");
        assert_eq!(working.intent, "Thinking");

        // Poll 2 after planner finishes (STATUS_DONE = 3) with full reply text:
        // `:thinking` was emitted on poll 1 so it is in `resent`, while brand-new
        // `:reply` MUST NOT be in `resent` (clients drop unheld resent entries),
        // and `:end` closes the turn.
        steps[1].status = STATUS_DONE;
        steps[1].completed_ms = Some(1500);
        steps[1].payload = StepPayload::Planner {
            thinking: "Inspecting live transcript...".into(),
            reply: "Full answer rendered cleanly.".into(),
            has_tool_calls: false,
        };
        let p2 = page_steps(
            "s-gen",
            &steps,
            &PageRequest {
                after: Some(p1.after.clone()),
                ..Default::default()
            },
            20,
        )
        .unwrap();
        assert!(p2.working.is_none());
        assert_eq!(p2.resent, Some(vec!["p1:thinking".to_owned()]));
        assert_eq!(
            p2.entries.iter().map(|e| e.id()).collect::<Vec<_>>(),
            ["p1:thinking", "p1:reply", "p1:end"]
        );
        assert!(matches!(
            &p2.entries[1],
            TranscriptEntry::Reply {
                text,
                is_final: true,
                ..
            } if text == "Full answer rendered cleanly."
        ));

        // Out-of-order case: if a later step (`g2`) was already delivered on
        // poll 1 while `p1` was still generating without a `:reply`, finishing
        // `p1` with a brand-new `:reply` before `g2` must expire the cursor so
        // the client reloads in proper order rather than appending `:reply`
        // after `g2`.
        let mut ooo_steps = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1000,
                completed_ms: Some(1000),
                payload: StepPayload::User {
                    text: "Check".into(),
                },
            },
            DecodedStep {
                idx: 1,
                status: STATUS_GENERATING,
                step_id: "p1".into(),
                created_ms: 1100,
                completed_ms: None,
                payload: StepPayload::Planner {
                    thinking: "Planning...".into(),
                    reply: String::new(),
                    has_tool_calls: true,
                },
            },
            DecodedStep {
                idx: 2,
                status: STATUS_RUNNING,
                step_id: "g2".into(),
                created_ms: 1150,
                completed_ms: None,
                payload: StepPayload::Tool {
                    call_id: "c2".into(),
                    tool: "run_command".into(),
                    args_json: None,
                    kv_args: Vec::new(),
                    ui_verb: Some("Check".into()),
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: None,
                },
            },
        ];
        let ooo1 = page_steps("s-gen-ooo", &ooo_steps, &PageRequest::default(), 20).unwrap();
        ooo_steps[1].status = STATUS_DONE;
        ooo_steps[1].payload = StepPayload::Planner {
            thinking: "Planning...".into(),
            reply: "Late reply text".into(),
            has_tool_calls: true,
        };
        let err = page_steps(
            "s-gen-ooo",
            &ooo_steps,
            &PageRequest {
                after: Some(ooo1.after),
                ..Default::default()
            },
            20,
        )
        .unwrap_err();
        assert_eq!(err.code(), "cursor_expired");
    }

    #[test]
    fn ask_question_renders_ask_entry_and_pending_ask_with_multi_select() {
        let mut steps = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1000,
                completed_ms: Some(1000),
                payload: StepPayload::User {
                    text: "Ask me".into(),
                },
            },
            DecodedStep {
                idx: 1,
                status: STATUS_RUNNING,
                step_id: "g1".into(),
                created_ms: 1100,
                completed_ms: None,
                payload: StepPayload::Tool {
                    call_id: "c1".into(),
                    tool: "ask_question".into(),
                    args_json: Some(serde_json::json!({
                        "questions": [
                            {
                                "question": "Which targets should ship?",
                                "is_multi_select": true,
                                "options": ["Desktop", "iOS", "Web"]
                            }
                        ]
                    })),
                    kv_args: Vec::new(),
                    ui_verb: None,
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: None,
                },
            },
        ];

        // Running ask_question renders as TranscriptEntry::Ask + Page.pending_ask
        // with a synthesized AskForm (`form_answerable` + `dismissable`) and
        // suppresses the "Thinking" working spinner.
        let p1 = page_steps("s-ask", &steps, &PageRequest::default(), 20).unwrap();
        assert!(p1.working.is_none());
        let pending = p1
            .pending_ask
            .expect("running ask_question sets pending_ask");
        assert_eq!(pending.id, "g1:c1");
        assert!(!pending.answerable);
        assert!(pending.form_answerable);
        assert!(pending.dismissable);
        let form = pending
            .form
            .as_ref()
            .expect("ask_question synthesizes structured AskForm");
        assert_eq!(form.fields.len(), 1);
        assert_eq!(form.fields[0].name, "q1");
        assert_eq!(
            form.fields[0].title.as_deref(),
            Some("Which targets should ship?")
        );
        assert!(form.fields[0].multi);
        assert!(form.fields[0].other);
        assert_eq!(pending.questions.len(), 1);
        assert_eq!(pending.questions[0].question, "Which targets should ship?");
        assert!(pending.questions[0].multi);
        assert_eq!(pending.questions[0].options, ["Desktop", "iOS", "Web"]);
        assert!(matches!(
            p1.entries.last(),
            Some(TranscriptEntry::Ask { id, questions, form: Some(f), .. })
                if id == "g1:c1" && questions.len() == 1 && questions[0].multi && f.fields.len() == 1
        ));

        // Once answered/completed (STATUS_DONE), pending_ask clears and the Ask
        // entry is resent on the incremental poll with structured form_answer
        // and compatibility answer lines.
        steps[1].status = STATUS_DONE;
        steps[1].completed_ms = Some(1400);
        if let StepPayload::Tool { ask_answer, .. } = &mut steps[1].payload {
            *ask_answer = parse_agy_ask_answers_numbered(
                "Created At: 2026-11-27T08:38:59+01:00\nCompleted At: 2026-11-27T08:39:46+01:00\nA1: Desktop, iOS\nA2: Line one\nLine two",
            );
        }
        let p2 = page_steps(
            "s-ask",
            &steps,
            &PageRequest {
                after: Some(p1.after),
                ..Default::default()
            },
            20,
        )
        .unwrap();
        assert!(p2.pending_ask.is_none());
        assert_eq!(p2.resent, Some(vec!["g1:c1".to_owned()]));
        assert!(matches!(
            p2.entries.first(),
            Some(TranscriptEntry::Ask {
                id,
                answer: Some(ans),
                form: Some(_),
                form_answer: Some(fa),
                form_status: Some(AskFormStatus::Answered),
                ..
            }) if id == "g1:c1"
                && fa.len() == 2
                && fa[0].name == "q1"
                && fa[0].question == "Which targets should ship?"
                && fa[0].answer == "Desktop, iOS"
                && fa[1].name == "q2"
                && fa[1].question == "Question 2"
                && fa[1].answer == "Line one\nLine two"
                && ans == &[
                    "Which targets should ship?: Desktop, iOS",
                    "Question 2: Line one\nLine two",
                ]
        ));

        // Decode real protobuf shape for ask_question (f5 metadata + f140 kv_args + f140.f2.f1 answer).
        let mut tc = pb_len_delim(1, b"call_ask_pb");
        tc.extend(pb_len_delim(2, b"ask_question"));
        let mut meta = pb_len_delim(4, &tc);
        meta.extend(pb_len_delim(35, b"step-ask-pb"));
        let mut kv = pb_len_delim(1, b"questions");
        kv.extend(pb_len_delim(
            2,
            br#"[{"question":"Ship now?","is_multi_select":false,"options":["Yes","No"]}]"#,
        ));
        let res = pb_len_delim(
            1,
            b"Created At: 2026-11-27T08:38:59+01:00\nCompleted At: 2026-11-27T08:39:46+01:00\nA1: Yes",
        );
        let mut f140 = pb_len_delim(1, &kv);
        f140.extend(pb_len_delim(2, &res));
        let mut payload = pb_len_delim(5, &meta);
        payload.extend(pb_len_delim(140, &f140));
        let decoded = decode_step_row(
            10,
            STEP_TYPE_GENERIC,
            STATUS_DONE,
            None,
            None,
            Some(&payload),
        );
        let pb_page = page_steps("s-ask-pb", &[decoded], &PageRequest::default(), 20).unwrap();
        assert!(matches!(
            pb_page.entries.first(),
            Some(TranscriptEntry::Ask {
                id,
                questions,
                answer: Some(ans),
                form: Some(form),
                form_answer: Some(fa),
                form_status: Some(AskFormStatus::Answered),
                ..
            }) if id == "step-ask-pb:call_ask_pb"
                && questions.len() == 1
                && questions[0].question == "Ship now?"
                && !questions[0].multi
                && form.fields.len() == 1
                && form.fields[0].other
                && fa.len() == 1
                && fa[0].name == "q1"
                && fa[0].question == "Ship now?"
                && fa[0].answer == "Yes"
                && ans == &["Ship now?: Yes"]
        ));
    }

    #[test]
    fn ask_question_single_select_renders_ask_form_pending_answered_and_cancelled() {
        const WAITING_STATUS: i64 = 9;
        for pending_status in [WAITING_STATUS, STATUS_RUNNING] {
            let mut steps = vec![
                DecodedStep {
                    idx: 0,
                    status: STATUS_DONE,
                    step_id: "u0".into(),
                    created_ms: 1_000,
                    completed_ms: Some(1_000),
                    payload: StepPayload::User {
                        text: "Grill me".into(),
                    },
                },
                DecodedStep {
                    idx: 1,
                    status: pending_status,
                    step_id: "g1".into(),
                    created_ms: 1_100,
                    completed_ms: None,
                    payload: StepPayload::Tool {
                        call_id: "c1".into(),
                        tool: "ask_question".into(),
                        args_json: Some(serde_json::json!({
                            "questions": [{
                                "question": "Which deploy path should we use?",
                                "is_multi_select": false,
                                "options": ["(Recommended) Ship now", "Wait for review"]
                            }]
                        })),
                        kv_args: Vec::new(),
                        ui_verb: None,
                        error_message: None,
                        ask_answer: None,
                        spawned_subagent_id: None,
                    },
                },
            ];

            // Pending (STATUS_WAITING or STATUS_RUNNING) 1-question single-select emits
            // a structured AskForm with `other: true` and does NOT emit Cancelled.
            let p1 = page_steps("s-single-form", &steps, &PageRequest::default(), 20).unwrap();
            assert!(p1.working.is_none());
            let pending = p1
                .pending_ask
                .expect("pending single-select ask_question sets pending_ask");
            assert_eq!(pending.id, "g1:c1");
            assert!(!pending.answerable);
            assert!(pending.form_answerable);
            assert!(pending.dismissable);
            let form = pending
                .form
                .as_ref()
                .expect("single-select ask_question synthesizes AskForm");
            assert_eq!(form.fields.len(), 1);
            assert_eq!(form.fields[0].name, "q1");
            assert_eq!(
                form.fields[0].title.as_deref(),
                Some("Which deploy path should we use?")
            );
            assert!(!form.fields[0].multi);
            assert!(form.fields[0].other);
            assert!(form.fields[0].required);
            assert!(form.fields[0].options[0].checked);
            assert!(!form.fields[0].options[1].checked);
            assert_eq!(pending.questions.len(), 1);
            assert_eq!(
                pending.questions[0].question,
                "Which deploy path should we use?"
            );
            assert!(!pending.questions[0].multi);
            assert_eq!(pending.questions[0].recommended, Some(0));
            assert!(matches!(
                p1.entries.last(),
                Some(TranscriptEntry::Ask {
                    id,
                    questions,
                    answer: None,
                    form: Some(entry_form),
                    form_answer: None,
                    form_status: None,
                    ..
                }) if id == "g1:c1"
                    && questions.len() == 1
                    && !questions[0].multi
                    && entry_form.fields.len() == 1
                    && entry_form.fields[0].other
            ));

            // Answered: structured form_answer + form_status = Answered + compatibility answer.
            steps[1].status = STATUS_DONE;
            steps[1].completed_ms = Some(1_300);
            if let StepPayload::Tool { ask_answer, .. } = &mut steps[1].payload {
                *ask_answer = parse_agy_ask_answers_numbered(
                    "Created At: 2026-11-29T10:00:00Z\nA1: (Recommended) Ship now\n",
                );
            }
            let p2 = page_steps(
                "s-single-form",
                &steps,
                &PageRequest {
                    after: Some(p1.after),
                    ..Default::default()
                },
                20,
            )
            .unwrap();
            assert!(p2.pending_ask.is_none());
            assert_eq!(p2.resent, Some(vec!["g1:c1".to_owned()]));
            assert!(matches!(
                p2.entries.first(),
                Some(TranscriptEntry::Ask {
                    id,
                    answer: Some(ans),
                    form: Some(entry_form),
                    form_answer: Some(fa),
                    form_status: Some(AskFormStatus::Answered),
                    ..
                }) if id == "g1:c1"
                    && entry_form.fields.len() == 1
                    && entry_form.fields[0].other
                    && fa.len() == 1
                    && fa[0].name == "q1"
                    && fa[0].question == "Which deploy path should we use?"
                    && fa[0].answer == "(Recommended) Ship now"
                    && ans == &["Which deploy path should we use?: (Recommended) Ship now"]
            ));

            // Cancelled via Esc ("User Skipped"): AskForm with empty form_answer and Cancelled.
            if let StepPayload::Tool { ask_answer, .. } = &mut steps[1].payload {
                *ask_answer = parse_agy_ask_answers_numbered("A1: User Skipped\n");
            }
            let p_skip = page_steps("s-single-form", &steps, &PageRequest::default(), 20).unwrap();
            assert!(p_skip.pending_ask.is_none());
            assert!(matches!(
                p_skip.entries.last(),
                Some(TranscriptEntry::Ask {
                    id,
                    answer: None,
                    form: Some(_),
                    form_answer: Some(fa),
                    form_status: Some(AskFormStatus::Cancelled),
                    ..
                }) if id == "g1:c1" && fa.is_empty()
            ));

            // Cancelled via step status STATUS_CANCELED: AskForm with empty form_answer and Cancelled.
            steps[1].status = STATUS_CANCELED;
            if let StepPayload::Tool { ask_answer, .. } = &mut steps[1].payload {
                *ask_answer = None;
            }
            let p_cancel =
                page_steps("s-single-form", &steps, &PageRequest::default(), 20).unwrap();
            assert!(matches!(
                p_cancel.entries.last(),
                Some(TranscriptEntry::Ask {
                    id,
                    answer: None,
                    form: Some(_),
                    form_answer: Some(fa),
                    form_status: Some(AskFormStatus::Cancelled),
                    ..
                }) if id == "g1:c1" && fa.is_empty()
            ));
        }
    }

    #[test]
    fn ask_question_status_waiting_is_pending_not_cancelled_and_holds_turn_open() {
        const WAITING_STATUS: i64 = 9;
        let mut steps = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1_000,
                completed_ms: Some(1_000),
                payload: StepPayload::User {
                    text: "Pick an option".into(),
                },
            },
            DecodedStep {
                idx: 1,
                status: STATUS_DONE,
                step_id: "p1".into(),
                created_ms: 1_050,
                completed_ms: Some(1_080),
                payload: StepPayload::Planner {
                    thinking: String::new(),
                    reply: "Need your decision first.".into(),
                    has_tool_calls: true,
                },
            },
            DecodedStep {
                idx: 2,
                status: WAITING_STATUS,
                step_id: "g2".into(),
                created_ms: 1_100,
                completed_ms: None,
                payload: StepPayload::Tool {
                    call_id: "c-wait".into(),
                    tool: "ask_question".into(),
                    args_json: Some(serde_json::json!({
                        "questions": [{
                            "question": "Ready to deploy?",
                            "is_multi_select": false,
                            "options": ["Yes", "No"]
                        }]
                    })),
                    kv_args: Vec::new(),
                    ui_verb: None,
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: None,
                },
            },
        ];

        // While status = STATUS_WAITING (9):
        // - pending_ask is Some with AskForm + form_answerable: true
        // - Ask entry has form: Some, form_status: None (NOT Cancelled!)
        // - working is None (ask card shown instead of spinner)
        // - preceding planner reply is NOT final and no TurnEnd is emitted
        // - step_ask_outcome returns None (still waiting)
        assert_eq!(
            step_ask_outcome(&CachedDecodedStep::wrap_steps(&steps), "g2:c-wait"),
            None
        );
        let p1 = page_steps("s-wait", &steps, &PageRequest::default(), 20).unwrap();
        assert!(p1.working.is_none());
        let pending = p1
            .pending_ask
            .expect("STATUS_WAITING ask_question must emit pending_ask");
        assert_eq!(pending.id, "g2:c-wait");
        assert!(!pending.answerable);
        assert!(pending.form_answerable);
        assert!(pending.dismissable);
        let form = pending
            .form
            .as_ref()
            .expect("STATUS_WAITING ask_question must emit AskForm");
        assert_eq!(form.fields.len(), 1);
        assert!(form.fields[0].other);
        assert!(p1.entries.iter().any(|e| matches!(
            e,
            TranscriptEntry::Reply {
                is_final: false,
                ..
            }
        )));
        assert!(!p1
            .entries
            .iter()
            .any(|e| matches!(e, TranscriptEntry::TurnEnd { .. })));
        assert!(matches!(
            p1.entries.last(),
            Some(TranscriptEntry::Ask {
                id,
                answer: None,
                form: Some(_),
                form_answer: None,
                form_status: None,
                ..
            }) if id == "g2:c-wait"
        ));

        // Transition STATUS_WAITING -> STATUS_DONE with answer: incremental `after` poll
        // must resend g2:c-wait with Answered status and clear pending_ask.
        steps[2].status = STATUS_DONE;
        steps[2].completed_ms = Some(1_500);
        if let StepPayload::Tool { ask_answer, .. } = &mut steps[2].payload {
            *ask_answer = parse_agy_ask_answers_numbered("A1: Yes\n");
        }
        let p2 = page_steps(
            "s-wait",
            &steps,
            &PageRequest {
                after: Some(p1.after),
                ..Default::default()
            },
            20,
        )
        .unwrap();
        assert!(p2.pending_ask.is_none());
        assert!(p2
            .resent
            .as_ref()
            .is_some_and(|ids| ids.iter().any(|id| id == "g2:c-wait")));
        assert!(p2.entries.iter().any(|e| matches!(
            e,
            TranscriptEntry::Ask {
                id,
                form: Some(_),
                form_answer: Some(fa),
                form_status: Some(AskFormStatus::Answered),
                ..
            } if id == "g2:c-wait" && fa.len() == 1 && fa[0].answer == "Yes"
        )));

        // Non-ask tool step with STATUS_WAITING renders as Running (not Ok) and shows in working.
        let waiting_cmd = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1_000,
                completed_ms: Some(1_000),
                payload: StepPayload::User {
                    text: "Run build".into(),
                },
            },
            DecodedStep {
                idx: 1,
                status: WAITING_STATUS,
                step_id: "cmd1".into(),
                created_ms: 1_100,
                completed_ms: None,
                payload: StepPayload::Tool {
                    call_id: "cc1".into(),
                    tool: "run_command".into(),
                    args_json: Some(serde_json::json!({ "CommandLine": "cargo test" })),
                    kv_args: Vec::new(),
                    ui_verb: None,
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: None,
                },
            },
        ];
        let p_cmd = page_steps("s-wait-cmd", &waiting_cmd, &PageRequest::default(), 20).unwrap();
        assert!(p_cmd.working.is_some());
        assert!(matches!(
            p_cmd.entries.last(),
            Some(TranscriptEntry::Step {
                status: TranscriptStepStatus::Running,
                ..
            })
        ));

        // Child subagent DB with a STATUS_WAITING (9) tool step (even earlier than
        // a final-looking planner step) must stay active (`ended: None`).
        let child_dir = std::env::temp_dir().join(format!(
            "herdr-agy-child-waiting-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&child_dir).unwrap();
        let child_path = child_dir.join("child-waiting.db");
        let conn = init_agy_db(&child_path, "child-waiting");
        insert_user_step(&conn, 0, "cu0", 1_000, "Work");
        insert_tool_step(
            &conn,
            1,
            "cg1",
            "cc1",
            "ask_question",
            WAITING_STATUS,
            1_100,
            None,
            &serde_json::json!({
                "questions": [{
                    "question": "Continue?",
                    "is_multi_select": false,
                    "options": ["Yes", "No"]
                }]
            }),
            None,
        );
        insert_planner_step(
            &conn,
            2,
            "cp2",
            STATUS_DONE,
            1_200,
            Some(1_250),
            "Waiting",
            false,
        );
        drop(conn);
        let summary = read_child_db_summary(&child_path).expect("child db summary");
        assert!(
            summary.ended.is_none(),
            "STATUS_WAITING step in child DB must prevent premature settlement: {summary:?}"
        );
        let _ = std::fs::remove_dir_all(&child_dir);
    }

    #[test]
    fn intermediate_generating_poll_with_partial_reply_does_not_mark_reply_resent_on_done() {
        // Regression for #538:
        // Poll 1: planner is STATUS_GENERATING with no reply yet -> running_emitted has no :reply.
        // Poll 2: planner is STILL STATUS_GENERATING with partial reply -> skipped by after-poll
        //   (not sent in entries), so running_emitted MUST NOT add :reply.
        // Poll 3: planner finishes (STATUS_DONE) with final reply -> :reply must be emitted and
        //   NOT marked in resent so incremental clients append it instead of dropping it.
        let mut steps = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1000,
                completed_ms: Some(1000),
                payload: StepPayload::User {
                    text: "Status?".into(),
                },
            },
            DecodedStep {
                idx: 1,
                status: STATUS_GENERATING,
                step_id: "agy-1".into(),
                created_ms: 1100,
                completed_ms: None,
                payload: StepPayload::Planner {
                    thinking: String::new(),
                    reply: String::new(),
                    has_tool_calls: false,
                },
            },
        ];

        let p1 = page_steps("s-stream-lost", &steps, &PageRequest::default(), 20).unwrap();
        assert!(p1
            .entries
            .iter()
            .all(|e| !matches!(e, TranscriptEntry::Reply { .. })));

        steps[1].payload = StepPayload::Planner {
            thinking: String::new(),
            reply: "Partial streamed text".into(),
            has_tool_calls: false,
        };
        let p2 = page_steps(
            "s-stream-lost",
            &steps,
            &PageRequest {
                after: Some(p1.after),
                ..Default::default()
            },
            20,
        )
        .unwrap();
        assert!(
            p2.entries.is_empty(),
            "still-generating step is skipped on after-poll"
        );

        steps[1].status = STATUS_DONE;
        steps[1].completed_ms = Some(1500);
        steps[1].payload = StepPayload::Planner {
            thinking: String::new(),
            reply: "Final complete answer".into(),
            has_tool_calls: false,
        };
        let p3 = page_steps(
            "s-stream-lost",
            &steps,
            &PageRequest {
                after: Some(p2.after),
                ..Default::default()
            },
            20,
        )
        .unwrap();
        assert!(p3.entries.iter().any(|e| matches!(
            e,
            TranscriptEntry::Reply { id, text, is_final: true, .. }
                if id == "agy-1:reply" && text == "Final complete answer"
        )));
        let resent = p3.resent.unwrap_or_default();
        assert!(
            !resent.iter().any(|id| id == "agy-1:reply"),
            "brand-new reply that was never sent in entries must not appear in resent: {resent:?}"
        );
    }

    #[test]
    fn parse_agy_ask_answers_preserves_leading_newline_blank_lines_and_indentation() {
        // Regression for #539:
        // 1) A1 followed by answer text starting on the next line before A2.
        let leading_nl =
            "Created At: 2026-11-27T08:38:59+01:00\nA1:\nFirst line\n    indented\nA2: Web\n";
        assert_eq!(
            parse_agy_ask_answers(leading_nl),
            Some(vec![
                "First line\n    indented".to_owned(),
                "Web".to_owned()
            ])
        );

        // 2) Multiline answer with internal blank line and 4-space indentation.
        let multiline = "A1: Para one\n\n    code block line\n";
        assert_eq!(
            parse_agy_ask_answers(multiline),
            Some(vec!["Para one\n\n    code block line".to_owned()])
        );

        // 3) Blank A1 with no content before A2 is still ignored.
        let empty_first = "A1:\n\nA2: Only second\n";
        assert_eq!(
            parse_agy_ask_answers(empty_first),
            Some(vec!["Only second".to_owned()])
        );
    }

    #[test]
    fn resolve_conversation_id_extracts_valid_id_from_db_and_brain_path() {
        let dir = std::env::temp_dir().join(format!("herdr-agy-session-id-{}", std::process::id()));
        let conv_dir = dir.join("conversations");
        let brain_dir = dir
            .join("brain")
            .join("080fb2b3-f965-484b-8c38-a6d66bd35979");
        std::fs::create_dir_all(&conv_dir).unwrap();
        std::fs::create_dir_all(&brain_dir).unwrap();
        let db = conv_dir.join("080fb2b3-f965-484b-8c38-a6d66bd35979.db");
        std::fs::write(&db, b"").unwrap();

        assert_eq!(
            conversation_id_from_db_path(&db).as_deref(),
            Some("080fb2b3-f965-484b-8c38-a6d66bd35979")
        );
        assert_eq!(
            resolve_conversation_id(None, None, Some(&brain_dir)).as_deref(),
            Some("080fb2b3-f965-484b-8c38-a6d66bd35979")
        );
        assert_eq!(conversation_id_from_db_path(Path::new("/tmp/.db")), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn pb_varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
        out
    }

    fn pb_ts(ms: u64) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(pb_varint(1 << 3));
        out.extend(pb_varint(ms / 1_000));
        out.extend(pb_varint(2 << 3));
        out.extend(pb_varint((ms % 1_000) * 1_000_000));
        out
    }

    pub(super) fn init_agy_db(path: &Path, cascade_id: &str) -> Connection {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE trajectory_meta (cascade_id TEXT);
             CREATE TABLE steps (
                 idx INTEGER PRIMARY KEY,
                 step_format INTEGER NOT NULL,
                 step_type INTEGER NOT NULL,
                 status INTEGER NOT NULL,
                 metadata BLOB,
                 error_details BLOB,
                 step_payload BLOB
             );
             CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO trajectory_meta (cascade_id) VALUES (?1)",
            [cascade_id],
        )
        .unwrap();
        conn
    }

    pub(super) fn encode_meta(
        step_id: &str,
        created_ms: u64,
        completed_ms: Option<u64>,
        tool_call: Option<(&str, &str, &Value)>,
    ) -> Vec<u8> {
        let mut meta = pb_len_delim(1, &pb_ts(created_ms));
        if let Some((call_id, tool_name, args)) = tool_call {
            let mut tc = pb_len_delim(1, call_id.as_bytes());
            tc.extend(pb_len_delim(2, tool_name.as_bytes()));
            tc.extend(pb_len_delim(3, args.to_string().as_bytes()));
            meta.extend(pb_len_delim(4, &tc));
        }
        if let Some(done_ms) = completed_ms {
            meta.extend(pb_len_delim(8, &pb_ts(done_ms)));
        }
        meta.extend(pb_len_delim(35, step_id.as_bytes()));
        meta
    }

    pub(super) fn insert_user_step(
        conn: &Connection,
        idx: i64,
        step_id: &str,
        created_ms: u64,
        text: &str,
    ) {
        let meta = encode_meta(step_id, created_ms, Some(created_ms), None);
        let u = pb_len_delim(2, text.as_bytes());
        let mut payload = pb_len_delim(5, &meta);
        payload.extend(pb_len_delim(19, &u));
        conn.execute(
            "INSERT INTO steps (idx, step_format, step_type, status, metadata, step_payload) \
             VALUES (?1, 0, ?2, ?3, ?4, ?5)",
            rusqlite::params![idx, STEP_TYPE_USER_INPUT, STATUS_DONE, meta, payload],
        )
        .unwrap();
    }

    pub(super) fn insert_planner_step(
        conn: &Connection,
        idx: i64,
        step_id: &str,
        status: i64,
        created_ms: u64,
        completed_ms: Option<u64>,
        reply: &str,
        has_tool_calls: bool,
    ) {
        let meta = encode_meta(step_id, created_ms, completed_ms, None);
        let mut p = Vec::new();
        if !reply.is_empty() {
            p.extend(pb_len_delim(8, reply.as_bytes()));
        }
        if has_tool_calls {
            p.extend(pb_len_delim(7, b"tc"));
        }
        let mut payload = pb_len_delim(5, &meta);
        payload.extend(pb_len_delim(20, &p));
        conn.execute(
            "INSERT INTO steps (idx, step_format, step_type, status, metadata, step_payload) \
             VALUES (?1, 0, ?2, ?3, ?4, ?5)",
            rusqlite::params![idx, STEP_TYPE_PLANNER_RESPONSE, status, meta, payload],
        )
        .unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn insert_tool_step(
        conn: &Connection,
        idx: i64,
        step_id: &str,
        call_id: &str,
        tool: &str,
        status: i64,
        created_ms: u64,
        completed_ms: Option<u64>,
        args: &Value,
        result_text: Option<&str>,
    ) {
        let meta = encode_meta(
            step_id,
            created_ms,
            completed_ms,
            Some((call_id, tool, args)),
        );
        let mut f140 = Vec::new();
        if let Some(res_text) = result_text {
            let res = pb_len_delim(1, res_text.as_bytes());
            f140.extend(pb_len_delim(2, &res));
        }
        let mut payload = pb_len_delim(5, &meta);
        payload.extend(pb_len_delim(140, &f140));
        conn.execute(
            "INSERT INTO steps (idx, step_format, step_type, status, metadata, step_payload) \
             VALUES (?1, 0, ?2, ?3, ?4, ?5)",
            rusqlite::params![idx, STEP_TYPE_GENERIC, status, meta, payload],
        )
        .unwrap();
    }

    #[test]
    fn subagents_lifecycle_spawn_complete_resume_kill_restart_and_turn_scoping() {
        let steps = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1_000,
                completed_ms: Some(1_000),
                payload: StepPayload::User {
                    text: "Turn 1".into(),
                },
            },
            // Subagent A spawned in turn 1 and completes in turn 1 -> must NOT appear in turn 2.
            DecodedStep {
                idx: 1,
                status: STATUS_DONE,
                step_id: "g1".into(),
                created_ms: 1_100,
                completed_ms: Some(1_150),
                payload: StepPayload::Tool {
                    call_id: "c1".into(),
                    tool: "invoke_subagent".into(),
                    args_json: Some(serde_json::json!({
                        "Role": "Old Researcher",
                        "TypeName": "research",
                        "Prompt": "Explore old branch",
                    })),
                    kv_args: Vec::new(),
                    ui_verb: None,
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: Some("sub-old-0001".into()),
                },
            },
            DecodedStep {
                idx: 2,
                status: STATUS_DONE,
                step_id: "e2".into(),
                created_ms: 1_500,
                completed_ms: Some(1_500),
                payload: StepPayload::Ephemeral {
                    tag: "agent_message".into(),
                    body: "[Message] timestamp=2026-11-29T00:00:00Z sender=sub-old-0001 priority=HIGH content=Done".into(),
                },
            },
            // Subagent B spawned in turn 1, stays running into turn 2.
            DecodedStep {
                idx: 3,
                status: STATUS_DONE,
                step_id: "g3".into(),
                created_ms: 1_600,
                completed_ms: Some(1_650),
                payload: StepPayload::Tool {
                    call_id: "c3".into(),
                    tool: "invoke_subagent".into(),
                    args_json: Some(serde_json::json!({
                        "Role": "Long Worker",
                        "TypeName": "self",
                        "Prompt": "Fix the bug",
                    })),
                    kv_args: Vec::new(),
                    ui_verb: None,
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: Some("sub-long-0002".into()),
                },
            },
            // Turn 2 starts.
            DecodedStep {
                idx: 4,
                status: STATUS_DONE,
                step_id: "u4".into(),
                created_ms: 2_000,
                completed_ms: Some(2_000),
                payload: StepPayload::User {
                    text: "Turn 2".into(),
                },
            },
            // Subagent C spawned in turn 2, completes via agent_message, then parent cleans up with kill
            // (cleanup kill must keep Completed status!), then resumed via send_message -> Running!
            DecodedStep {
                idx: 5,
                status: STATUS_DONE,
                step_id: "g5".into(),
                created_ms: 2_100,
                completed_ms: Some(2_150),
                payload: StepPayload::Tool {
                    call_id: "c5".into(),
                    tool: "invoke_subagent".into(),
                    args_json: Some(serde_json::json!({
                        "Role": "Desktop Engineer",
                        "TypeName": "self",
                        "Prompt": "Patch web view",
                    })),
                    kv_args: Vec::new(),
                    ui_verb: None,
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: Some("sub-desk-0003".into()),
                },
            },
            DecodedStep {
                idx: 6,
                status: STATUS_DONE,
                step_id: "e6".into(),
                created_ms: 2_400,
                completed_ms: Some(2_400),
                payload: StepPayload::Ephemeral {
                    tag: "agent_message".into(),
                    body: "[Message] sender=sub-desk-0003 content=Finished!".into(),
                },
            },
            DecodedStep {
                idx: 7,
                status: STATUS_DONE,
                step_id: "g7".into(),
                created_ms: 2_450,
                completed_ms: Some(2_450),
                payload: StepPayload::Tool {
                    call_id: "c7".into(),
                    tool: "manage_subagents".into(),
                    args_json: Some(serde_json::json!({
                        "Action": "kill",
                        "ConversationIds": ["sub-desk-0003"],
                    })),
                    kv_args: Vec::new(),
                    ui_verb: None,
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: None,
                },
            },
            // Subagent D spawned in turn 2 and killed while still running -> Aborted.
            DecodedStep {
                idx: 8,
                status: STATUS_DONE,
                step_id: "g8".into(),
                created_ms: 2_500,
                completed_ms: Some(2_550),
                payload: StepPayload::Tool {
                    call_id: "c8".into(),
                    tool: "invoke_subagent".into(),
                    args_json: Some(serde_json::json!({
                        "Role": "Aborted Worker",
                        "TypeName": "self",
                        "Prompt": "Cancelled task",
                    })),
                    kv_args: Vec::new(),
                    ui_verb: None,
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: Some("sub-kill-0004".into()),
                },
            },
            DecodedStep {
                idx: 9,
                status: STATUS_DONE,
                step_id: "g9".into(),
                created_ms: 2_700,
                completed_ms: Some(2_700),
                payload: StepPayload::Tool {
                    call_id: "c9".into(),
                    tool: "manage_subagents".into(),
                    args_json: Some(serde_json::json!({
                        "Action": "kill",
                        "ConversationIds": ["sub-kill-0004"],
                    })),
                    kv_args: Vec::new(),
                    ui_verb: None,
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: None,
                },
            },
        ];

        let p = page_steps("parent-0000", &steps, &PageRequest::default(), 20).unwrap();
        let subs = p
            .subagents
            .expect("turn 2 lists active + newest-turn subagents");
        // sub-old-0001 settled in turn 1 -> excluded.
        assert_eq!(subs.len(), 3, "{subs:?}");
        // Running first (`sub-long-0002`), then newest settled (`sub-kill-0004`, `sub-desk-0003`).
        assert_eq!(subs[0].id, "sub-long-0002");
        assert_eq!(subs[0].status, TranscriptSubagentStatus::Running);
        assert_eq!(subs[0].label.as_deref(), Some("Long Worker"));
        assert_eq!(subs[0].agent, "self");
        assert_eq!(subs[0].task.as_deref(), Some("Fix the bug"));

        assert_eq!(subs[1].id, "sub-kill-0004");
        assert_eq!(subs[1].status, TranscriptSubagentStatus::Aborted);
        assert_eq!(subs[1].finished_ms, Some(2_700));
        assert_eq!(subs[1].duration_ms, Some(200));

        assert_eq!(subs[2].id, "sub-desk-0003");
        assert_eq!(subs[2].status, TranscriptSubagentStatus::Completed);
        assert_eq!(subs[2].finished_ms, Some(2_400));
        assert_eq!(subs[2].duration_ms, Some(300));

        // Resume sub-desk-0003 via send_message, then stop everything via server restart notice.
        let mut with_resume = steps.clone();
        with_resume.push(DecodedStep {
            idx: 10,
            status: STATUS_DONE,
            step_id: "g10".into(),
            created_ms: 2_800,
            completed_ms: Some(2_800),
            payload: StepPayload::Tool {
                call_id: "c10".into(),
                tool: "send_message".into(),
                args_json: Some(serde_json::json!({
                    "Recipient": "sub-desk-0003",
                    "Message": "Also check #937",
                })),
                kv_args: Vec::new(),
                ui_verb: None,
                error_message: None,
                ask_answer: None,
                spawned_subagent_id: None,
            },
        });
        let p_resumed =
            page_steps("parent-0000", &with_resume, &PageRequest::default(), 20).unwrap();
        let resumed_subs = p_resumed.subagents.unwrap();
        assert_eq!(
            resumed_subs
                .iter()
                .find(|s| s.id == "sub-desk-0003")
                .unwrap()
                .status,
            TranscriptSubagentStatus::Running
        );

        with_resume.push(DecodedStep {
            idx: 11,
            status: STATUS_DONE,
            step_id: "e11".into(),
            created_ms: 3_000,
            completed_ms: Some(3_000),
            payload: StepPayload::Ephemeral {
                tag: String::new(),
                body: format!("[Notice] {SERVER_RESTART_NOTICE}"),
            },
        });
        let p_restart =
            page_steps("parent-0000", &with_resume, &PageRequest::default(), 20).unwrap();
        let restart_subs = p_restart.subagents.unwrap();
        assert!(
            restart_subs
                .iter()
                .all(|s| s.status == TranscriptSubagentStatus::Aborted),
            "server restart must abort all running subagents: {restart_subs:?}"
        );
    }

    #[test]
    fn subagents_inspect_real_child_db_and_page_only_real_children() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-agy-subagents-db-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let parent_id = "parent-conv-0001";
        let child_wait_id = "child-wait-0002";
        let child_done_id = "child-done-0003";
        let stranger_id = "stranger-conv-9999";

        let parent_path = dir.join(format!("{parent_id}.db"));
        let child_wait_path = dir.join(format!("{child_wait_id}.db"));
        let child_done_path = dir.join(format!("{child_done_id}.db"));
        let stranger_path = dir.join(format!("{stranger_id}.db"));

        // Child 1 (`waiting_for_dependents`): step 1 is RUNNING run_command, step 2 is DONE planner
        // with has_tool_calls=false. Must stay Running and show the running command's intent!
        {
            let conn = init_agy_db(&child_wait_path, child_wait_id);
            insert_user_step(&conn, 0, "cu0", 1_100, "Run tests");
            insert_tool_step(
                &conn,
                1,
                "cg1",
                "cc1",
                "run_command",
                STATUS_RUNNING,
                1_200,
                None,
                &serde_json::json!({ "CommandLine": "cargo test", "toolSummary": "Run unit tests" }),
                None,
            );
            insert_planner_step(
                &conn,
                2,
                "cp2",
                STATUS_DONE,
                1_250,
                Some(1_250),
                "Waiting for cargo test to finish.",
                false,
            );
        }

        // Child 2 (finished without parent agent_message yet): all steps DONE, newest planner
        // has_tool_calls=false -> child DB fallback settles it as Completed!
        {
            let conn = init_agy_db(&child_done_path, child_done_id);
            insert_user_step(&conn, 0, "du0", 1_300, "Audit README");
            insert_tool_step(
                &conn,
                1,
                "dg1",
                "dc1",
                "read_file",
                STATUS_DONE,
                1_400,
                Some(1_450),
                &serde_json::json!({ "Path": "/workspace/README.md" }),
                Some("contents"),
            );
            insert_planner_step(
                &conn,
                2,
                "dp2",
                STATUS_DONE,
                1_500,
                Some(1_600),
                "Audit complete.",
                false,
            );
        }

        // Stranger sibling DB NOT spawned by parent -> must be rejected by subagent security check!
        {
            let conn = init_agy_db(&stranger_path, stranger_id);
            insert_user_step(&conn, 0, "su0", 1_000, "Secret conversation");
        }

        // Parent DB spawns child_wait_id and child_done_id.
        {
            let conn = init_agy_db(&parent_path, parent_id);
            insert_user_step(&conn, 0, "pu0", 1_000, "Delegate both tasks");
            insert_tool_step(
                &conn,
                1,
                "pg1",
                "pc1",
                "invoke_subagent",
                STATUS_DONE,
                1_050,
                Some(1_060),
                &serde_json::json!({
                    "Role": "Test Runner",
                    "TypeName": "self",
                    "Prompt": "Run cargo test",
                }),
                Some(&format!(
                    "Created At: 2026-11-29T06:00:00Z\nCreated the following subagent:\n{{\n  \"conversationId\": \"{child_wait_id}\"\n}}"
                )),
            );
            insert_tool_step(
                &conn,
                2,
                "pg2",
                "pc2",
                "invoke_subagent",
                STATUS_DONE,
                1_280,
                Some(1_290),
                &serde_json::json!({
                    "Role": "Doc Auditor",
                    "TypeName": "research",
                    "Prompt": "Check README.md",
                }),
                Some(&format!(
                    "Created the following subagent:\n{{\"conversationId\":\"{child_done_id}\"}}"
                )),
            );
        }

        let page = read_page(&parent_path, &PageRequest::default()).unwrap();
        let subs = page.subagents.expect("parent page lists subagents");
        assert_eq!(subs.len(), 2, "{subs:?}");

        // Running subagent comes first and is NOT falsely settled despite DONE planner step 2!
        assert_eq!(subs[0].id, child_wait_id);
        assert_eq!(subs[0].status, TranscriptSubagentStatus::Running);
        assert!(subs[0].has_transcript);
        assert_eq!(subs[0].last_intent.as_deref(), Some("Run unit tests"));
        assert_eq!(subs[0].last_ms, Some(1_200));

        // Finished subagent is settled from its own DB.
        assert_eq!(subs[1].id, child_done_id);
        assert_eq!(subs[1].status, TranscriptSubagentStatus::Completed);
        assert!(subs[1].has_transcript);
        assert_eq!(subs[1].last_intent.as_deref(), Some("Read file"));
        assert_eq!(subs[1].finished_ms, Some(1_600));
        assert_eq!(subs[1].duration_ms, Some(320));

        // Paging a real child returns that child's transcript.
        let child_page = read_page(
            &parent_path,
            &PageRequest {
                subagent: Some(child_done_id.to_owned()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(child_page.session_id, child_done_id);
        assert!(child_page.entries.iter().any(|e| matches!(
            e,
            TranscriptEntry::Reply { text, .. } if text == "Audit complete."
        )));

        // Security boundary: stranger sibling, path traversal, and self ID are ALL refused.
        for bad in [
            stranger_id,
            "../stranger-conv-9999",
            parent_id,
            "missing-id",
        ] {
            let err = read_page(
                &parent_path,
                &PageRequest {
                    subagent: Some(bad.to_owned()),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert_eq!(err.code(), "subagent_not_found", "rejected {bad}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ask_question_synthesizes_form_with_recommended_numbered_answers_and_skip_cancel() {
        // Multi-question ask with (Recommended) auto-detection and skipped Q1 / answered Q2.
        let mut steps = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1_000,
                completed_ms: Some(1_000),
                payload: StepPayload::User {
                    text: "Configure release".into(),
                },
            },
            DecodedStep {
                idx: 1,
                status: STATUS_RUNNING,
                step_id: "g1".into(),
                created_ms: 1_100,
                completed_ms: None,
                payload: StepPayload::Tool {
                    call_id: "c1".into(),
                    tool: "ask_question".into(),
                    args_json: Some(serde_json::json!({
                        "questions": [
                            {
                                "question": "Which channel?",
                                "is_multi_select": false,
                                "options": ["(Recommended) Preview", "Stable"]
                            },
                            {
                                "question": "Which platforms?",
                                "is_multi_select": true,
                                "options": ["macOS", "iOS", "Linux"]
                            }
                        ]
                    })),
                    kv_args: Vec::new(),
                    ui_verb: None,
                    error_message: None,
                    ask_answer: None,
                    spawned_subagent_id: None,
                },
            },
        ];

        let p1 = page_steps("s-form", &steps, &PageRequest::default(), 20).unwrap();
        let pending = p1.pending_ask.expect("pending ask");
        assert!(pending.form_answerable);
        assert!(pending.dismissable);
        assert!(!pending.answerable);
        let form = pending.form.expect("synthesized form");
        assert_eq!(form.fields.len(), 2);
        assert_eq!(form.fields[0].name, "q1");
        assert!(!form.fields[0].multi);
        assert!(form.fields[0].other);
        assert!(form.fields[0].options[0].checked);
        assert!(!form.fields[0].options[1].checked);
        assert_eq!(form.fields[1].name, "q2");
        assert!(form.fields[1].multi);
        assert!(form.fields[1].other);
        assert!(!form.fields[1].options.iter().any(|o| o.checked));

        // Blank A1 + answered A2 pairs A2 cleanly with q2 ("Which platforms?").
        steps[1].status = STATUS_DONE;
        steps[1].completed_ms = Some(1_200);
        if let StepPayload::Tool { ask_answer, .. } = &mut steps[1].payload {
            *ask_answer = parse_agy_ask_answers_numbered("A1:\n\nA2: macOS, Linux\n");
        }
        let p2 = page_steps("s-form", &steps, &PageRequest::default(), 20).unwrap();
        assert!(matches!(
            p2.entries.last(),
            Some(TranscriptEntry::Ask {
                form_answer: Some(fa),
                form_status: Some(AskFormStatus::Answered),
                ..
            }) if fa.len() == 1
                && fa[0].name == "q2"
                && fa[0].question == "Which platforms?"
                && fa[0].answer == "macOS, Linux"
        ));

        // All questions skipped with Esc -> AskFormStatus::Cancelled.
        if let StepPayload::Tool { ask_answer, .. } = &mut steps[1].payload {
            *ask_answer = parse_agy_ask_answers_numbered("A1: User Skipped\nA2: User Skipped\n");
        }
        let p_skip = page_steps("s-form", &steps, &PageRequest::default(), 20).unwrap();
        assert!(matches!(
            p_skip.entries.last(),
            Some(TranscriptEntry::Ask {
                answer: None,
                form_answer: Some(fa),
                form_status: Some(AskFormStatus::Cancelled),
                ..
            }) if fa.is_empty()
        ));

        // Duplicate option labels disable form_answerable while keeping form + dismissable true.
        let dup_single_steps = vec![DecodedStep {
            idx: 0,
            status: 9,
            step_id: "gdup".into(),
            created_ms: 1_000,
            completed_ms: None,
            payload: StepPayload::Tool {
                call_id: "cdup".into(),
                tool: "ask_question".into(),
                args_json: Some(serde_json::json!({
                    "questions": [{
                        "question": "Pick one",
                        "is_multi_select": false,
                        "options": ["Same", "Same"]
                    }]
                })),
                kv_args: Vec::new(),
                ui_verb: None,
                error_message: None,
                ask_answer: None,
                spawned_subagent_id: None,
            },
        }];
        let p_dup_single = page_steps(
            "s-dup-single",
            &dup_single_steps,
            &PageRequest::default(),
            20,
        )
        .unwrap();
        let dup_single_pending = p_dup_single.pending_ask.unwrap();
        assert!(dup_single_pending.form.is_some());
        assert!(!dup_single_pending.answerable);
        assert!(!dup_single_pending.form_answerable);
        assert!(dup_single_pending.dismissable);

        let dup_form_steps = vec![DecodedStep {
            idx: 0,
            status: STATUS_RUNNING,
            step_id: "gdup2".into(),
            created_ms: 1_000,
            completed_ms: None,
            payload: StepPayload::Tool {
                call_id: "cdup2".into(),
                tool: "ask_question".into(),
                args_json: Some(serde_json::json!({
                    "questions": [{
                        "question": "Pick many",
                        "is_multi_select": true,
                        "options": ["Same", "Same"]
                    }]
                })),
                kv_args: Vec::new(),
                ui_verb: None,
                error_message: None,
                ask_answer: None,
                spawned_subagent_id: None,
            },
        }];
        let p_dup_form =
            page_steps("s-dup-form", &dup_form_steps, &PageRequest::default(), 20).unwrap();
        let dup_form_pending = p_dup_form.pending_ask.unwrap();
        assert!(dup_form_pending.form.is_some());
        assert!(!dup_form_pending.answerable);
        assert!(!dup_form_pending.form_answerable);
        assert!(dup_form_pending.dismissable);
    }

    #[test]
    fn property_fuzz_agy_subagent_lifecycle_and_ask_parser_250_seeds() {
        // Deterministic 250-case seeded property/fuzz pass covering agy subagent
        // lifecycle state transitions, path-traversal safety, and ask_question
        // form/answer parsing invariants.
        let mut rng: u64 = 0x5EED_CAFE_1234_5678;
        let mut next_u64 = || -> u64 {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            rng
        };

        let parent_id = "parent-fuzz-root";
        let candidate_ids = [
            "sub-alpha-01",
            "sub-beta-02",
            "sub-gamma-03",
            "sub_delta_04",
            "../escape",
            "bad/slash",
            "",
            parent_id,
            "sub-eps-05",
            "sub-zeta-06",
        ];

        for seed in 0..250u64 {
            let mut steps = Vec::new();
            let mut now = 10_000u64;
            let event_count = 8 + (next_u64() % 28) as usize;

            for step_num in 0..event_count {
                let idx = step_num as u32;
                now += 10 + (next_u64() % 250);
                let kind = next_u64() % 7;
                match kind {
                    0 => {
                        steps.push(DecodedStep {
                            idx,
                            status: STATUS_DONE,
                            step_id: format!("u-{idx}"),
                            created_ms: now,
                            completed_ms: Some(now),
                            payload: StepPayload::User {
                                text: format!("Prompt {seed}-{idx}"),
                            },
                        });
                    }
                    1 => {
                        let cid = candidate_ids[(next_u64() as usize) % candidate_ids.len()];
                        let res_text = if next_u64() % 4 == 0 {
                            format!("malformed {{ json {cid}")
                        } else {
                            format!("Created At: 2026-11-29\n{{\"conversationId\":\"{cid}\"}}")
                        };
                        let status = match next_u64() % 4 {
                            0 => STATUS_RUNNING,
                            1 => STATUS_ERROR,
                            _ => STATUS_DONE,
                        };
                        steps.push(DecodedStep {
                            idx,
                            status,
                            step_id: format!("inv-{idx}"),
                            created_ms: now,
                            completed_ms: (status != STATUS_RUNNING).then_some(now + 5),
                            payload: StepPayload::Tool {
                                call_id: format!("c-{idx}"),
                                tool: "invoke_subagent".into(),
                                args_json: Some(serde_json::json!({
                                    "Role": format!("Worker {idx}"),
                                    "TypeName": "self",
                                    "Prompt": "a".repeat((next_u64() % 450) as usize),
                                })),
                                kv_args: Vec::new(),
                                ui_verb: None,
                                error_message: None,
                                ask_answer: None,
                                spawned_subagent_id: extract_spawned_subagent_id(&res_text),
                            },
                        });
                    }
                    2 => {
                        let cid = candidate_ids[(next_u64() as usize) % candidate_ids.len()];
                        steps.push(DecodedStep {
                            idx,
                            status: STATUS_DONE,
                            step_id: format!("msg-{idx}"),
                            created_ms: now,
                            completed_ms: Some(now),
                            payload: StepPayload::Tool {
                                call_id: format!("c-{idx}"),
                                tool: "send_message".into(),
                                args_json: Some(serde_json::json!({
                                    "Recipient": cid,
                                    "Message": "continue",
                                })),
                                kv_args: Vec::new(),
                                ui_verb: None,
                                error_message: None,
                                ask_answer: None,
                                spawned_subagent_id: None,
                            },
                        });
                    }
                    3 => {
                        let cid = candidate_ids[(next_u64() as usize) % candidate_ids.len()];
                        let action = if next_u64() % 3 == 0 {
                            "kill_all"
                        } else {
                            "kill"
                        };
                        steps.push(DecodedStep {
                            idx,
                            status: STATUS_DONE,
                            step_id: format!("kill-{idx}"),
                            created_ms: now,
                            completed_ms: Some(now),
                            payload: StepPayload::Tool {
                                call_id: format!("c-{idx}"),
                                tool: "manage_subagents".into(),
                                args_json: Some(serde_json::json!({
                                    "Action": action,
                                    "ConversationIds": [cid],
                                })),
                                kv_args: Vec::new(),
                                ui_verb: None,
                                error_message: None,
                                ask_answer: None,
                                spawned_subagent_id: None,
                            },
                        });
                    }
                    4 => {
                        let cid = candidate_ids[(next_u64() as usize) % candidate_ids.len()];
                        let body = if next_u64() % 5 == 0 {
                            format!("[Notice] {SERVER_RESTART_NOTICE}")
                        } else {
                            format!("[Message] timestamp=now sender={cid} content=Report")
                        };
                        steps.push(DecodedStep {
                            idx,
                            status: STATUS_DONE,
                            step_id: format!("ep-{idx}"),
                            created_ms: now,
                            completed_ms: Some(now),
                            payload: StepPayload::Ephemeral {
                                tag: "agent_message".into(),
                                body,
                            },
                        });
                    }
                    _ => {
                        let q_count = 1 + (next_u64() % 4) as usize;
                        let mut qs = Vec::with_capacity(q_count);
                        let mut ans_raw = String::from("Created At: 2026-11-29T00:00:00Z\n");
                        for q in 0..q_count {
                            let multi = next_u64() % 2 == 0;
                            let opt_count = 1 + (next_u64() % 4) as usize;
                            let opts: Vec<String> = (0..opt_count)
                                .map(|o| {
                                    if o == 0 && next_u64() % 2 == 0 {
                                        format!("(Recommended) Choice {q}-{o}")
                                    } else {
                                        format!("Choice {q}-{o}")
                                    }
                                })
                                .collect();
                            qs.push(serde_json::json!({
                                "question": format!("Question {seed}-{idx}-{q}?"),
                                "is_multi_select": multi,
                                "options": opts,
                            }));
                            match next_u64() % 4 {
                                0 => ans_raw.push_str(&format!("A{}: User Skipped\n", q + 1)),
                                1 => ans_raw.push_str(&format!("A{}:\nline1\n  line2\n", q + 1)),
                                2 => ans_raw.push_str(&format!("A{}: Choice {q}-0\n", q + 1)),
                                _ => {}
                            }
                        }
                        const WAITING_STATUS: i64 = 9;
                        let status = match next_u64() % 5 {
                            0 => STATUS_RUNNING,
                            1 => WAITING_STATUS,
                            2 => STATUS_CANCELED,
                            _ => STATUS_DONE,
                        };
                        steps.push(DecodedStep {
                            idx,
                            status,
                            step_id: format!("ask-{idx}"),
                            created_ms: now,
                            completed_ms: (!matches!(status, STATUS_RUNNING | WAITING_STATUS))
                                .then_some(now + 15),
                            payload: StepPayload::Tool {
                                call_id: format!("c-{idx}"),
                                tool: "ask_question".into(),
                                args_json: Some(serde_json::json!({ "questions": qs })),
                                kv_args: Vec::new(),
                                ui_verb: None,
                                error_message: None,
                                ask_answer: (status == STATUS_DONE)
                                    .then(|| parse_agy_ask_answers_numbered(&ans_raw))
                                    .flatten(),
                                spawned_subagent_id: None,
                            },
                        });
                    }
                }
            }

            let page = page_steps(parent_id, &steps, &PageRequest::default(), 20).unwrap();
            if let Some(subs) = &page.subagents {
                assert!(subs.len() <= MAX_SUBAGENTS);
                let mut seen_settled = false;
                for sub in subs {
                    assert!(is_valid_subagent_id(&sub.id), "invalid id: {:?}", sub.id);
                    assert_ne!(sub.id, parent_id);
                    if sub.status == TranscriptSubagentStatus::Running {
                        assert!(!seen_settled, "running subagents must sort before settled");
                        assert!(sub.finished_ms.is_none());
                    } else {
                        seen_settled = true;
                        if let Some(fin) = sub.finished_ms {
                            assert_eq!(sub.duration_ms, Some(fin.saturating_sub(sub.started_ms)));
                        }
                    }
                    if let Some(task) = &sub.task {
                        assert!(task.chars().count() <= DETAIL_MAX_CHARS + 1);
                    }
                }
            }
            if let Some(pending) = &page.pending_ask {
                let form = pending
                    .form
                    .as_ref()
                    .expect("every agy pending_ask synthesizes AskForm");
                assert_eq!(form.fields.len(), pending.questions.len());
                assert!(form.fields.iter().all(|f| f.other));
                assert!(!pending.answerable);
                assert_eq!(
                    pending.form_answerable,
                    agy_form_drivable(&pending.questions)
                );
                assert!(pending.dismissable);
            }
            for entry in &page.entries {
                if let TranscriptEntry::Ask {
                    questions,
                    form,
                    form_answer,
                    form_status,
                    ..
                } = entry
                {
                    let form = form.as_ref().expect("every agy Ask synthesizes AskForm");
                    assert_eq!(form.fields.len(), questions.len());
                    assert!(form.fields.iter().all(|f| f.other));
                    if matches!(form_status, Some(AskFormStatus::Answered)) {
                        assert!(form_answer.as_ref().is_some_and(|a| !a.is_empty()));
                    }
                }
            }
        }
    }

    #[test]
    fn an_after_page_clears_the_origin_of_a_user_step_whose_mark_was_forgotten() {
        use crate::terminal::TurnOrigin;
        let steps = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1000,
                completed_ms: Some(1000),
                payload: StepPayload::User {
                    text: "continue".into(),
                },
            },
            DecodedStep {
                idx: 1,
                status: STATUS_DONE,
                step_id: "p1".into(),
                created_ms: 1100,
                completed_ms: Some(1100),
                payload: StepPayload::Planner {
                    thinking: String::new(),
                    reply: "on it".into(),
                    has_tool_calls: false,
                },
            },
        ];
        let origin_of_u0 = |page: &Page| {
            page.entries.iter().find_map(|entry| match entry {
                TranscriptEntry::User { id, origin, .. } if id == "u0" => Some(*origin),
                _ => None,
            })
        };
        let marked = PageRequest {
            brokered_prompts: vec![BrokeredPrompt::new("continue", 900, TurnOrigin::Other)],
            ..Default::default()
        };
        let first = page_steps("s1", &steps, &marked, 20).unwrap();
        assert_eq!(origin_of_u0(&first), Some(Some(TurnOrigin::Other)));
        // Retention forgot the prompt: the step's origin goes as an update.
        let cleared = page_steps(
            "s1",
            &steps,
            &PageRequest {
                after: Some(first.after),
                ..Default::default()
            },
            20,
        )
        .unwrap();
        assert_eq!(origin_of_u0(&cleared), None);
        assert_eq!(cleared.resent, Some(Vec::new()));
        assert_eq!(
            cleared.origin_updates,
            [TranscriptOriginUpdate {
                id: "u0".into(),
                origin: None,
            }]
        );
        let settled = page_steps(
            "s1",
            &steps,
            &PageRequest {
                after: Some(cleared.after),
                ..Default::default()
            },
            20,
        )
        .unwrap();
        assert!(settled.origin_updates.is_empty());
    }

    /// A guest reads only `other` origins (#664), in its entries, its origin
    /// updates and the held origins its cursor carries: no `mine` mark of
    /// the owner's goes to it, and its cursor still polls.
    #[test]
    fn a_guest_page_and_cursor_hold_no_mine_origin() {
        use crate::terminal::TurnOrigin;
        let step = |idx: u32, payload: StepPayload| DecodedStep {
            idx,
            status: STATUS_DONE,
            step_id: format!("s{idx}"),
            created_ms: 1000 * u64::from(idx + 1),
            completed_ms: Some(1000 * u64::from(idx + 1)),
            payload,
        };
        let user = |idx, text: &str| step(idx, StepPayload::User { text: text.into() });
        let reply = |idx| {
            step(
                idx,
                StepPayload::Planner {
                    thinking: String::new(),
                    reply: "ok".into(),
                    has_tool_calls: false,
                },
            )
        };
        let mut steps = vec![
            user(0, "from the app"),
            reply(1),
            user(2, "from a script"),
            reply(3),
        ];
        let mut prompts = vec![
            BrokeredPrompt::new("from the app", 900, TurnOrigin::Mine),
            BrokeredPrompt::new("from a script", 2900, TurnOrigin::Other),
        ];
        let request = |prompts: &[BrokeredPrompt], after: Option<&str>, guest| PageRequest {
            after: after.map(str::to_owned),
            held_from: after.map(|_| String::new()),
            brokered_prompts: prompts.to_vec(),
            guest,
            ..Default::default()
        };
        let held = |after: &str| match AgyCursor::decode(after, "s1").unwrap() {
            AgyCursor::After { held, .. } => held.unwrap(),
            cursor => panic!("{cursor:?}"),
        };
        let origins = |page: &Page| -> Vec<_> {
            page.entries
                .iter()
                .filter_map(|entry| match entry {
                    TranscriptEntry::User { id, origin, .. } => Some((id.clone(), *origin)),
                    _ => None,
                })
                .collect()
        };

        let owner = page_steps("s1", &steps, &request(&prompts, None, false), 20).unwrap();
        assert!(held(&owner.after).contains('m'), "{}", held(&owner.after));
        let guest = page_steps("s1", &steps, &request(&prompts, None, true), 20).unwrap();
        assert_eq!(
            origins(&guest),
            [("s0".into(), None), ("s2".into(), Some(TurnOrigin::Other))]
        );
        assert!(!held(&guest.after).contains('m'), "{}", held(&guest.after));

        // The owner sends another prompt: the guest's poll delivers it unmarked.
        steps.extend([user(4, "again from the app"), reply(5)]);
        prompts.push(BrokeredPrompt::new(
            "again from the app",
            4900,
            TurnOrigin::Mine,
        ));
        let next = page_steps(
            "s1",
            &steps,
            &request(&prompts, Some(&guest.after), true),
            20,
        )
        .unwrap();
        assert_eq!(origins(&next), [("s4".into(), None)]);
        assert!(
            next.origin_updates
                .iter()
                .all(|update| update.origin != Some(TurnOrigin::Mine)),
            "{:?}",
            next.origin_updates
        );
        assert!(!held(&next.after).contains('m'), "{}", held(&next.after));
        let settled = page_steps(
            "s1",
            &steps,
            &request(&prompts, Some(&next.after), true),
            20,
        )
        .unwrap();
        assert!(settled.entries.is_empty(), "{:?}", settled.entries);
        assert!(
            settled.origin_updates.is_empty(),
            "{:?}",
            settled.origin_updates
        );
    }

    fn two_user_steps() -> Vec<DecodedStep> {
        let step = |idx: u32, payload: StepPayload| DecodedStep {
            idx,
            status: STATUS_DONE,
            step_id: format!("s{idx}"),
            created_ms: 1000 * u64::from(idx + 1),
            completed_ms: Some(1000 * u64::from(idx + 1)),
            payload,
        };
        let reply = |idx| {
            step(
                idx,
                StepPayload::Planner {
                    thinking: String::new(),
                    reply: "ok".into(),
                    has_tool_calls: false,
                },
            )
        };
        vec![
            step(0, StepPayload::User { text: "one".into() }),
            reply(1),
            step(2, StepPayload::User { text: "two".into() }),
            reply(3),
        ]
    }

    /// The model is on the page the reply limit measures (#666): with a
    /// model, the reply that admits origin updates still fits.
    #[test]
    fn origin_updates_leave_room_for_the_model() {
        use crate::terminal::TurnOrigin;
        let steps = two_user_steps();
        let first = page_steps("s1", &steps, &PageRequest::default(), 20).unwrap();
        // The model takes as much room as one update: room for both updates
        // without the model, for one with it.
        let update = crate::agent_transcript::json_len(&TranscriptOriginUpdate {
            id: "s0".into(),
            origin: Some(TurnOrigin::Mine),
        }) + 1;
        let limit = crate::agent_transcript::ReplyLimit {
            max_bytes: 2 * update,
            measure: std::sync::Arc::new(move |page: &Page| {
                update * (page.origin_updates.len() + usize::from(page.model.is_some()))
            }),
        };
        let request = PageRequest {
            after: Some(first.after),
            held_from: Some(String::new()),
            brokered_prompts: vec![
                BrokeredPrompt::new("one", 900, TurnOrigin::Mine),
                BrokeredPrompt::new("two", 2900, TurnOrigin::Mine),
            ],
            reply: Some(limit.clone()),
            ..Default::default()
        };
        let model: TranscriptModel =
            serde_json::from_value(serde_json::json!({"provider": "google", "id": "gemini-3-pro"}))
                .unwrap();
        let page = page_steps_with_db(
            "s1",
            &CachedDecodedStep::wrap_steps(&steps),
            &request,
            20,
            None,
            Some(model),
            PrecomputedPageData::default(),
        )
        .unwrap();
        assert!(page.model.is_some());
        assert_eq!(page.origin_updates.len(), 1, "{:?}", page.origin_updates);
        assert!((limit.measure)(&page) <= limit.max_bytes);
    }

    #[test]
    fn page_steps_with_db_uses_precomputed_ci_as_sole_switch() {
        const REPO: &str = "offline-test/herdr-ci-guard";
        const PR_NUM: u64 = 4242;
        const PR_ID: &str = "pr:offline-test/herdr-ci-guard#4242";
        const PR_URL: &str = "https://github.com/offline-test/herdr-ci-guard/pull/4242";

        let _seed_guard = super::super::ci_checks::seed_finished_pr_for_test(
            REPO,
            PR_NUM,
            "Offline CI Fixture",
            5_000,
        );

        let steps = two_user_steps();
        let shared = CachedDecodedStep::wrap_steps(&steps);
        let owner_req = PageRequest::default();
        let mention = super::super::ci_checks::Mention {
            key: super::super::ci_checks::CheckKey::PullRequest {
                repo: REPO.to_owned(),
                number: PR_NUM,
            },
            head_sha: Some("deadbeef1234".to_owned()),
            updated_ms: 5_000,
            position: 3,
        };
        let precomputed = (vec![mention], Some(2), 5_000);

        // 1) `page_steps_with_db` uses `precomputed_ci` as its sole switch:
        //    absent -> empty; present -> builds real CI card without re-checking request flags.
        let without_ci = page_steps_with_db(
            "s-ci",
            &shared,
            &owner_req,
            20,
            None,
            None,
            PrecomputedPageData::default(),
        )
        .unwrap();
        assert!(without_ci.ci_checks.is_empty());

        let with_ci = page_steps_with_db(
            "s-ci",
            &shared,
            &owner_req,
            20,
            None,
            None,
            PrecomputedPageData {
                ci: Some(precomputed),
                reviews: None,
            },
        )
        .unwrap();
        assert_eq!(with_ci.ci_checks.len(), 1, "{:?}", with_ci.ci_checks);
        assert_eq!(with_ci.ci_checks[0].id, PR_ID);
        assert_eq!(
            with_ci.ci_checks[0].title.as_deref(),
            Some("Offline CI Fixture")
        );

        // 2) End-to-end entry-point checks (`read_page` and `read_page_uncached`)
        //    with a real SQLite DB mentioning the offline-seeded PR:
        //    owner gets the nonempty CI card; guest, subagent, and review get empty cards.
        let dir = std::env::temp_dir().join(format!(
            "herdr-agy-ci-eligibility-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let parent_id = "11111111-1111-4111-8111-111111111111";
        let child_id = "22222222-2222-4222-8222-222222222222";
        let parent_path = dir.join(format!("{parent_id}.db"));
        let child_path = dir.join(format!("{child_id}.db"));

        {
            let child = init_agy_db(&child_path, child_id);
            insert_user_step(&child, 0, "cu0", 1_000, "Check PR");
            insert_tool_step(
                &child,
                1,
                "cg1",
                "cc1",
                "run_command",
                STATUS_DONE,
                2_000,
                Some(2_100),
                &serde_json::json!({ "CommandLine": format!("gh pr checks {PR_NUM} -R {REPO}") }),
                Some(PR_URL),
            );
        }
        {
            let parent = init_agy_db(&parent_path, parent_id);
            insert_user_step(&parent, 0, "pu0", 1_000, "Check PR and spawn child");
            insert_tool_step(
                &parent,
                1,
                "pg1",
                "pc1",
                "run_command",
                STATUS_DONE,
                2_000,
                Some(2_100),
                &serde_json::json!({ "CommandLine": format!("gh pr checks {PR_NUM} -R {REPO}") }),
                Some(PR_URL),
            );
            insert_tool_step(
                &parent,
                2,
                "pg2",
                "pc2",
                "invoke_subagent",
                STATUS_DONE,
                2_200,
                Some(2_300),
                &serde_json::json!({
                    "Role": "CI Worker",
                    "TypeName": "self",
                    "Prompt": "Inspect CI",
                }),
                Some(&format!(
                    "Created the following subagent:\n{{\"conversationId\":\"{child_id}\"}}"
                )),
            );
        }

        // Owner path emits the real CI card (catches dropped owner cards).
        let owner_cached = read_page(&parent_path, &PageRequest::default()).unwrap();
        assert_eq!(
            owner_cached.ci_checks.len(),
            1,
            "{:?}",
            owner_cached.ci_checks
        );
        assert_eq!(owner_cached.ci_checks[0].id, PR_ID);
        let owner_uncached = read_page_uncached(&parent_path, &PageRequest::default()).unwrap();
        assert_eq!(
            owner_uncached.ci_checks.len(),
            1,
            "{:?}",
            owner_uncached.ci_checks
        );
        assert_eq!(owner_uncached.ci_checks[0].id, PR_ID);

        // Guest path also receives CI cards for the granted agent (owner decision 2026-12-19).
        let guest_req = PageRequest {
            guest: true,
            ..PageRequest::default()
        };
        let guest_cached = read_page(&parent_path, &guest_req).unwrap();
        assert_eq!(
            guest_cached.ci_checks.len(),
            1,
            "{:?}",
            guest_cached.ci_checks
        );
        assert_eq!(guest_cached.ci_checks[0].id, PR_ID);
        let guest_uncached = read_page_uncached(&parent_path, &guest_req).unwrap();
        assert_eq!(
            guest_uncached.ci_checks.len(),
            1,
            "{:?}",
            guest_uncached.ci_checks
        );
        assert_eq!(guest_uncached.ci_checks[0].id, PR_ID);

        // Subagent path omits CI cards (catches bypassed subagent guard).
        let sub_req = PageRequest {
            subagent: Some(child_id.to_owned()),
            ..PageRequest::default()
        };
        assert!(read_page(&parent_path, &sub_req)
            .unwrap()
            .ci_checks
            .is_empty());
        assert!(read_page_uncached(&child_path, &sub_req)
            .unwrap()
            .ci_checks
            .is_empty());

        // Review path omits CI cards (read_page rejects agy review requests; read_page_uncached omits CI).
        let review_req = PageRequest {
            review: Some("rev-1".to_owned()),
            ..PageRequest::default()
        };
        assert!(matches!(
            read_page(&parent_path, &review_req),
            Err(TranscriptError::ReviewNotFound)
        ));
        assert!(read_page_uncached(&parent_path, &review_req)
            .unwrap()
            .ci_checks
            .is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A guest polling with a cursor from before #666, shaped like the
    /// owner's and holding `mine` marks, under a reply too full for any
    /// update: the new cursor holds no `mine`.
    #[test]
    fn a_guest_polling_a_legacy_owner_cursor_under_a_full_reply_drops_mine() {
        use crate::terminal::TurnOrigin;
        let steps = two_user_steps();
        let prompts = vec![
            BrokeredPrompt::new("one", 900, TurnOrigin::Mine),
            BrokeredPrompt::new("two", 2900, TurnOrigin::Other),
        ];
        let held = |after: &str| match AgyCursor::decode(after, "s1").unwrap() {
            AgyCursor::After { held, .. } => held.unwrap(),
            cursor => panic!("{cursor:?}"),
        };
        let owner = page_steps(
            "s1",
            &steps,
            &PageRequest {
                brokered_prompts: prompts.clone(),
                ..Default::default()
            },
            20,
        )
        .unwrap();
        assert!(held(&owner.after).contains('m'), "{}", held(&owner.after));
        let guest = page_steps(
            "s1",
            &steps,
            &PageRequest {
                after: Some(owner.after),
                held_from: Some(String::new()),
                brokered_prompts: prompts,
                reply: Some(crate::agent_transcript::ReplyLimit {
                    max_bytes: 0,
                    measure: std::sync::Arc::new(|_| 1),
                }),
                guest: true,
                ..Default::default()
            },
            20,
        )
        .unwrap();
        assert!(
            guest.origin_updates.is_empty(),
            "{:?}",
            guest.origin_updates
        );
        assert!(!held(&guest.after).contains('m'), "{}", held(&guest.after));
    }

    /// An after cursor from the origin replay (#645–#660) carries `replay`,
    /// `replay_end` and `revisit` and no `held`: it still polls, and the
    /// held steps' origins go once as updates.
    #[test]
    fn an_origin_replay_cursor_still_polls_and_owes_every_held_origin() {
        use crate::terminal::TurnOrigin;
        let steps = vec![
            DecodedStep {
                idx: 0,
                status: STATUS_DONE,
                step_id: "u0".into(),
                created_ms: 1000,
                completed_ms: Some(1000),
                payload: StepPayload::User {
                    text: "continue".into(),
                },
            },
            DecodedStep {
                idx: 1,
                status: STATUS_DONE,
                step_id: "p1".into(),
                created_ms: 1100,
                completed_ms: Some(1100),
                payload: StepPayload::Planner {
                    thinking: String::new(),
                    reply: "on it".into(),
                    has_tool_calls: false,
                },
            },
        ];
        let marked = PageRequest {
            brokered_prompts: vec![BrokeredPrompt::new("continue", 900, TurnOrigin::Other)],
            ..Default::default()
        };
        let first = page_steps("s1", &steps, &marked, 20).unwrap();
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&first.after)
            .unwrap();
        let mut legacy: serde_json::Map<String, Value> = serde_json::from_slice(&raw).unwrap();
        legacy.remove("held");
        legacy.insert("replay".into(), 0.into());
        legacy.insert("replay_end".into(), 2.into());
        legacy.insert("revisit".into(), 1.into());
        let legacy = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&legacy).unwrap());

        let next = page_steps(
            "s1",
            &steps,
            &PageRequest {
                after: Some(legacy),
                ..marked.clone()
            },
            20,
        )
        .unwrap();
        assert!(next.entries.is_empty());
        assert_eq!(
            next.origin_updates,
            [TranscriptOriginUpdate {
                id: "u0".into(),
                origin: Some(TurnOrigin::Other),
            }]
        );
        let settled = page_steps(
            "s1",
            &steps,
            &PageRequest {
                after: Some(next.after),
                ..marked
            },
            20,
        )
        .unwrap();
        assert!(settled.origin_updates.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolve_conversation_id_detects_rebound_descriptor_immediately() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::process::CommandExt as _;
        use std::process::{Command, Stdio};

        let unique = format!(
            "herdr-agy-fd-rebind-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        let conv_dir = root.join("conversations");
        std::fs::create_dir_all(&conv_dir).unwrap();
        let conv_id = "11111111-2222-3333-4444-555555555555";
        let db_path = conv_dir.join(format!("{conv_id}.db"));
        std::fs::write(&db_path, b"").unwrap();

        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("exec 3< /dev/null; echo READY; read line; exec 3< \"$1\"; echo OPENED; read line")
            .arg("sh")
            .arg(&db_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let mut child = cmd.spawn().expect("spawn sh child");
        let child_pid = child.id();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());

        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "READY");

        // 1) Initial lookup sees fd 3 bound to /dev/null (no conversation DB).
        assert_eq!(resolve_conversation_id(Some(child_pid), None, None), None);

        // 2) Child rebinds the exact same fd 3 to the pre-existing conversation DB.
        writeln!(stdin, "open").unwrap();
        stdin.flush().unwrap();
        line.clear();
        stdout.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "OPENED");

        // 3) Immediate lookup must resolve without any stale negative-cache hit.
        let resolved = resolve_conversation_id(Some(child_pid), None, None);

        let _ = writeln!(stdin, "exit");
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&root);

        assert_eq!(
            resolved.as_deref(),
            Some(conv_id),
            "resolve_conversation_id must immediately pick up fd 3 rebound to a pre-existing DB"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolve_conversation_id_detects_live_process_switch_immediately() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::process::CommandExt as _;
        use std::process::{Command, Stdio};

        let unique = format!(
            "herdr-agy-fd-switch-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        let conv_dir = root.join("conversations");
        std::fs::create_dir_all(&conv_dir).unwrap();
        let conv_a = "aaaaaaaa-1111-2222-3333-444444444444";
        let conv_b = "bbbbbbbb-1111-2222-3333-444444444444";
        let db_a = conv_dir.join(format!("{conv_a}.db"));
        let db_b = conv_dir.join(format!("{conv_b}.db"));
        std::fs::write(&db_a, b"").unwrap();
        std::fs::write(&db_b, b"").unwrap();

        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("exec 3< \"$1\"; echo OPENED_A; read line; exec 3< \"$2\"; echo OPENED_B; read line")
            .arg("sh")
            .arg(&db_a)
            .arg(&db_b)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let mut child = cmd.spawn().expect("spawn sh child");
        let child_pid = child.id();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());

        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "OPENED_A");

        assert_eq!(
            resolve_conversation_id(Some(child_pid), None, None).as_deref(),
            Some(conv_a)
        );

        // Same live process closes A and opens B on fd 3.
        writeln!(stdin, "switch").unwrap();
        stdin.flush().unwrap();
        line.clear();
        stdout.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "OPENED_B");

        let resolved_b = resolve_conversation_id(Some(child_pid), None, None);

        let _ = writeln!(stdin, "exit");
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&root);

        assert_eq!(
            resolved_b.as_deref(),
            Some(conv_b),
            "same live process switching from DB A to DB B must resolve B immediately"
        );
    }

    #[cfg(unix)]
    #[test]
    fn agy_cache_read_preserves_posix_fcntl_locks_on_db_and_shm() {
        use std::process::Command;

        let dir = std::env::temp_dir().join(format!(
            "herdr-agy-posix-lock-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let make_user = |txt: &str| pb_len_delim(19, &pb_len_delim(2, txt.as_bytes()));

        // 1) Rollback journal (DELETE) mode: active reader holds POSIX fcntl lock on .db.
        let db_del = dir.join("delete-mode.db");
        let writer_del = Connection::open(&db_del).unwrap();
        writer_del
            .execute_batch(
                "PRAGMA journal_mode=DELETE;
                 CREATE TABLE trajectory_meta (trajectory_id TEXT PRIMARY KEY, cascade_id TEXT);
                 CREATE TABLE steps (
                     idx INTEGER PRIMARY KEY,
                     step_type INTEGER NOT NULL DEFAULT 0,
                     status INTEGER NOT NULL DEFAULT 0,
                     metadata BLOB,
                     error_details BLOB,
                     step_payload BLOB,
                     step_format INTEGER NOT NULL DEFAULT 0
                 );
                 CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);
                 INSERT INTO trajectory_meta (trajectory_id, cascade_id) VALUES ('t1', 'del');",
            )
            .unwrap();
        writer_del
            .execute(
                "INSERT INTO steps (idx, step_type, status, step_payload, step_format) VALUES (0, ?1, ?2, ?3, 0)",
                rusqlite::params![STEP_TYPE_USER_INPUT, STATUS_DONE, make_user("hello")],
            )
            .unwrap();
        drop(writer_del);

        // Warm cache first, then hold an active read transaction on a second connection.
        let req = PageRequest {
            guest: true,
            ..PageRequest::default()
        };
        let _ = read_page(&db_del, &req).unwrap();
        let reader_del = Connection::open_with_flags(
            &db_del,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        reader_del
            .execute_batch("BEGIN; SELECT COUNT(*) FROM steps;")
            .unwrap();

        let try_exclusive = |path: &Path| -> String {
            let py = [
                "import sqlite3, sys",
                "c = sqlite3.connect(sys.argv[1], timeout=0, isolation_level=None)",
                "try:",
                "    c.execute('BEGIN EXCLUSIVE')",
                "    c.execute('ROLLBACK')",
                "    print('OK')",
                "except sqlite3.OperationalError as e:",
                "    code = getattr(e, 'sqlite_errorcode', '')",
                "    print(f'SQLITE_ERR:{code}:{e}')",
            ]
            .join("\n");
            let out = Command::new("python3")
                .args(["-c", &py])
                .arg(path)
                .output()
                .expect("python3 must run");
            assert!(
                out.status.success(),
                "python3 probe must exit 0 (stderr={})",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        let baseline_del = try_exclusive(&db_del);
        assert!(
            baseline_del.starts_with("SQLITE_ERR:")
                && (baseline_del.contains("database is locked") || baseline_del.contains(":5:")),
            "baseline: active read transaction must fail external BEGIN EXCLUSIVE with SQLITE_BUSY, got {baseline_del:?}"
        );
        // Perform a warm read_page through the cache: must NOT drop reader_del's POSIX lock!
        let _ = read_page(&db_del, &req).unwrap();
        let after_warm_del = try_exclusive(&db_del);
        assert!(
            after_warm_del.starts_with("SQLITE_ERR:")
                && (after_warm_del.contains("database is locked")
                    || after_warm_del.contains(":5:")),
            "agy cache check must NOT release another connection's POSIX fcntl lock on .db, got {after_warm_del:?}"
        );
        drop(reader_del);
        let after_drop_del = try_exclusive(&db_del);
        assert_eq!(
            after_drop_del, "OK",
            "external BEGIN EXCLUSIVE must succeed once reader_del is dropped"
        );

        // 2) WAL mode: active reader holds POSIX fcntl read-mark lock on -shm.
        let db_wal = dir.join("wal-mode.db");
        let writer_wal = Connection::open(&db_wal).unwrap();
        writer_wal
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE trajectory_meta (trajectory_id TEXT PRIMARY KEY, cascade_id TEXT);
                 CREATE TABLE steps (
                     idx INTEGER PRIMARY KEY,
                     step_type INTEGER NOT NULL DEFAULT 0,
                     status INTEGER NOT NULL DEFAULT 0,
                     metadata BLOB,
                     error_details BLOB,
                     step_payload BLOB,
                     step_format INTEGER NOT NULL DEFAULT 0
                 );
                 CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);
                 INSERT INTO trajectory_meta (trajectory_id, cascade_id) VALUES ('t1', 'wal');",
            )
            .unwrap();
        writer_wal
            .execute(
                "INSERT INTO steps (idx, step_type, status, step_payload, step_format) VALUES (0, ?1, ?2, ?3, 0)",
                rusqlite::params![STEP_TYPE_USER_INPUT, STATUS_DONE, make_user("wal hello")],
            )
            .unwrap();

        let _ = read_page(&db_wal, &req).unwrap();
        let reader_wal = Connection::open_with_flags(
            &db_wal,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        reader_wal
            .execute_batch("BEGIN; SELECT COUNT(*) FROM steps;")
            .unwrap();

        let try_truncate_checkpoint = |path: &Path| -> (i64, i64, i64) {
            let py = [
                "import sqlite3, sys",
                "c = sqlite3.connect(sys.argv[1], timeout=0, isolation_level=None)",
                "r = c.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()",
                "print(f'CHECKPOINT:{r[0]}:{r[1]}:{r[2]}')",
            ]
            .join("\n");
            let out = Command::new("python3")
                .args(["-c", &py])
                .arg(path)
                .output()
                .expect("python3 must run");
            assert!(
                out.status.success(),
                "python3 wal_checkpoint probe must exit 0 (stderr={})",
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            let parts: Vec<&str> = stdout.trim().split(':').collect();
            assert_eq!(
                parts.len(),
                4,
                "unexpected wal_checkpoint probe output: {stdout:?}"
            );
            assert_eq!(parts[0], "CHECKPOINT");
            (
                parts[1].parse().unwrap(),
                parts[2].parse().unwrap(),
                parts[3].parse().unwrap(),
            )
        };
        let baseline_wal = try_truncate_checkpoint(&db_wal);
        assert_eq!(
            baseline_wal.0, 1,
            "baseline: active WAL reader must produce checkpoint_busy == 1, got {baseline_wal:?}"
        );
        let _ = read_page(&db_wal, &req).unwrap();
        let after_warm_wal = try_truncate_checkpoint(&db_wal);
        assert_eq!(
            after_warm_wal.0, 1,
            "agy cache check must NOT release another connection's POSIX fcntl lock on -shm, got {after_warm_wal:?}"
        );

        drop(reader_wal);
        let after_drop_wal = try_truncate_checkpoint(&db_wal);
        assert_eq!(
            after_drop_wal.0, 0,
            "wal_checkpoint(TRUNCATE) must succeed (checkpoint_busy == 0) after dropping reader_wal, got {after_drop_wal:?}"
        );
        drop(writer_wal);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agy_warm_wal_read_does_not_block_journal_mode_delete() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-agy-wal-delete-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("wal-switch.db");
        let make_user = |txt: &str| pb_len_delim(19, &pb_len_delim(2, txt.as_bytes()));
        {
            let writer = Connection::open(&db_path).unwrap();
            writer
                .execute_batch(
                    "PRAGMA journal_mode=WAL;
                     CREATE TABLE trajectory_meta (trajectory_id TEXT PRIMARY KEY, cascade_id TEXT);
                     CREATE TABLE steps (
                         idx INTEGER PRIMARY KEY,
                         step_type INTEGER NOT NULL DEFAULT 0,
                         status INTEGER NOT NULL DEFAULT 0,
                         metadata BLOB,
                         error_details BLOB,
                         step_payload BLOB,
                         step_format INTEGER NOT NULL DEFAULT 0
                     );
                     CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);
                     INSERT INTO trajectory_meta (trajectory_id, cascade_id) VALUES ('t1', 'wal-switch');",
                )
                .unwrap();
            writer
                .execute(
                    "INSERT INTO steps (idx, step_type, status, step_payload, step_format) VALUES (0, ?1, ?2, ?3, 0)",
                    rusqlite::params![STEP_TYPE_USER_INPUT, STATUS_DONE, make_user("hello wal")],
                )
                .unwrap();
        }

        let req = PageRequest {
            guest: true,
            ..PageRequest::default()
        };
        let _ = read_page(&db_path, &req).unwrap();
        let _ = read_page(&db_path, &req).unwrap();

        // Another connection must be able to switch journal_mode=DELETE immediately
        // with zero busy timeout (no idle WAL connection retained by the cache!).
        let switcher = Connection::open(&db_path).unwrap();
        switcher.busy_timeout(Duration::ZERO).unwrap();
        let mode: Result<String, _> =
            switcher.query_row("PRAGMA journal_mode=DELETE;", [], |row| row.get(0));
        drop(switcher);
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            mode.expect(
                "PRAGMA journal_mode=DELETE must not fail with SQLITE_BUSY after warm WAL read"
            )
            .to_ascii_lowercase(),
            "delete"
        );
    }

    #[test]
    fn agy_cache_detects_balanced_delete_backfill_and_same_status_rewrite() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-agy-backfill-rewrite-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("conv-backfill.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE trajectory_meta (trajectory_id TEXT PRIMARY KEY, cascade_id TEXT);
             CREATE TABLE steps (
                 idx INTEGER PRIMARY KEY,
                 step_type INTEGER NOT NULL DEFAULT 0,
                 status INTEGER NOT NULL DEFAULT 0,
                 metadata BLOB,
                 error_details BLOB,
                 step_payload BLOB,
                 step_format INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);
             CREATE INDEX idx_steps_status ON steps(status);
             INSERT INTO trajectory_meta (trajectory_id, cascade_id) VALUES ('t1', 'conv-backfill');",
        )
        .unwrap();

        let make_user = |txt: &str| pb_len_delim(19, &pb_len_delim(2, txt.as_bytes()));
        let make_planner = |txt: &str| pb_len_delim(20, &pb_len_delim(8, txt.as_bytes()));

        // Seed rows at idx = 0, 1, 3 (all STATUS_DONE).
        conn.execute(
            "INSERT INTO steps (idx, step_type, status, step_payload, step_format) VALUES (0, ?1, ?2, ?3, 0)",
            rusqlite::params![STEP_TYPE_USER_INPUT, STATUS_DONE, make_user("user-AAAA")],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO steps (idx, step_type, status, step_payload, step_format) VALUES (1, ?1, ?2, ?3, 0)",
            rusqlite::params![STEP_TYPE_PLANNER_RESPONSE, STATUS_DONE, make_planner("reply-one")],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO steps (idx, step_type, status, step_payload, step_format) VALUES (3, ?1, ?2, ?3, 0)",
            rusqlite::params![STEP_TYPE_PLANNER_RESPONSE, STATUS_DONE, make_planner("reply-three")],
        )
        .unwrap();

        let req = PageRequest {
            guest: true,
            ..PageRequest::default()
        };
        let _ = read_page(&db_path, &req).unwrap();

        // 1) Balanced delete + backfill in one transaction: delete idx=1, insert idx=2 with same status.
        conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
        conn.execute("DELETE FROM steps WHERE idx = 1", []).unwrap();
        conn.execute(
            "INSERT INTO steps (idx, step_type, status, step_payload, step_format) VALUES (2, ?1, ?2, ?3, 0)",
            rusqlite::params![STEP_TYPE_PLANNER_RESPONSE, STATUS_DONE, make_planner("reply-two")],
        )
        .unwrap();
        conn.execute_batch("COMMIT;").unwrap();

        let warm_after_backfill = read_page(&db_path, &req).unwrap();
        let fresh_after_backfill = read_page_uncached(&db_path, &req).unwrap();
        assert_eq!(
            warm_after_backfill, fresh_after_backfill,
            "balanced delete+backfill (delete idx=1, insert idx=2) must match fresh load"
        );

        // 2) Same-status, same-length payload rewrite on a completed row (idx=0).
        conn.execute(
            "UPDATE steps SET step_payload = ?1 WHERE idx = 0",
            rusqlite::params![make_user("user-BBBB")],
        )
        .unwrap();

        let warm_after_rewrite = read_page(&db_path, &req).unwrap();
        let fresh_after_rewrite = read_page_uncached(&db_path, &req).unwrap();
        assert_eq!(
            warm_after_rewrite, fresh_after_rewrite,
            "same-status same-length payload rewrite on completed row must match fresh load"
        );

        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agy_parent_pending_ask_not_blocked_while_page_snapshot_in_use() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-agy-unlock-snapshot-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("conv-unlock.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE trajectory_meta (trajectory_id TEXT PRIMARY KEY, cascade_id TEXT);
             CREATE TABLE steps (
                 idx INTEGER PRIMARY KEY,
                 step_type INTEGER NOT NULL DEFAULT 0,
                 status INTEGER NOT NULL DEFAULT 0,
                 metadata BLOB,
                 error_details BLOB,
                 step_payload BLOB,
                 step_format INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);
             INSERT INTO trajectory_meta (trajectory_id, cascade_id) VALUES ('t1', 'conv-unlock');",
        )
        .unwrap();
        let make_user = |txt: &str| pb_len_delim(19, &pb_len_delim(2, txt.as_bytes()));
        conn.execute(
            "INSERT INTO steps (idx, step_type, status, step_payload, step_format) VALUES (0, ?1, ?2, ?3, 0)",
            rusqlite::params![STEP_TYPE_USER_INPUT, STATUS_DONE, make_user("hello")],
        )
        .unwrap();

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let db_for_holder = db_path.clone();
        let holder = std::thread::spawn(move || {
            with_conversation(&db_for_holder, |_conv| {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(3));
                Ok(())
            })
            .unwrap();
        });

        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("holder thread should enter with_conversation callback");

        // While holder is parked inside the read callback (simulating slow page
        // assembly + child DB I/O), pending_ask on the SAME parent DB must NOT block!
        let db_for_ask = db_path.clone();
        let (ask_tx, ask_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = ask_tx.send(pending_ask(&db_for_ask));
        });
        let ask_res = ask_rx.recv_timeout(Duration::from_millis(500));
        let _ = release_tx.send(());
        holder.join().unwrap();
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);

        ask_res
            .expect("pending_ask must not block while another reader holds a conversation snapshot")
            .expect("pending_ask should succeed");
    }

    #[test]
    fn warm_and_incremental_agy_reads_avoid_full_redecode() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-agy-incr-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("conv-incr-1.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE trajectory_meta (trajectory_id TEXT PRIMARY KEY, cascade_id TEXT);
             CREATE TABLE steps (
                 idx INTEGER PRIMARY KEY,
                 step_type INTEGER NOT NULL DEFAULT 0,
                 status INTEGER NOT NULL DEFAULT 0,
                 metadata BLOB,
                 error_details BLOB,
                 step_payload BLOB,
                 step_format INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);
             CREATE INDEX idx_steps_status ON steps(status);
             INSERT INTO trajectory_meta (trajectory_id, cascade_id) VALUES ('t1', 'conv-incr-1');",
        )
        .unwrap();

        let make_user_payload = |txt: &str| pb_len_delim(19, &pb_len_delim(2, txt.as_bytes()));
        let make_planner_payload = |txt: &str| pb_len_delim(20, &pb_len_delim(8, txt.as_bytes()));
        for i in 0..10i64 {
            let payload = if i % 2 == 0 {
                make_user_payload(&format!("user {i}"))
            } else {
                make_planner_payload(&format!("reply {i}"))
            };
            let step_type = if i % 2 == 0 {
                STEP_TYPE_USER_INPUT
            } else {
                STEP_TYPE_PLANNER_RESPONSE
            };
            conn.execute(
                "INSERT INTO steps (idx, step_type, status, step_payload, step_format) VALUES (?1, ?2, ?3, ?4, 0)",
                rusqlite::params![i, step_type, STATUS_DONE, payload],
            )
            .unwrap();
        }
        // Step 10: a running planner step that will transition to DONE later.
        conn.execute(
            "INSERT INTO steps (idx, step_type, status, step_payload, step_format) VALUES (10, ?1, ?2, ?3, 0)",
            rusqlite::params![STEP_TYPE_PLANNER_RESPONSE, STATUS_RUNNING, make_planner_payload("working...")],
        )
        .unwrap();

        // 1) Cold read decodes all 11 steps.
        AGY_STEP_DECODES.with(|d| d.set(0));
        let p1 = read_page(&db_path, &PageRequest::default()).unwrap();
        let cold_decodes = AGY_STEP_DECODES.with(|d| d.get());
        assert_eq!(cold_decodes, 11);

        // 2) Warm unchanged read must decode 0 steps.
        AGY_STEP_DECODES.with(|d| d.set(0));
        let p2 = read_page(&db_path, &PageRequest::default()).unwrap();
        let warm_decodes = AGY_STEP_DECODES.with(|d| d.get());
        assert_eq!(p1, p2);
        assert_eq!(
            warm_decodes, 0,
            "unchanged agy DB must hit cache with 0 step decodes, got {warm_decodes}"
        );

        // 3) Update step 10 to DONE and append step 11 -> incremental read must decode <= 2 steps
        //    and share unchanged steps via Arc::ptr_eq (zero deep cloning).
        let snap_before = load_conversation_snapshot(&db_path).unwrap();
        conn.execute(
            "UPDATE steps SET status = ?1, step_payload = ?2 WHERE idx = 10",
            rusqlite::params![STATUS_DONE, make_planner_payload("finished step 10")],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO steps (idx, step_type, status, step_payload, step_format) VALUES (11, ?1, ?2, ?3, 0)",
            rusqlite::params![STEP_TYPE_USER_INPUT, STATUS_DONE, make_user_payload("follow up")],
        )
        .unwrap();

        AGY_STEP_DECODES.with(|d| d.set(0));
        let p3 = read_page(&db_path, &PageRequest::default()).unwrap();
        let incr_decodes = AGY_STEP_DECODES.with(|d| d.get());
        let snap_after = load_conversation_snapshot(&db_path).unwrap();
        assert!(
            incr_decodes <= 2,
            "incremental agy update must decode only changed/new steps (<= 2), got {incr_decodes}"
        );
        for i in 0..10 {
            assert!(
                Arc::ptr_eq(&snap_before.steps[i], &snap_after.steps[i]),
                "unchanged step {i} must share Arc<CachedDecodedStep> across snapshots"
            );
        }
        assert!(
            !Arc::ptr_eq(&snap_before.steps[10], &snap_after.steps[10]),
            "updated step 10 must have a fresh Arc<CachedDecodedStep>"
        );
        assert!(p3.entries.iter().any(
            |e| matches!(e, TranscriptEntry::Reply { text, .. } if text == "finished step 10")
        ));
        assert!(p3
            .entries
            .iter()
            .any(|e| matches!(e, TranscriptEntry::User { text, .. } if text == "follow up")));

        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agy_incremental_cache_handles_compaction_deletes_replacement_and_concurrency() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-agy-edge-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_a = dir.join("conv-a.db");
        let db_b = dir.join("conv-b.db");

        let init_db = |path: &Path, cid: &str| {
            let conn = Connection::open(path).unwrap();
            conn.execute_batch(&format!(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE trajectory_meta (trajectory_id TEXT PRIMARY KEY, cascade_id TEXT);
                 CREATE TABLE steps (
                     idx INTEGER PRIMARY KEY,
                     step_type INTEGER NOT NULL DEFAULT 0,
                     status INTEGER NOT NULL DEFAULT 0,
                     metadata BLOB,
                     error_details BLOB,
                     step_payload BLOB,
                     step_format INTEGER NOT NULL DEFAULT 0
                 );
                 CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);
                 CREATE INDEX idx_steps_status ON steps(status);
                 INSERT INTO trajectory_meta (trajectory_id, cascade_id) VALUES ('t1', '{cid}');"
            ))
            .unwrap();
            conn
        };

        let make_user = |txt: &str| pb_len_delim(19, &pb_len_delim(2, txt.as_bytes()));
        let make_planner = |txt: &str| pb_len_delim(20, &pb_len_delim(8, txt.as_bytes()));

        let conn_a = init_db(&db_a, "conv-a");
        for i in 0..6i64 {
            let (st, payload) = if i % 2 == 0 {
                (STEP_TYPE_USER_INPUT, make_user(&format!("u{i}")))
            } else {
                (STEP_TYPE_PLANNER_RESPONSE, make_planner(&format!("p{i}")))
            };
            conn_a
                .execute(
                    "INSERT INTO steps (idx, step_type, status, step_payload, step_format) VALUES (?1, ?2, ?3, ?4, 0)",
                    rusqlite::params![i, st, STATUS_DONE, payload],
                )
                .unwrap();
        }
        let conn_b = init_db(&db_b, "conv-b");
        conn_b
            .execute(
                "INSERT INTO steps (idx, step_type, status, step_payload, step_format) VALUES (0, ?1, ?2, ?3, 0)",
                rusqlite::params![STEP_TYPE_USER_INPUT, STATUS_DONE, make_user("hello b")],
            )
            .unwrap();

        // 1) Concurrency: holding db_a's per-DB mutex must NOT block reading db_b.
        let _ = read_page(&db_a, &PageRequest::default()).unwrap();
        let slot_a = cached_conversation_slot(&db_a);
        let guard_a = slot_a.lock().unwrap();
        let db_b_clone = db_b.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let res = read_page(&db_b_clone, &PageRequest::default());
            let _ = tx.send(res.map(|p| p.entries.len()));
        });
        let count_b = rx
            .recv_timeout(Duration::from_millis(500))
            .expect("reading agy DB B must not block while DB A's slot mutex is held")
            .expect("DB B read should succeed");
        assert_eq!(count_b, 1);
        drop(guard_a);

        // 2) Compaction (status 3 -> 5 on earlier rows) falls back cleanly to full reload.
        conn_a
            .execute("UPDATE steps SET status = 5 WHERE idx <= 3", [])
            .unwrap();
        let p_compacted = read_page(&db_a, &PageRequest::default()).unwrap();
        let p_fresh = read_page_uncached(&db_a, &PageRequest::default()).unwrap();
        assert_eq!(p_compacted, p_fresh);

        // 3) Row deletion falls back cleanly to full reload.
        conn_a
            .execute("DELETE FROM steps WHERE idx = 5", [])
            .unwrap();
        let p_deleted = read_page(&db_a, &PageRequest::default()).unwrap();
        let p_deleted_fresh = read_page_uncached(&db_a, &PageRequest::default()).unwrap();
        assert_eq!(p_deleted, p_deleted_fresh);

        // 4) DB file replacement (atomic rename / new inode) reloads cleanly.
        drop(conn_a);
        drop(conn_b);
        let db_repl = dir.join("conv-a-new.db");
        let conn_repl = init_db(&db_repl, "conv-a");
        conn_repl
            .execute(
                "INSERT INTO steps (idx, step_type, status, step_payload, step_format) VALUES (0, ?1, ?2, ?3, 0)",
                rusqlite::params![STEP_TYPE_USER_INPUT, STATUS_DONE, make_user("replaced db")],
            )
            .unwrap();
        drop(conn_repl);
        let _ = std::fs::remove_file(wal_path_for(&db_a));
        let mut shm_os = db_a.as_os_str().to_os_string();
        shm_os.push("-shm");
        let _ = std::fs::remove_file(PathBuf::from(shm_os));
        std::fs::rename(&db_repl, &db_a).unwrap();
        let p_replaced = read_page(&db_a, &PageRequest::default()).unwrap();
        let p_replaced_fresh = read_page_uncached(&db_a, &PageRequest::default()).unwrap();
        assert_eq!(p_replaced, p_replaced_fresh);
        assert!(p_replaced
            .entries
            .iter()
            .any(|e| matches!(e, TranscriptEntry::User { text, .. } if text == "replaced db")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agy_incremental_cache_seeded_property_fuzz() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-agy-fuzz-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("conv-fuzz.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE trajectory_meta (trajectory_id TEXT PRIMARY KEY, cascade_id TEXT);
             CREATE TABLE steps (
                 idx INTEGER PRIMARY KEY,
                 step_type INTEGER NOT NULL DEFAULT 0,
                 status INTEGER NOT NULL DEFAULT 0,
                 metadata BLOB,
                 error_details BLOB,
                 step_payload BLOB,
                 step_format INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);
             CREATE INDEX idx_steps_status ON steps(status);
             INSERT INTO trajectory_meta (trajectory_id, cascade_id) VALUES ('t1', 'conv-fuzz');",
        )
        .unwrap();

        let make_user = |txt: &str| pb_len_delim(19, &pb_len_delim(2, txt.as_bytes()));
        let make_planner = |txt: &str| pb_len_delim(20, &pb_len_delim(8, txt.as_bytes()));
        let make_shell_tool = |cmd: &str, out: &str| {
            let mut kv = pb_len_delim(1, b"CommandLine");
            kv.extend(pb_len_delim(2, cmd.as_bytes()));
            let mut generic = pb_len_delim(1, &kv);
            if !out.is_empty() {
                let res = pb_len_delim(1, out.as_bytes());
                generic.extend(pb_len_delim(2, &res));
            }
            let mut tc = pb_len_delim(1, b"call-1");
            tc.extend(pb_len_delim(2, b"run_command"));
            let meta = pb_len_delim(4, &tc);
            (meta, pb_len_delim(140, &generic))
        };

        let mut rng: u64 = 0xdead_beef_c0ff_ee01;
        let mut next_u64 = || -> u64 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        let is_mutable_step_status = |status: i64| {
            matches!(
                status,
                0 | STATUS_PENDING | STATUS_RUNNING | STATUS_GENERATING | STATUS_WAITING
            )
        };
        let mut next_idx: i64 = 0;
        let mut live_running: Vec<(i64, i64)> = Vec::new();
        let mut model_idx: i64 = 0;

        for iter in 0..250u32 {
            let op = next_u64() % 100;
            if op < 55 {
                // Append a new step (user, planner, or shell tool; sometimes running/generating).
                let kind = next_u64() % 4;
                let idx = next_idx;
                next_idx += 1;
                match kind {
                    0 => {
                        conn.execute(
                            "INSERT INTO steps (idx, step_type, status, step_payload, step_format) VALUES (?1, ?2, ?3, ?4, 0)",
                            rusqlite::params![idx, STEP_TYPE_USER_INPUT, STATUS_DONE, make_user(&format!("prompt {iter}"))],
                        )
                        .unwrap();
                    }
                    1 => {
                        let status = if next_u64() % 2 == 0 {
                            STATUS_GENERATING
                        } else {
                            STATUS_DONE
                        };
                        conn.execute(
                            "INSERT INTO steps (idx, step_type, status, step_payload, step_format) VALUES (?1, ?2, ?3, ?4, 0)",
                            rusqlite::params![idx, STEP_TYPE_PLANNER_RESPONSE, status, make_planner(&format!("reply {iter}"))],
                        )
                        .unwrap();
                        if is_mutable_step_status(status) {
                            live_running.push((idx, STEP_TYPE_PLANNER_RESPONSE));
                        }
                    }
                    2 => {
                        let status = if next_u64() % 2 == 0 {
                            STATUS_RUNNING
                        } else {
                            STATUS_DONE
                        };
                        let pr = (next_u64() % 8) + 1;
                        let out_text = if status == STATUS_DONE {
                            format!("https://github.com/o/r/pull/{pr}")
                        } else {
                            String::new()
                        };
                        let (meta, payload) =
                            make_shell_tool(&format!("gh pr checks {pr} --repo o/r"), &out_text);
                        conn.execute(
                            "INSERT INTO steps (idx, step_type, status, metadata, step_payload, step_format) VALUES (?1, ?2, ?3, ?4, ?5, 0)",
                            rusqlite::params![idx, STEP_TYPE_GENERIC, status, meta, payload],
                        )
                        .unwrap();
                        if is_mutable_step_status(status) {
                            live_running.push((idx, STEP_TYPE_GENERIC));
                        }
                    }
                    _ => {
                        conn.execute(
                            "INSERT INTO steps (idx, step_type, status, step_payload, step_format) VALUES (?1, ?2, ?3, ?4, 1)",
                            rusqlite::params![idx, STEP_TYPE_EPHEMERAL, STATUS_DONE, Vec::<u8>::new()],
                        )
                        .unwrap();
                    }
                }
            } else if op < 80 && !live_running.is_empty() {
                // Transition an in-progress step to terminal (or updated running payload).
                let pick = (next_u64() as usize) % live_running.len();
                let (idx, stype) = live_running[pick];
                let new_status = match next_u64() % 4 {
                    0 => STATUS_DONE,
                    1 => STATUS_ERROR,
                    2 => STATUS_CANCELED,
                    _ => STATUS_WAITING,
                };
                if stype == STEP_TYPE_PLANNER_RESPONSE {
                    conn.execute(
                        "UPDATE steps SET status = ?1, step_payload = ?2 WHERE idx = ?3",
                        rusqlite::params![
                            new_status,
                            make_planner(&format!("updated {iter}")),
                            idx
                        ],
                    )
                    .unwrap();
                } else {
                    let pr = (next_u64() % 8) + 1;
                    let (meta, payload) = make_shell_tool(
                        &format!("gh pr checks {pr} --repo o/r"),
                        &format!("https://github.com/o/r/pull/{pr}"),
                    );
                    conn.execute(
                        "UPDATE steps SET status = ?1, metadata = ?2, step_payload = ?3 WHERE idx = ?4",
                        rusqlite::params![new_status, meta, payload, idx],
                    )
                    .unwrap();
                }
                if !is_mutable_step_status(new_status) {
                    live_running.swap_remove(pick);
                }
            } else if op < 90 && next_idx > 2 {
                // Compaction: archive older DONE steps to status 5.
                let cutoff = (next_u64() as i64) % next_idx;
                conn.execute(
                    "UPDATE steps SET status = 5 WHERE idx <= ?1 AND status = ?2",
                    rusqlite::params![cutoff, STATUS_DONE],
                )
                .unwrap();
            } else if op < 95 && next_idx > 2 {
                // Occasional row deletion (must fail-safe to full reload).
                let victim = (next_u64() as i64) % next_idx;
                conn.execute("DELETE FROM steps WHERE idx = ?1", [victim])
                    .unwrap();
                live_running.retain(|(i, _)| *i != victim);
            } else {
                // Model switch in gen_metadata.
                let label = format!("Gemini Model {} (High)", iter % 5);
                let f1 = pb_len_delim(21, label.as_bytes());
                conn.execute(
                    "INSERT INTO gen_metadata (idx, data) VALUES (?1, ?2)",
                    rusqlite::params![model_idx, pb_len_delim(1, &f1)],
                )
                .unwrap();
                model_idx += 1;
            }

            // Suppress live GitHub API requests during the 250-iteration fuzz
            // test, and compare `collect_ci_mentions` directly against an
            // uncached full load.
            struct SuppressCiGuard;
            impl Drop for SuppressCiGuard {
                fn drop(&mut self) {
                    TEST_SUPPRESS_CI_CHECKS.with(|flag| flag.set(false));
                }
            }
            TEST_SUPPRESS_CI_CHECKS.with(|flag| flag.set(true));
            let _suppress_ci = SuppressCiGuard;
            let req = PageRequest::default();
            let cached_page = read_page(&db_path, &req).unwrap();
            let fresh_page = read_page_uncached(&db_path, &req).unwrap();
            assert_eq!(
                cached_page, fresh_page,
                "iter {iter}: cached vs uncached Page mismatch"
            );

            let cached_ci = with_conversation(&db_path, |c| Ok(c.collect_ci_mentions())).unwrap();
            let fresh_ci = {
                let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
                let ro = Connection::open_with_flags(&db_path, flags).unwrap();
                let sid = load_session_id(&ro, &db_path);
                let model = load_conversation_model(&ro);
                let conv = load_conversation_from_conn(&ro, sid, model, None).unwrap();
                conv.collect_ci_mentions()
            };
            assert_eq!(
                cached_ci, fresh_ci,
                "iter {iter}: cached vs uncached agy CI mentions mismatch"
            );

            // Immediate warm re-read with no DB changes must decode 0 steps!
            AGY_STEP_DECODES.with(|d| d.set(0));
            let warm_page = read_page(&db_path, &req).unwrap();
            let warm_decodes = AGY_STEP_DECODES.with(|d| d.get());
            assert_eq!(
                warm_decodes, 0,
                "iter {iter}: warm agy read decoded {warm_decodes} steps"
            );
            assert_eq!(warm_page, cached_page);
        }

        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agy_review_request_sync_and_async_watch_cmd_populates_reviews_and_background_work() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-agy-reviews-{}",
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let conv_id = "35f5d122-ebc6-4972-aec6-011253f2bb08";
        let db_path = dir.join(format!("{conv_id}.db"));
        {
            let conn = init_agy_db(&db_path, conv_id);
            insert_user_step(&conn, 0, "u0", 1_000, "Open PR and request review");
            // 1) Sync `run_command` like anysandbox-agy step 5819 (full output with both `run:` and `watch:`).
            insert_tool_step(
                &conn,
                1,
                "g1",
                "c1",
                "run_command",
                STATUS_DONE,
                2_000,
                Some(2_500),
                &serde_json::json!({
                    "CommandLine": "gitmoot review request --repo jerryfane/anysandbox --pr 266 --head-sha a3b77a81703629d167e6f9befd4929e40310d39a --org-role anysandbox-agy"
                }),
                Some("Command exited with code 0.\n\nCommand output:\nstate: dispatched\r\nrun: local-review-agy-sync-test-1 (queued)\r\nwatch: gitmoot run watch local-review-agy-sync-test-1\r\n"),
            );
            // 2) Backgrounded `run_command` whose step result only says it was backgrounded,
            //    while the `task_notification` ephemeral step carries only `watch: gitmoot run watch <id>`.
            insert_tool_step(
                &conn,
                2,
                "g2",
                "c2",
                "run_command",
                STATUS_DONE,
                3_000,
                Some(3_100),
                &serde_json::json!({
                    "CommandLine": "gitmoot review request --repo jerryfane/anysandbox --pr 267 --head b4c88b92 2>&1 | tail -2"
                }),
                Some("Tool is running as a background task with task id: 35f5d122-ebc6-4972-aec6-011253f2bb08/task-2"),
            );
            let eph_meta = encode_meta("e3", 3_500, Some(3_500), None);
            let mut f114 = Vec::new();
            let eph_body = format!(
                "[Message] timestamp=2026-12-10T14:31:21Z sender={conv_id}/task-2 priority=MESSAGE_PRIORITY_HIGH content=Task id \"{conv_id}/task-2\" finished with result:\nCommand exited with code 0.\n\nCommand output:\nnotify: awaited fact wake\nwatch: gitmoot run watch local-review-agy-async-test-2\n"
            );
            f114.extend(pb_len_delim(1, eph_body.as_bytes()));
            f114.extend(pb_len_delim(3, b"task_notification"));
            let mut eph_payload = pb_len_delim(5, &eph_meta);
            eph_payload.extend(pb_len_delim(114, &f114));
            conn.execute(
                "INSERT INTO steps (idx, step_format, step_type, status, metadata, step_payload) \
                 VALUES (?1, 0, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    3i64,
                    STEP_TYPE_EPHEMERAL,
                    STATUS_DONE,
                    eph_meta,
                    eph_payload
                ],
            )
            .unwrap();
            // 3) Unrelated `echo` command printing `watch: gitmoot run watch ...` must be ignored.
            insert_tool_step(
                &conn,
                4,
                "g4",
                "c4",
                "run_command",
                STATUS_DONE,
                4_000,
                Some(4_100),
                &serde_json::json!({ "CommandLine": "echo hi" }),
                Some("watch: gitmoot run watch local-review-ignored-echo\n"),
            );
        }

        let page = read_page(&db_path, &PageRequest::default()).unwrap();
        let reviews = page
            .reviews
            .as_ref()
            .expect("agy page must populate reviews");
        let ids: Vec<&str> = reviews.iter().map(|r| r.run_id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "local-review-agy-async-test-2",
                "local-review-agy-sync-test-1"
            ]
        );
        let sync_rev = reviews
            .iter()
            .find(|r| r.run_id == "local-review-agy-sync-test-1")
            .unwrap();
        assert_eq!(sync_rev.repo.as_deref(), Some("jerryfane/anysandbox"));
        assert_eq!(sync_rev.pull_request, Some(266));
        assert_eq!(
            sync_rev.head_sha.as_deref(),
            Some("a3b77a81703629d167e6f9befd4929e40310d39a")
        );
        let async_rev = reviews
            .iter()
            .find(|r| r.run_id == "local-review-agy-async-test-2")
            .unwrap();
        assert_eq!(async_rev.repo.as_deref(), Some("jerryfane/anysandbox"));
        assert_eq!(async_rev.pull_request, Some(267));
        assert_eq!(async_rev.head_sha.as_deref(), Some("b4c88b92"));

        // Production `background_work_with` with a deterministic runner must
        // count running reviews directly (not via `bg.unresolved` from CI checks).
        struct FakeSyncAsyncRunner;
        impl super::super::gitmoot_reviews::Runner for FakeSyncAsyncRunner {
            fn run(&self, args: &[&str], _timeout: Duration) -> std::io::Result<Vec<u8>> {
                match args {
                    ["run", "show", "local-review-agy-sync-test-1", "--json"] => {
                        Ok(serde_json::json!({
                            "run": {
                                "ID": "local-review-agy-sync-test-1",
                                "Type": "review",
                                "State": "succeeded",
                                "Payload": "{}",
                                "UpdatedAt": "2026-12-10 14:31:25"
                            }
                        })
                        .to_string()
                        .into_bytes())
                    }
                    ["run", "show", "local-review-agy-async-test-2", "--json"] => {
                        Ok(serde_json::json!({
                            "run": {
                                "ID": "local-review-agy-async-test-2",
                                "Type": "review",
                                "State": "running",
                                "Payload": "{}",
                                "UpdatedAt": "2026-12-10 14:31:25"
                            }
                        })
                        .to_string()
                        .into_bytes())
                    }
                    _ => Err(std::io::Error::other("unexpected call")),
                }
            }
        }
        let gm = Arc::new(super::super::gitmoot_reviews::Gitmoot::new(
            Box::new(FakeSyncAsyncRunner),
            dir.join("exports"),
            Some("dev2306".to_owned()),
            false,
        ));
        let bg = background_work_with(&db_path, &gm).unwrap();
        assert_eq!(
            bg.work.reviews, 1,
            "agy production background_work must count the 1 running review directly: {bg:?}"
        );

        // Unrequested run_id is still rejected with ReviewNotFound.
        let unrequested = read_page(
            &db_path,
            &PageRequest {
                review: Some("local-review-not-ours".to_owned()),
                ..PageRequest::default()
            },
        );
        assert!(matches!(unrequested, Err(TranscriptError::ReviewNotFound)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agy_review_running_count_and_review_page_round_trip() {
        struct FakeAgyReviewRunner;
        impl super::super::gitmoot_reviews::Runner for FakeAgyReviewRunner {
            fn run(&self, args: &[&str], _timeout: Duration) -> std::io::Result<Vec<u8>> {
                match args {
                    ["run", "show", "local-review-agy-live-1", "--json"] => Ok(serde_json::json!({
                        "run": {
                            "ID": "local-review-agy-live-1",
                            "Type": "review",
                            "State": "running",
                            "Payload": serde_json::json!({
                                "repo": "jerryfane/anysandbox",
                                "pull_request": 266,
                                "head_sha": "a3b77a81",
                                "exec_backend": "local"
                            })
                            .to_string(),
                            "Model": "openai-codex/gpt-6.2-sol",
                            "Reviewer": "anysandbox-review-sol",
                            "UpdatedAt": "2026-12-10 14:31:25"
                        }
                    })
                    .to_string()
                    .into_bytes()),
                    ["run", "transcript", "local-review-agy-live-1", "--export", "jsonl"] => {
                        let raw = serde_json::json!({
                            "type": "message_end",
                            "message": {
                                "role": "assistant",
                                "content": [{"type": "text", "text": "Reviewing PR #266 migration 0030"}],
                                "timestamp": 1_796_913_085_000u64,
                                "stopReason": "stop",
                                "api": "x", "provider": "x", "model": "x",
                                "usage": {"input": 1, "output": 1}
                            }
                        });
                        let line = serde_json::json!({"kind": "raw", "text": raw.to_string()});
                        Ok(format!("{line}\n").into_bytes())
                    }
                    _ => Err(std::io::Error::other("unexpected call")),
                }
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "herdr-agy-review-live-{}",
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let conv_id = "44444444-4444-4444-8444-444444444444";
        let db_path = dir.join(format!("{conv_id}.db"));
        {
            let conn = init_agy_db(&db_path, conv_id);
            insert_user_step(&conn, 0, "u0", 1_000, "Request L3 review");
            insert_tool_step(
                &conn,
                1,
                "g1",
                "c1",
                "run_command",
                STATUS_DONE,
                2_000,
                Some(2_500),
                &serde_json::json!({
                    "CommandLine": "gitmoot review request --repo jerryfane/anysandbox --pr 266 --head-sha a3b77a81"
                }),
                Some("watch: gitmoot run watch local-review-agy-live-1\n"),
            );
        }

        let gm = Arc::new(super::super::gitmoot_reviews::Gitmoot::new(
            Box::new(FakeAgyReviewRunner),
            dir.join("exports"),
            Some("dev2306".to_owned()),
            false,
        ));
        // Production background_work entry point must directly report work.reviews == 1.
        let bg = background_work_with(&db_path, &gm).unwrap();
        assert_eq!(bg.work.reviews, 1);

        let (requests, newest_prompt, newest_ms) =
            with_conversation(&db_path, |conv| Ok(conv.collect_review_requests())).unwrap();
        let (listed, _) = super::super::gitmoot_reviews::select_reviews_with(
            &gm,
            requests,
            newest_prompt,
            newest_ms,
        );
        let listed = listed.expect("running review must be listed");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].run_id, "local-review-agy-live-1");
        assert_eq!(
            listed[0].status,
            crate::api::schema::TranscriptReviewStatus::Running
        );
        assert!(listed[0].has_transcript);

        // Normal page listing through `read_page_uncounted_with` must also use
        // the injected Gitmoot instance consistently (not the global default).
        let normal_page = read_page_uncounted_with(&db_path, &PageRequest::default(), &gm).unwrap();
        assert_eq!(normal_page.background_work.work.reviews, 1);
        let page_reviews = normal_page
            .reviews
            .as_deref()
            .expect("normal page listing must include injected runner's running review");
        assert_eq!(page_reviews.len(), 1);
        assert_eq!(page_reviews[0].run_id, "local-review-agy-live-1");
        assert_eq!(
            page_reviews[0].status,
            crate::api::schema::TranscriptReviewStatus::Running
        );

        // Opening the review conversation transcript goes through agy's
        // ownership-checked production path (`read_page_uncounted_with`).
        let rev_page = read_page_uncounted_with(
            &db_path,
            &PageRequest {
                review: Some("local-review-agy-live-1".to_owned()),
                limit: Some(20),
                ..PageRequest::default()
            },
            &gm,
        )
        .unwrap();
        assert!(!rev_page.entries.is_empty());
        assert!(rev_page.subagents.is_none());
        assert!(rev_page.pending_ask.is_none());

        // Foreign run_id must be rejected by the same checked production path.
        let foreign = read_page_uncounted_with(
            &db_path,
            &PageRequest {
                review: Some("local-review-not-requested-here".to_owned()),
                limit: Some(20),
                ..PageRequest::default()
            },
            &gm,
        );
        assert!(matches!(foreign, Err(TranscriptError::ReviewNotFound)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The live conversation is the one presence lock among open files,
    /// whatever other `.db` files (subagents) are open beside it; else the
    /// one open `.db`. Two of either name no conversation.
    #[test]
    fn agy_live_evidence_names_one_conversation_or_none() {
        let app = Path::new("/data/agy");
        let db = |id: &str| app.join("conversations").join(format!("{id}.db"));
        let lock = |id: &str| app.join("presence").join(format!("{id}.lock"));
        let evidence = |paths: &[PathBuf]| OpenDbEvidence::from_paths(paths);

        let root_and_child = evidence(&[db("child"), lock("root"), db("root")]);
        assert_eq!(
            sole_locked_conversation(&root_and_child),
            Some(Some(db("root")))
        );
        let lock_only = evidence(&[db("child"), lock("root")]);
        assert_eq!(sole_locked_conversation(&lock_only), Some(Some(db("root"))));
        let two_locks = evidence(&[lock("a"), lock("b"), db("a")]);
        assert_eq!(sole_locked_conversation(&two_locks), Some(None));

        let one_open = evidence(&[db("a"), app.join("conversations").join("a.db-wal")]);
        assert_eq!(sole_locked_conversation(&one_open), None);
        assert_eq!(sole_open_conversation(&one_open), Some(Some(db("a"))));
        let two_open = evidence(&[db("a"), db("b")]);
        assert_eq!(sole_open_conversation(&two_open), Some(None));
        assert_eq!(sole_open_conversation(&evidence(&[])), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn agy_resolve_db_path_prefers_live_open_fd_and_lock_over_stale_reported_id() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::process::CommandExt as _;
        use std::process::{Command, Stdio};

        let unique = format!(
            "herdr-agy-stale-report-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        let conv_dir = root.join("conversations");
        let pres_dir = root.join("presence");
        std::fs::create_dir_all(&conv_dir).unwrap();
        std::fs::create_dir_all(&pres_dir).unwrap();

        let old_id = "11111111-1111-4111-8111-111111111111";
        let live_id = "22222222-2222-4222-8222-222222222222";
        let old_db = conv_dir.join(format!("{old_id}.db"));
        let live_db = conv_dir.join(format!("{live_id}.db"));
        let live_lock = pres_dir.join(format!("{live_id}.lock"));
        let old_brain_path = root
            .join("brain")
            .join(old_id)
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");

        // Populate old.db with a review request and live.db with none.
        {
            let conn = init_agy_db(&old_db, old_id);
            insert_user_step(&conn, 0, "u0", 1_000, "Old review turn");
            insert_tool_step(
                &conn,
                1,
                "g1",
                "c1",
                "run_command",
                STATUS_DONE,
                2_000,
                Some(2_100),
                &serde_json::json!({
                    "CommandLine": "gitmoot review request --repo owner/repo --pr 10 --head-sha aaaaaaaa"
                }),
                Some("run: local-review-stale-old-1 (queued)\n"),
            );
        }
        {
            let conn = init_agy_db(&live_db, live_id);
            insert_user_step(&conn, 0, "u0", 3_000, "New live turn without reviews");
        }
        std::fs::write(&live_lock, b"lock").unwrap();

        // Spawn a live process holding open FDs to live.db and presence/live.lock (NOT old.db).
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("exec 3< \"$1\"; exec 4< \"$2\"; echo READY; read line")
            .arg("sh")
            .arg(&live_db)
            .arg(&live_lock)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let mut child = cmd.spawn().expect("spawn sh child");
        let child_pid = child.id();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());

        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "READY");

        let resolved = resolve_db_path(Some(child_pid), Some(old_id), Some(&old_brain_path));

        let _ = writeln!(stdin, "exit");
        let _ = child.kill();
        let _ = child.wait();

        assert_eq!(
            resolved.as_deref(),
            Some(live_db.as_path()),
            "live open DB + presence lock must beat stale reported session id/path"
        );
        let resolved_path = resolved.unwrap();
        let review_access = read_page(
            &resolved_path,
            &PageRequest {
                review: Some("local-review-stale-old-1".to_owned()),
                ..PageRequest::default()
            },
        );
        assert!(
            matches!(review_access, Err(TranscriptError::ReviewNotFound)),
            "stale old conversation's review must not be authorized on live conversation"
        );
        let bg = background_work(&resolved_path).unwrap();
        assert_eq!(bg.work.reviews, 0);
        assert_eq!(bg.unresolved.total(), 0);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn agy_resolve_db_path_keeps_reported_root_over_unrelated_unlocked_child_db() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::process::CommandExt as _;
        use std::process::{Command, Stdio};

        let unique = format!(
            "herdr-agy-unlocked-child-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        let conv_dir = root.join("conversations");
        let pres_dir = root.join("presence");
        std::fs::create_dir_all(&conv_dir).unwrap();
        std::fs::create_dir_all(&pres_dir).unwrap();

        let root_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let child_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let root_db = conv_dir.join(format!("{root_id}.db"));
        let child_db = conv_dir.join(format!("{child_id}.db"));
        let root_brain_path = root
            .join("brain")
            .join(root_id)
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");

        {
            let conn = init_agy_db(&root_db, root_id);
            insert_user_step(&conn, 0, "u0", 1_000, "Root conversation");
        }
        {
            let conn = init_agy_db(&child_db, child_id);
            insert_user_step(&conn, 0, "u0", 2_000, "Subagent child conversation");
        }

        // Spawn a live process holding ONLY an unlocked FD to the subagent child DB
        // (neither root.db nor any presence lock is open).
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("exec 3< \"$1\"; echo READY; read line")
            .arg("sh")
            .arg(&child_db)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let mut child = cmd.spawn().expect("spawn sh child");
        let child_pid = child.id();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());

        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "READY");

        let resolved = resolve_db_path(Some(child_pid), Some(root_id), Some(&root_brain_path));
        let resolved_live = resolve_live_db_path(Some(child_pid));
        // Without a reported root id, the unlocked open DB FD fallback still works.
        let resolved_unreported = resolve_db_path(Some(child_pid), None, None);

        let _ = writeln!(stdin, "exit");
        let _ = child.kill();
        let _ = child.wait();

        assert_eq!(
            resolved.as_deref(),
            Some(root_db.as_path()),
            "reported root DB on disk must outrank an unrelated unlocked child DB FD"
        );
        assert_eq!(
            resolved_live.as_deref(),
            Some(child_db.as_path()),
            "live resolver must trust only the sole open DB descriptor, never reported root"
        );
        assert_eq!(
            resolved_unreported.as_deref(),
            Some(child_db.as_path()),
            "unreported session should still fall back to an unlocked open DB FD"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rank_db_evidence_orders_presence_lock_preferred_fd_reported_root_and_unlocked_fallback() {
        let root = std::env::temp_dir().join(format!(
            "herdr-agy-rank-evidence-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let conv_dir = root.join("conversations");
        let pres_dir = root.join("presence");
        std::fs::create_dir_all(&conv_dir).unwrap();
        std::fs::create_dir_all(&pres_dir).unwrap();

        let root_id = "11111111-1111-4111-8111-111111111111";
        let child_id = "22222222-2222-4222-8222-222222222222";
        let live_id = "33333333-3333-4333-8333-333333333333";
        let root_db = conv_dir.join(format!("{root_id}.db"));
        let child_db = conv_dir.join(format!("{child_id}.db"));
        let live_db = conv_dir.join(format!("{live_id}.db"));
        let live_lock = pres_dir.join(format!("{live_id}.lock"));
        std::fs::write(&root_db, b"root").unwrap();
        std::fs::write(&child_db, b"child").unwrap();
        std::fs::write(&live_db, b"live").unwrap();
        std::fs::write(&live_lock, b"lock").unwrap();

        let empty = OpenDbEvidence::default();

        // 1) Presence lock beats stale reported root AND unlocked child DB
        //    (and skips scanning session processes when foreground holds lock).
        let lock_ev = OpenDbEvidence::from_paths(&[child_db.clone(), live_lock.clone()]);
        assert_eq!(
            rank_db_evidence(
                &lock_ev,
                || panic!("foreground lock must not scan session processes"),
                Some(root_id),
                None,
                || Some(root.as_path()),
            ),
            Some(live_db.clone())
        );

        // 2) Foreground open FD matching reported root beats unrelated unlocked DB.
        let root_fd_ev = OpenDbEvidence::from_paths(&[child_db.clone(), root_db.clone()]);
        assert_eq!(
            rank_db_evidence(
                &root_fd_ev,
                OpenDbEvidence::default,
                Some(root_id),
                None,
                || Some(root.as_path()),
            ),
            Some(root_db.clone())
        );

        // 3) Sole foreground open DB (foreground agy switched to B) beats stale
        //    reported root A on disk.
        let fg_switched_ev = OpenDbEvidence::from_paths(std::slice::from_ref(&live_db));
        assert_eq!(
            rank_db_evidence(
                &fg_switched_ev,
                OpenDbEvidence::default,
                Some(root_id),
                None,
                || Some(root.as_path()),
            ),
            Some(live_db.clone())
        );

        // 4) Reported root DB existing on disk beats an unrelated unlocked DB
        //    held only by a child/descendant process in the session (not foreground).
        assert_eq!(
            rank_db_evidence(
                &empty,
                || OpenDbEvidence::from_paths(std::slice::from_ref(&child_db)),
                Some(root_id),
                None,
                || Some(root.as_path()),
            ),
            Some(root_db.clone())
        );

        // 5) Unrelated unlocked child DB FD fallback works when no reported root exists on disk.
        let missing_id = "44444444-4444-4444-8444-444444444444";
        assert_eq!(
            rank_db_evidence(
                &empty,
                || OpenDbEvidence::from_paths(std::slice::from_ref(&child_db)),
                Some(missing_id),
                None,
                || Some(root.as_path()),
            ),
            Some(child_db.clone())
        );
        assert_eq!(
            rank_db_evidence(
                &empty,
                || OpenDbEvidence::from_paths(std::slice::from_ref(&child_db)),
                None,
                None,
                || Some(root.as_path()),
            ),
            Some(child_db.clone())
        );

        // 6) Dir-only fallback still works for a brand-new reported session when no DB FD is open.
        assert_eq!(
            rank_db_evidence(
                &empty,
                OpenDbEvidence::default,
                Some(missing_id),
                None,
                || Some(root.as_path()),
            ),
            Some(conv_dir.join(format!("{missing_id}.db")))
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn agy_async_review_rejects_foreign_conversation_and_non_task_notice() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-agy-async-attr-{}",
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let conv_id = "55555555-5555-4555-8555-555555555555";
        let foreign_id = "66666666-6666-4666-8666-666666666666";
        let db_path = dir.join(format!("{conv_id}.db"));

        let insert_ephemeral = |conn: &Connection, idx: i64, id: &str, tag: &str, body: &str| {
            let eph_meta = encode_meta(
                id,
                3_000 + idx as u64 * 100,
                Some(3_000 + idx as u64 * 100),
                None,
            );
            let mut f114 = Vec::new();
            f114.extend(pb_len_delim(1, body.as_bytes()));
            f114.extend(pb_len_delim(3, tag.as_bytes()));
            let mut eph_payload = pb_len_delim(5, &eph_meta);
            eph_payload.extend(pb_len_delim(114, &f114));
            conn.execute(
                "INSERT INTO steps (idx, step_format, step_type, status, metadata, step_payload) \
                 VALUES (?1, 0, ?2, ?3, ?4, ?5)",
                rusqlite::params![idx, STEP_TYPE_EPHEMERAL, STATUS_DONE, eph_meta, eph_payload],
            )
            .unwrap();
        };

        {
            let conn = init_agy_db(&db_path, conv_id);
            insert_user_step(&conn, 0, "u0", 1_000, "Run background review");
            insert_tool_step(
                &conn,
                2,
                "g2",
                "c2",
                "run_command",
                STATUS_DONE,
                2_000,
                Some(2_100),
                &serde_json::json!({
                    "CommandLine": "gitmoot review request --repo owner/repo --pr 99 --head-sha deadbeef 2>&1 | tail -2"
                }),
                Some(&format!(
                    "Tool is running as a background task with task id: {conv_id}/task-2"
                )),
            );
            // Foreign conversation's task completion with same step index 2 -> MUST be ignored.
            insert_ephemeral(
                &conn,
                3,
                "e3",
                "task_notification",
                &format!(
                    "[Message] timestamp=2026-12-10T14:31:21Z sender={foreign_id}/task-2 priority=MESSAGE_PRIORITY_HIGH content=Task id \"{foreign_id}/task-2\" finished with result:\nwatch: gitmoot run watch local-review-foreign-conv-1\n"
                ),
            );
            // Non-task notice tag mentioning local task id -> MUST be ignored.
            insert_ephemeral(
                &conn,
                4,
                "e4",
                "system_notice",
                &format!(
                    "[Message] timestamp=2026-12-10T14:31:22Z sender={conv_id}/task-2 priority=MESSAGE_PRIORITY_HIGH content=Task id \"{conv_id}/task-2\" finished with result:\nwatch: gitmoot run watch local-review-non-task-tag-2\n"
                ),
            );
            // Genuine local task_notification -> MUST be admitted, and prior
            // JSON printed before `watch:` on a plain-text request MUST be ignored.
            insert_ephemeral(
                &conn,
                5,
                "e5",
                "task_notification",
                &format!(
                    "[Message] timestamp=2026-12-10T14:31:23Z sender={conv_id}/task-2 priority=MESSAGE_PRIORITY_HIGH content=Task id \"{conv_id}/task-2\" finished with result:\nCommand exited with code 0.\n\nCommand output:\n{{\"state\":\"dispatched\",\"run_id\":\"local-review-stale-json-ignored\"}}\nwatch: gitmoot run watch local-review-legit-local-3\n"
                ),
            );
            // Mismatched sender vs Task id -> MUST be ignored.
            insert_ephemeral(
                &conn,
                6,
                "e6",
                "task_notification",
                &format!(
                    "[Message] timestamp=2026-12-10T14:31:24Z sender={foreign_id}/task-2 priority=MESSAGE_PRIORITY_HIGH content=Task id \"{conv_id}/task-2\" finished with result:\nwatch: gitmoot run watch local-review-mismatched-sender-4\n"
                ),
            );
        }

        let (requests, _, _) =
            with_conversation(&db_path, |conv| Ok(conv.collect_review_requests())).unwrap();
        let run_ids: Vec<&str> = requests.iter().map(|r| r.run_id.as_str()).collect();
        assert_eq!(run_ids, vec!["local-review-legit-local-3"]);
        assert_eq!(requests[0].args.repo.as_deref(), Some("owner/repo"));
        assert_eq!(requests[0].args.pull_request, Some(99));
        assert_eq!(requests[0].args.head_sha.as_deref(), Some("deadbeef"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn agy_resolve_db_path_foreground_sole_open_db_beats_stale_reported_root_while_child_only_loses(
    ) {
        use std::os::unix::process::CommandExt as _;
        use std::process::Command;

        let unique = format!(
            "herdr-agy-fg-switch-vs-child-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        let conv_dir = root.join("conversations");
        std::fs::create_dir_all(&conv_dir).unwrap();

        let id_a = "aaaaaaaa-1111-4111-8111-111111111111";
        let id_b = "bbbbbbbb-2222-4222-8222-222222222222";
        let id_c = "cccccccc-3333-4333-8333-333333333333";
        let db_a = conv_dir.join(format!("{id_a}.db"));
        let db_b = conv_dir.join(format!("{id_b}.db"));
        let db_c = conv_dir.join(format!("{id_c}.db"));
        let brain_a = root
            .join("brain")
            .join(id_a)
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");

        for (db, id, msg) in [
            (&db_a, id_a, "Stale reported conversation A"),
            (&db_b, id_b, "Switched foreground conversation B"),
            (&db_c, id_c, "Background child conversation C"),
        ] {
            let conn = init_agy_db(db, id);
            insert_user_step(&conn, 0, "u0", 1_000, msg);
        }

        let ready1 = root.join("ready1");
        let go2 = root.join("go2");
        let ready2 = root.join("ready2");
        let done = root.join("done");

        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty failed");

        // Phase 1: foreground process itself holds ONLY db_b open (no lock).
        // Phase 2: foreground closes db_b; a background child process in the
        // same session (different process group via `set -m`) holds db_c open.
        let script = r#"
set -m
exec 3< "$1"
: > "$3"
while [ ! -f "$4" ]; do sleep 0.02; done
exec 3<&-
/bin/sh -c 'exec 4< "$1"; : > "$2"; while [ ! -f "$3" ]; do sleep 0.02; done' sh "$2" "$5" "$6" &
bg_pid=$!
while [ ! -f "$6" ]; do sleep 0.02; done
kill "$bg_pid" 2>/dev/null || true
wait "$bg_pid" 2>/dev/null || true
"#;
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(script)
            .arg("sh")
            .arg(&db_b)
            .arg(&db_c)
            .arg(&ready1)
            .arg(&go2)
            .arg(&ready2)
            .arg(&done);
        unsafe {
            cmd.pre_exec(move || {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(slave, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::dup2(slave, 0);
                libc::dup2(slave, 1);
                libc::dup2(slave, 2);
                if slave > 2 {
                    libc::close(slave);
                }
                if master > 2 {
                    libc::close(master);
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().expect("spawn pty shell");
        unsafe {
            libc::close(slave);
        }
        let shell_pid = child.id();

        let wait_file = |path: &Path| {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !path.exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            path.exists()
        };

        let p1_ok = wait_file(&ready1);
        let fg_resolved = if p1_ok {
            resolve_db_path(Some(shell_pid), Some(id_a), Some(&brain_a))
        } else {
            None
        };
        let fg_live = if p1_ok {
            resolve_live_db_path(Some(shell_pid))
        } else {
            None
        };

        std::fs::write(&go2, b"go").unwrap();
        let p2_ok = wait_file(&ready2);
        let child_only_resolved = if p2_ok {
            resolve_db_path(Some(shell_pid), Some(id_a), Some(&brain_a))
        } else {
            None
        };

        let _ = std::fs::write(&done, b"done");
        let _ = child.wait();
        unsafe {
            libc::close(master);
        }
        let _ = std::fs::remove_dir_all(&root);

        assert!(p1_ok, "phase 1 foreground shell did not become ready");
        assert!(p2_ok, "phase 2 background child did not become ready");
        assert_eq!(
            fg_resolved.as_deref(),
            Some(db_b.as_path()),
            "foreground sole open DB B must beat stale reported root A"
        );
        assert_eq!(
            fg_live.as_deref(),
            Some(db_b.as_path()),
            "resolve_live_db_path must agree with resolve_db_path on foreground DB B"
        );
        assert_eq!(
            child_only_resolved.as_deref(),
            Some(db_a.as_path()),
            "reported root A on disk must still beat an unlocked DB C open only in a child/descendant process"
        );
    }

    /// A background job of the pane's shell (a suspended agy) holds A's
    /// presence lock while the agy in front has only B's `.db` open: the live
    /// resolver names B, never the other job's A.
    #[cfg(target_os = "linux")]
    #[test]
    fn agy_live_db_ignores_a_background_jobs_presence_lock() {
        use std::os::unix::process::CommandExt as _;
        use std::process::Command;

        let root = std::env::temp_dir().join(format!(
            "herdr-agy-live-bg-job-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let conv_dir = root.join("conversations");
        let pres_dir = root.join("presence");
        std::fs::create_dir_all(&conv_dir).expect("conversations dir");
        std::fs::create_dir_all(&pres_dir).expect("presence dir");
        let id_a = "aaaaaaaa-5555-4555-8555-555555555555";
        let id_b = "bbbbbbbb-6666-4666-8666-666666666666";
        let lock_a = pres_dir.join(format!("{id_a}.lock"));
        let db_a = conv_dir.join(format!("{id_a}.db"));
        let db_b = conv_dir.join(format!("{id_b}.db"));
        for path in [&lock_a, &db_a, &db_b] {
            std::fs::write(path, b"").expect("evidence file");
        }
        let bg_ready = root.join("bg-ready");
        let fg_ready = root.join("fg-ready");
        let done = root.join("done");

        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty failed");

        // The pane's shell runs a background job holding A's lock and `.db`,
        // then a foreground job holding only B's `.db`.
        let script = r#"
set -m
/bin/sh -c 'exec 4< "$1" 5< "$2"; : > "$3"; while [ ! -f "$4" ]; do sleep 0.02; done' sh "$1" "$2" "$4" "$6" &
while [ ! -f "$4" ]; do sleep 0.02; done
/bin/sh -c 'exec 3< "$1"; : > "$2"; while [ ! -f "$3" ]; do sleep 0.02; done' sh "$3" "$5" "$6"
wait
"#;
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(script)
            .arg("sh")
            .arg(&lock_a)
            .arg(&db_a)
            .arg(&db_b)
            .arg(&bg_ready)
            .arg(&fg_ready)
            .arg(&done);
        unsafe {
            cmd.pre_exec(move || {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(slave, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::dup2(slave, 0);
                libc::dup2(slave, 1);
                libc::dup2(slave, 2);
                if slave > 2 {
                    libc::close(slave);
                }
                if master > 2 {
                    libc::close(master);
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().expect("spawn pty shell");
        unsafe {
            libc::close(slave);
        }
        let shell_pid = child.id();

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !fg_ready.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let ready = fg_ready.exists();
        let live = ready.then(|| resolve_live_db_path(Some(shell_pid)));

        let _ = std::fs::write(&done, b"done");
        let _ = child.wait();
        unsafe {
            libc::close(master);
        }
        let _ = std::fs::remove_dir_all(&root);

        assert!(ready, "the foreground job did not become ready");
        assert_eq!(
            live.flatten().as_deref(),
            Some(db_b.as_path()),
            "the foreground agy's B, not the background job's locked A"
        );
    }

    #[test]
    #[ignore = "manual perf benchmark; run with --ignored --nocapture"]
    fn bench_agy_read_page_cold_warm_incremental() {
        use std::time::Instant;
        if let Ok(real_path) = std::env::var("HERDR_BENCH_AGY_DB") {
            let path = PathBuf::from(real_path);
            let req = PageRequest {
                guest: true,
                ..PageRequest::default()
            };
            let t0 = Instant::now();
            let p_uncached = read_page_uncached(&path, &req).unwrap();
            let uncached_ms = t0.elapsed().as_secs_f64() * 1000.0;

            let t1 = Instant::now();
            let p_cold = read_page(&path, &req).unwrap();
            let cold_ms = t1.elapsed().as_secs_f64() * 1000.0;

            // Wait past the 100 ms quiet window so the warm read exercises the
            // 0-SQLite-open pure-stat fast path.
            std::thread::sleep(Duration::from_millis(150));

            let t2 = Instant::now();
            let p_warm = read_page(&path, &req).unwrap();
            let warm_ms = t2.elapsed().as_secs_f64() * 1000.0;

            assert_eq!(p_uncached, p_cold);
            assert_eq!(p_cold, p_warm);
            eprintln!(
                "AGY REAL DB ({}): uncached={uncached_ms:.2}ms cold={cold_ms:.2}ms warm={warm_ms:.2}ms entries={}",
                path.display(),
                p_warm.entries.len()
            );
        }
    }

    #[test]
    fn agy_checkpoint_step_reports_compacting_and_decodes_to_summary() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-agy-checkpoint-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("checkpoint-conv.db");

        let conn = init_agy_db(&db_path, "checkpoint-conv");
        insert_user_step(&conn, 0, "u0", 1_000, "hello");
        insert_planner_step(
            &conn,
            1,
            "p1",
            STATUS_DONE,
            1_500,
            Some(2_000),
            "world",
            false,
        );

        // Insert a running checkpoint step (step_type = 23, status = STATUS_RUNNING).
        let running_meta = encode_meta("cp1", 3_000, None, None);
        let running_payload = pb_len_delim(5, &running_meta);
        conn.execute(
            "INSERT INTO steps (idx, step_format, step_type, status, metadata, step_payload) \
             VALUES (?1, 0, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                2,
                STEP_TYPE_CHECKPOINT,
                STATUS_RUNNING,
                running_meta,
                running_payload
            ],
        )
        .unwrap();

        let initial = read_page(&db_path, &PageRequest::default()).unwrap();
        assert_eq!(
            initial.compacting,
            Some(TranscriptCompacting {
                since_ms: 3_000,
                reason: None,
                manual: false,
            })
        );
        assert!(
            !initial
                .entries
                .iter()
                .any(|entry| matches!(entry, TranscriptEntry::Summary { .. })),
            "in-progress checkpoint must not emit Summary before finishing"
        );

        // Complete the checkpoint with ModelUsage (field 9: field 2 uncached + field 5 cached).
        let mut done_meta = encode_meta("cp1", 3_000, Some(4_500), None);
        let mut usage = Vec::new();
        usage.extend(pb_varint(2 << 3));
        usage.extend(pb_varint(32_955));
        usage.extend(pb_varint(5 << 3));
        usage.extend(pb_varint(506_910));
        done_meta.extend(pb_len_delim(9, &usage));
        let done_payload = pb_len_delim(5, &done_meta);
        conn.execute(
            "UPDATE steps SET status = ?1, metadata = ?2, step_payload = ?3 WHERE idx = 2",
            rusqlite::params![STATUS_DONE, done_meta, done_payload],
        )
        .unwrap();

        // Also insert a canceled checkpoint step to verify it emits neither compacting nor Summary.
        let canceled_meta = encode_meta("cp_canceled", 5_000, Some(5_100), None);
        let canceled_payload = pb_len_delim(5, &canceled_meta);
        conn.execute(
            "INSERT INTO steps (idx, step_format, step_type, status, metadata, step_payload) \
             VALUES (?1, 0, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                3,
                STEP_TYPE_CHECKPOINT,
                STATUS_CANCELED,
                canceled_meta,
                canceled_payload
            ],
        )
        .unwrap();

        let after_req = PageRequest {
            after: Some(initial.after.clone()),
            ..PageRequest::default()
        };
        let polled = read_page(&db_path, &after_req).unwrap();
        assert_eq!(polled.compacting, None);
        assert_eq!(
            polled.entries,
            vec![TranscriptEntry::Summary {
                id: "cp1".into(),
                ts_ms: 4_500,
                text: SUMMARY_TEXT.to_owned(),
                tokens_before: Some(539_865),
                tokens_after: None,
            }]
        );

        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
