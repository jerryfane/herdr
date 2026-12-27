//! Claude Code and Codex JSONL conversation readers for `agent.transcript`.
//!
//! Both harnesses append JSONL records to a per-session file. This module
//! reuses omp's streaming offset index design, 64-slot LRU cache, opaque
//! `before`/`after` cursors, `max_bytes` sizing, origin marking /
//! `origin_updates`, guest gates, and inline-image authorization while mapping
//! Claude Code and Codex records into the existing `TranscriptEntry` wire
//! shapes (generation 1 frozen).

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead as _, BufReader, Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::SystemTime;

use serde::Deserialize;
use serde_json::Value;

use crate::api::schema::{
    TranscriptEntry, TranscriptModel, TranscriptStepStatus, TranscriptTurnStatus, TranscriptWorking,
};

use super::file_identity::{ctime_of_metadata, FileIdentity, UnixTimestamp};
use super::index::{CachedUserTurn, NO_PARENT};
use super::normalize::{self, DETAIL_MAX_CHARS, SUMMARY_TEXT, THINKING_LEVELS};
use super::origin::{self, BrokeredPrompt};
use super::origin_updates::{HeldOrigins, HeldUsers, OwedUpdates};
use super::{
    background_work, inline_images, json_len, mark_origins, not_written_yet,
    unwritten_page_with_id, user_entry, Cursor, ImageScope, MarkedTurn, Page, PageRequest,
    TranscriptError, CACHED_SESSIONS, DEFAULT_TURNS, MAX_TURNS, PAGE_RECORD_BUDGET,
};

/// Upper bound on filesystem entries walked when locating a Codex rollout file
/// by thread id without an explicit reported path.
const MAX_ROLLOUT_SCAN_ENTRIES: usize = 16_384;
/// Upper bound on bytes read per line while probing a rollout header for
/// `session_meta`.
const MAX_HEADER_PROBE_LINE_BYTES: usize = 256 * 1024;
/// Number of initial lines checked when verifying a session file's declared id.
const HEADER_PROBE_LINES: usize = 32;

/// Tool detail keys checked in order for Claude Code and Codex tool calls.
const EXT_DETAIL_KEYS: &[&str] = &[
    "command",
    "cmd",
    "file_path",
    "path",
    "file",
    "pattern",
    "url",
    "query",
    "prompt",
    "target",
    "task",
];

/// Injected XML wrapper tags hidden from rendered user turns.
const HIDDEN_XML_TAGS: &[&str] = &[
    "system-reminder",
    "local-command-caveat",
    "local-command-stdout",
    "local-command-stderr",
    "command-name",
    "command-message",
    "command-args",
    "user-prompt-submit-hook",
    "session-start-hook",
    "task-notification",
    "environment_context",
    "permissions instructions",
    "collaboration_mode",
    "turn_aborted",
    "user_instructions",
    "skill",
];

/// Which external JSONL harness backs a transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ExternalFormat {
    Claude,
    Codex,
}

impl ExternalFormat {
    fn harness_name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
        }
    }
}

// ---------------------------------------------------------------------------
// Session path resolution & wrong-session verification
// ---------------------------------------------------------------------------

fn is_safe_session_id(id: &str) -> bool {
    !id.is_empty()
        && !id.chars().any(char::is_control)
        && !id.contains('/')
        && !id.contains('\\')
        && id != "."
        && id != ".."
}

/// Resolve the exact JSONL transcript path for a Claude Code or Codex pane,
/// refusing to guess when the session is ambiguous or points to another
/// session's conversation.
pub(crate) fn resolve_session_path(
    format: ExternalFormat,
    reported_session_id: Option<&str>,
    reported_session_path: Option<&Path>,
    config_dirs: &[PathBuf],
) -> Option<PathBuf> {
    let session_id = reported_session_id
        .map(str::trim)
        .filter(|id| !id.is_empty());
    if let Some(id) = session_id {
        if !is_safe_session_id(id) {
            return None;
        }
    }

    if let Some(path) = reported_session_path {
        if let Some(id) = session_id {
            if !verify_reported_path(format, path, id) {
                return None;
            }
        }
        return Some(path.to_path_buf());
    }

    let id = session_id?;
    match format {
        ExternalFormat::Claude => find_claude_session_file(id, config_dirs),
        ExternalFormat::Codex => find_codex_rollout_file(id, config_dirs),
    }
}

/// Verify that an explicitly reported transcript path belongs to `session_id`.
/// An unwritten file in an existing directory is accepted (the harness reports
/// `SessionStart` before writing the first turn). An existing file that
/// declares a different session id is rejected.
fn verify_reported_path(format: ExternalFormat, path: &Path, session_id: &str) -> bool {
    let meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return path.parent().is_some_and(Path::is_dir);
        }
        Err(_) => return false,
    };
    if !meta.is_file() {
        return false;
    }
    if meta.len() == 0 {
        return true;
    }
    match format {
        ExternalFormat::Claude => claude_file_matches_session(path, session_id),
        ExternalFormat::Codex => codex_file_matches_session(path, session_id),
    }
}

fn claude_file_matches_session(path: &Path, session_id: &str) -> bool {
    if path.file_stem().and_then(|s| s.to_str()) == Some(session_id) {
        return true;
    }
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut saw_any_session_id = false;
    if probe_claude_session_id_head(&mut file, session_id, &mut saw_any_session_id) {
        return true;
    }
    if probe_claude_session_id_tail(&mut file, session_id, &mut saw_any_session_id) {
        return true;
    }
    // If no record declared a sessionId at all (e.g. minimal headerless file),
    // fail closed because the file stem did not match either.
    !saw_any_session_id && path.file_stem().and_then(|s| s.to_str()) == Some(session_id)
}

#[derive(Deserialize)]
struct SessionIdProbe<'a> {
    #[serde(rename = "sessionId", borrow, default)]
    session_id_camel: Option<Cow<'a, str>>,
    #[serde(rename = "session_id", borrow, default)]
    session_id_snake: Option<Cow<'a, str>>,
}

impl SessionIdProbe<'_> {
    fn id(&self) -> Option<&str> {
        self.session_id_camel
            .as_deref()
            .or(self.session_id_snake.as_deref())
            .filter(|id| !id.is_empty())
    }
}

fn probe_claude_session_id_head(file: &mut File, expected: &str, saw_any: &mut bool) -> bool {
    if file.seek(SeekFrom::Start(0)).is_err() {
        return false;
    }
    let mut reader = BufReader::new(file.take((MAX_HEADER_PROBE_LINE_BYTES as u64) * 8));
    let mut buf = Vec::new();
    for _ in 0..HEADER_PROBE_LINES {
        buf.clear();
        let Ok(n) = reader.read_until(b'\n', &mut buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        if let Ok(probe) = serde_json::from_slice::<SessionIdProbe>(&buf) {
            if let Some(found) = probe.id() {
                *saw_any = true;
                if found == expected {
                    return true;
                }
            }
        }
    }
    false
}

fn probe_claude_session_id_tail(file: &mut File, expected: &str, saw_any: &mut bool) -> bool {
    let Ok(len) = file.metadata().map(|m| m.len()) else {
        return false;
    };
    let tail_start = len.saturating_sub(16 * 1024);
    if file.seek(SeekFrom::Start(tail_start)).is_err() {
        return false;
    }
    let mut tail = Vec::new();
    if file.take(16 * 1024).read_to_end(&mut tail).is_err() {
        return false;
    }
    let lines = tail
        .split(|&b| b == b'\n')
        .skip(usize::from(tail_start > 0));
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Ok(probe) = serde_json::from_slice::<SessionIdProbe>(line) {
            if let Some(found) = probe.id() {
                *saw_any = true;
                if found == expected {
                    return true;
                }
            }
        }
    }
    false
}

#[derive(Deserialize)]
struct CodexMetaProbe<'a> {
    #[serde(rename = "type", borrow, default)]
    kind: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    payload: Option<CodexMetaPayloadProbe<'a>>,
}

#[derive(Deserialize)]
struct CodexMetaPayloadProbe<'a> {
    #[serde(borrow, default)]
    id: Option<Cow<'a, str>>,
    #[serde(rename = "session_id", borrow, default)]
    session_id: Option<Cow<'a, str>>,
    #[serde(rename = "thread_id", borrow, default)]
    thread_id: Option<Cow<'a, str>>,
}

fn codex_file_declared_session_id(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut reader = BufReader::new(file.take((MAX_HEADER_PROBE_LINE_BYTES as u64) * 8));
    let mut buf = Vec::new();
    for _ in 0..HEADER_PROBE_LINES {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf).ok()?;
        if n == 0 {
            break;
        }
        let Ok(probe) = serde_json::from_slice::<CodexMetaProbe>(&buf) else {
            continue;
        };
        if probe.kind.as_deref() == Some("session_meta") {
            if let Some(payload) = probe.payload {
                if let Some(id) = payload
                    .id
                    .or(payload.session_id)
                    .filter(|id| !id.is_empty())
                {
                    return Some(id.into_owned());
                }
            }
        } else if probe.kind.as_deref() == Some("event_msg") {
            if let Some(id) = probe
                .payload
                .and_then(|p| p.thread_id)
                .filter(|id| !id.is_empty())
            {
                return Some(id.into_owned());
            }
        }
    }
    None
}

fn codex_file_matches_session(path: &Path, session_id: &str) -> bool {
    match codex_file_declared_session_id(path) {
        Some(declared) => declared == session_id,
        None => path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.contains(session_id)),
    }
}

fn find_claude_session_file(session_id: &str, config_dirs: &[PathBuf]) -> Option<PathBuf> {
    let file_name = format!("{session_id}.jsonl");
    let mut matches = Vec::new();
    for dir in config_dirs {
        let Ok(canonical_home) = fs::canonicalize(dir) else {
            continue;
        };
        let projects = canonical_home.join("projects");
        let Ok(entries) = fs::read_dir(&projects) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if !meta.is_dir() || meta.file_type().is_symlink() {
                continue;
            }
            let candidate = entry.path().join(&file_name);
            let Ok(cmeta) = fs::symlink_metadata(&candidate) else {
                continue;
            };
            if !cmeta.is_file() || cmeta.file_type().is_symlink() {
                continue;
            }
            if let Ok(canon) = fs::canonicalize(&candidate) {
                if canon.starts_with(&canonical_home)
                    && claude_file_matches_session(&canon, session_id)
                {
                    matches.push(canon);
                }
            }
        }
    }
    matches.sort();
    matches.dedup();
    (matches.len() == 1).then(|| matches.swap_remove(0))
}

fn find_codex_rollout_file(session_id: &str, config_dirs: &[PathBuf]) -> Option<PathBuf> {
    let mut matches = Vec::new();
    let mut scanned = 0usize;
    for dir in config_dirs {
        let Ok(canonical_home) = fs::canonicalize(dir) else {
            continue;
        };
        let sessions = canonical_home.join("sessions");
        let mut stack = vec![sessions];
        while let Some(directory) = stack.pop() {
            let Ok(entries) = fs::read_dir(&directory) else {
                continue;
            };
            for entry in entries.flatten() {
                scanned += 1;
                if scanned > MAX_ROLLOUT_SCAN_ENTRIES {
                    return None;
                }
                let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    stack.push(entry.path());
                    continue;
                }
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if meta.is_file()
                    && name.starts_with("rollout-")
                    && name.ends_with(".jsonl")
                    && name.contains(session_id)
                {
                    if let Ok(canon) = fs::canonicalize(entry.path()) {
                        if canon.starts_with(&canonical_home)
                            && codex_file_declared_session_id(&canon).as_deref() == Some(session_id)
                        {
                            matches.push(canon);
                        }
                    }
                }
            }
        }
    }
    matches.sort();
    matches.dedup();
    (matches.len() == 1).then(|| matches.swap_remove(0))
}

// ---------------------------------------------------------------------------
// Public entrypoints called by src/app/api/transcript.rs
// ---------------------------------------------------------------------------

pub(crate) fn read_page(
    format: ExternalFormat,
    path: &Path,
    expected_session_id: Option<&str>,
    request: &PageRequest,
) -> Result<Page, TranscriptError> {
    if request.before.is_some() && request.after.is_some() {
        return Err(TranscriptError::InvalidRequest(
            "pass either before or after, not both",
        ));
    }
    if request.topic.is_some() {
        return Err(TranscriptError::TopicNotFound);
    }
    if request.review.is_some() {
        return Err(TranscriptError::ReviewNotFound);
    }
    if request.subagent.is_some() {
        return Err(TranscriptError::SubagentNotFound);
    }
    let limit = request.limit.unwrap_or(DEFAULT_TURNS).clamp(1, MAX_TURNS) as usize;
    let fallback_id = expected_session_id
        .map(str::to_owned)
        .or_else(|| fallback_session_id(path))
        .unwrap_or_default();
    match with_index(format, path, |view| view.page(request, limit, &fallback_id)) {
        Err(TranscriptError::Unavailable(error)) if not_written_yet(path, &error) => {
            unwritten_page_with_id(fallback_id, request)
        }
        result => result,
    }
}

pub(crate) fn contains_reply_image(
    format: ExternalFormat,
    path: &Path,
    scope: &ImageScope,
    target_path: &Path,
) -> Result<bool, TranscriptError> {
    if scope.topic.is_some() {
        return Err(TranscriptError::TopicNotFound);
    }
    if scope.review.is_some() {
        return Err(TranscriptError::ReviewNotFound);
    }
    if scope.subagent.is_some() {
        return Err(TranscriptError::SubagentNotFound);
    }
    match with_index(format, path, |view| view.contains_reply_image(target_path)) {
        Err(TranscriptError::Unavailable(error)) if not_written_yet(path, &error) => Ok(false),
        result => result,
    }
}

fn fallback_session_id(path: &Path) -> Option<String> {
    path.file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

// ---------------------------------------------------------------------------
// Streaming per-file index & 64-slot LRU cache
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtKind {
    User,
    Assistant,
    Reasoning,
    ToolCall,
    ToolResult,
    Compaction,
    TurnStart,
    TurnEnd,
    Error,
    ModelChange,
    Hidden,
}

impl ExtKind {
    fn is_rendered(self) -> bool {
        matches!(
            self,
            Self::User
                | Self::Assistant
                | Self::Reasoning
                | Self::ToolCall
                | Self::Compaction
                | Self::TurnEnd
                | Self::Error
        )
    }
}

#[derive(Debug)]
struct ExtRecord {
    offset: u64,
    len: u32,
    parent: u32,
    kind: ExtKind,
    id: Box<str>,
}

#[derive(Debug)]
struct ExternalIndex {
    format: ExternalFormat,
    path: PathBuf,
    has_refreshed: bool,
    identity: Option<FileIdentity>,
    last_meta_len: u64,
    last_modified: Option<SystemTime>,
    last_ctime: Option<UnixTimestamp>,
    needs_reset: bool,
    scanned: u64,
    session_id: Option<String>,
    model_provider: Option<String>,
    records: Vec<ExtRecord>,
    by_id: HashMap<Box<str>, u32>,
    /// `tool_call_id` -> `(result_record_index, is_error)`
    results: HashMap<Box<str>, (u32, bool)>,
    /// Record indices on the active branch, root first.
    branch: Vec<u32>,
    malformed: u64,
    user_turn_cache: RefCell<HashMap<u32, CachedUserTurn>>,
}

struct ExtCacheSlot {
    key: (ExternalFormat, PathBuf),
    index: Arc<Mutex<ExternalIndex>>,
}

static EXTERNAL_CACHE: LazyLock<Mutex<Vec<ExtCacheSlot>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

fn cached_index(format: ExternalFormat, path: &Path) -> Arc<Mutex<ExternalIndex>> {
    let mut cache = EXTERNAL_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let slot = match cache
        .iter()
        .position(|slot| slot.key.0 == format && slot.key.1 == path)
    {
        Some(position) => cache.remove(position),
        None => ExtCacheSlot {
            key: (format, path.to_path_buf()),
            index: Arc::new(Mutex::new(ExternalIndex::new(format, path))),
        },
    };
    let index = slot.index.clone();
    cache.push(slot);
    if cache.len() > CACHED_SESSIONS {
        cache.remove(0);
    }
    index
}

fn with_index<T>(
    format: ExternalFormat,
    path: &Path,
    read: impl FnOnce(&ExternalView<'_>) -> Result<T, TranscriptError>,
) -> Result<T, TranscriptError> {
    let index = cached_index(format, path);
    let mut index = index
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let file = match index.refresh() {
        Ok(file) => file,
        Err(error) => {
            *index = ExternalIndex::new(format, path);
            return Err(error.into());
        }
    };
    let view = ExternalView {
        index: &index,
        branch: &index.branch,
        file: Mutex::new(file),
    };
    read(&view)
}

impl ExternalIndex {
    fn new(format: ExternalFormat, path: &Path) -> Self {
        Self {
            format,
            path: path.to_path_buf(),
            has_refreshed: false,
            identity: None,
            last_meta_len: 0,
            last_modified: None,
            last_ctime: None,
            needs_reset: false,
            scanned: 0,
            session_id: None,
            model_provider: None,
            records: Vec::new(),
            by_id: HashMap::new(),
            results: HashMap::new(),
            branch: Vec::new(),
            malformed: 0,
            user_turn_cache: RefCell::new(HashMap::new()),
        }
    }

    fn record(&self, index: u32) -> &ExtRecord {
        &self.records[index as usize]
    }

    fn result_for(&self, call_id: &str) -> Option<(u32, bool)> {
        self.results.get(call_id).copied()
    }

    fn refresh(&mut self) -> std::io::Result<File> {
        let mut file = File::open(&self.path)?;
        let pre_meta = file.metadata()?;
        let pre_len = pre_meta.len();
        let pre_modified = pre_meta.modified().ok();
        let pre_ctime = ctime_of_metadata(&pre_meta);
        let identity = FileIdentity::from_metadata_or_file(&pre_meta, &file);
        let rewritten = if self.has_refreshed {
            let identity_changed = match (self.identity, identity) {
                (Some(known), Some(curr)) => known != curr,
                (None, None) => false,
                _ => true,
            };
            let shrunk = pre_len < self.scanned || pre_len < self.last_meta_len;
            let ctime_changed = pre_ctime.is_some() && self.last_ctime != pre_ctime;
            let same_len_modified = pre_len == self.last_meta_len
                && (pre_modified.is_none() || self.last_modified != pre_modified || ctime_changed);
            self.needs_reset
                || identity_changed
                || shrunk
                || same_len_modified
                || !self.last_record_intact(&mut file)?
        } else {
            false
        };
        if rewritten {
            *self = Self::new(self.format, &self.path);
        }
        self.has_refreshed = true;
        self.identity = identity;
        if pre_len > self.scanned {
            self.needs_reset = true;
            let before = self.records.len();
            self.scan(&mut file)?;
            self.extend_branch(before);
            let post_meta = file.metadata()?;
            let post_len = post_meta.len();
            let post_modified = post_meta.modified().ok();
            let post_ctime = ctime_of_metadata(&post_meta);
            if post_len == pre_len
                && self.scanned <= pre_len
                && post_modified.is_some()
                && post_modified == pre_modified
                && post_ctime == pre_ctime
            {
                self.last_meta_len = pre_len;
                self.last_modified = pre_modified;
                self.last_ctime = pre_ctime;
                self.needs_reset = false;
            } else {
                self.last_meta_len = post_len;
                self.last_modified = None;
                self.last_ctime = None;
            }
        } else {
            self.last_meta_len = pre_len;
            self.last_modified = pre_modified;
            self.last_ctime = pre_ctime;
            self.needs_reset = pre_modified.is_none();
        }
        Ok(file)
    }

    fn last_record_intact(&self, file: &mut File) -> std::io::Result<bool> {
        let Some(last) = self.records.last() else {
            return Ok(true);
        };
        let mut buf = vec![0u8; last.len.min(256) as usize];
        file.seek(SeekFrom::Start(last.offset))?;
        if file.read_exact(&mut buf).is_err() {
            return Ok(false);
        }
        Ok(buf.starts_with(b"{"))
    }

    fn scan(&mut self, file: &mut File) -> std::io::Result<()> {
        file.seek(SeekFrom::Start(self.scanned))?;
        let mut reader = BufReader::with_capacity(1 << 20, file);
        let mut line = Vec::new();
        loop {
            line.clear();
            let read = reader.read_until(b'\n', &mut line)?;
            if read == 0 || line.last() != Some(&b'\n') {
                // Partial last line still being written: leave `scanned` at
                // the start of this line so the next refresh picks it up.
                break;
            }
            let offset = self.scanned;
            self.scanned += read as u64;
            let mut body = &line[..line.len() - 1];
            if body.last() == Some(&b'\r') {
                body = &body[..body.len() - 1];
            }
            if body.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            match self.format {
                ExternalFormat::Claude => self.index_claude_line(offset, body),
                ExternalFormat::Codex => self.index_codex_line(offset, body),
            }
        }
        Ok(())
    }

    fn extend_branch(&mut self, first_new: usize) {
        let Some(leaf) = self.records.len().checked_sub(1) else {
            return;
        };
        if self.format == ExternalFormat::Codex {
            self.branch
                .extend((first_new..self.records.len()).map(|i| i as u32));
            return;
        }
        if first_new == 0 || self.branch.last().is_none() {
            self.rebuild_branch(leaf as u32);
            return;
        }
        let old_leaf = *self.branch.last().unwrap_or(&NO_PARENT);
        let mut tail = Vec::new();
        let mut cursor = leaf as u32;
        while cursor != NO_PARENT && cursor as usize >= first_new {
            tail.push(cursor);
            cursor = self.records[cursor as usize].parent;
        }
        if cursor != old_leaf {
            self.rebuild_branch(leaf as u32);
            return;
        }
        tail.reverse();
        self.branch.extend(tail);
    }

    fn rebuild_branch(&mut self, leaf: u32) {
        self.branch.clear();
        let mut cursor = leaf;
        while cursor != NO_PARENT {
            self.branch.push(cursor);
            let parent = self.records[cursor as usize].parent;
            if parent != NO_PARENT && parent >= cursor {
                break;
            }
            cursor = parent;
        }
        self.branch.reverse();
    }

    // -----------------------------------------------------------------------
    // Claude Code lightweight streaming line indexer
    // -----------------------------------------------------------------------

    fn index_claude_line(&mut self, offset: u64, body: &[u8]) {
        #[derive(Deserialize)]
        struct ClaudeHead<'a> {
            #[serde(rename = "type", borrow, default)]
            kind: Option<Cow<'a, str>>,
            #[serde(borrow, default)]
            subtype: Option<Cow<'a, str>>,
            #[serde(borrow, default)]
            uuid: Option<Cow<'a, str>>,
            #[serde(rename = "parentUuid", borrow, default)]
            parent_uuid: Option<Cow<'a, str>>,
            #[serde(rename = "logicalParentUuid", borrow, default)]
            logical_parent_uuid: Option<Cow<'a, str>>,
            #[serde(rename = "sessionId", borrow, default)]
            session_id_camel: Option<Cow<'a, str>>,
            #[serde(rename = "session_id", borrow, default)]
            session_id_snake: Option<Cow<'a, str>>,
            #[serde(rename = "isSidechain", default)]
            is_sidechain: Option<bool>,
            #[serde(rename = "isMeta", default)]
            is_meta: Option<bool>,
            #[serde(rename = "isCompactSummary", default)]
            is_compact_summary: Option<bool>,
            #[serde(borrow, default)]
            message: Option<ClaudeMsgHead<'a>>,
        }

        #[derive(Deserialize)]
        struct ClaudeMsgHead<'a> {
            #[serde(borrow, default)]
            content: Option<ClaudeContentHead<'a>>,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum ClaudeContentHead<'a> {
            Text(#[serde(borrow)] Cow<'a, str>),
            Blocks(Vec<ClaudeBlockHead<'a>>),
        }

        #[derive(Deserialize)]
        struct ClaudeBlockHead<'a> {
            #[serde(rename = "type", borrow, default)]
            kind: Option<Cow<'a, str>>,
            #[serde(rename = "tool_use_id", borrow, default)]
            tool_use_id: Option<Cow<'a, str>>,
            #[serde(default)]
            is_error: Option<bool>,
            #[serde(borrow, default)]
            text: Option<Cow<'a, str>>,
        }

        let Ok(head) = serde_json::from_slice::<ClaudeHead>(body) else {
            self.malformed += 1;
            return;
        };
        if let Some(sid) = head
            .session_id_camel
            .as_deref()
            .or(head.session_id_snake.as_deref())
            .filter(|s| !s.is_empty())
        {
            self.session_id = Some(sid.to_owned());
        }
        // Never index sidechain (subagent) records onto the main branch.
        if head.is_sidechain == Some(true) {
            return;
        }
        let Some(uuid) = head.uuid.filter(|u| !u.is_empty()) else {
            // Non-tree metadata lines (`file-history-snapshot`, `last-prompt`,
            // `ai-title`, `mode`, `permission-mode`, etc.) carry no uuid.
            return;
        };
        let Ok(len) = u32::try_from(body.len()) else {
            self.malformed += 1;
            return;
        };
        let index = self.records.len() as u32;
        let kind_name = head.kind.as_deref().unwrap_or_default();
        let kind = if head.is_meta == Some(true) || head.is_compact_summary == Some(true) {
            ExtKind::Hidden
        } else {
            match kind_name {
                "user" => match head.message.as_ref().and_then(|m| m.content.as_ref()) {
                    Some(ClaudeContentHead::Text(text)) => {
                        if is_claude_interrupt_marker(text) {
                            ExtKind::TurnEnd
                        } else if strip_injected_wrappers(text).is_empty() {
                            ExtKind::Hidden
                        } else {
                            ExtKind::User
                        }
                    }
                    Some(ClaudeContentHead::Blocks(blocks)) => {
                        let mut saw_tool_result = false;
                        let mut saw_visible_text = false;
                        let mut saw_interrupt = false;
                        for block in blocks {
                            match block.kind.as_deref() {
                                Some("tool_result") => {
                                    saw_tool_result = true;
                                    if let Some(call_id) =
                                        block.tool_use_id.as_deref().filter(|id| !id.is_empty())
                                    {
                                        self.results.insert(
                                            call_id.into(),
                                            (index, block.is_error.unwrap_or(false)),
                                        );
                                    }
                                }
                                Some("text") => {
                                    if let Some(text) = block.text.as_deref() {
                                        if is_claude_interrupt_marker(text) {
                                            saw_interrupt = true;
                                        } else if !strip_injected_wrappers(text).is_empty() {
                                            saw_visible_text = true;
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        if saw_visible_text {
                            ExtKind::User
                        } else if saw_interrupt {
                            ExtKind::TurnEnd
                        } else if saw_tool_result {
                            ExtKind::ToolResult
                        } else {
                            ExtKind::Hidden
                        }
                    }
                    None => ExtKind::Hidden,
                },
                "assistant" => ExtKind::Assistant,
                "system" => match head.subtype.as_deref() {
                    Some("compact_boundary") => ExtKind::Compaction,
                    Some("api_error") => ExtKind::Error,
                    _ => ExtKind::Hidden,
                },
                _ => ExtKind::Hidden,
            }
        };

        let parent_key = head
            .parent_uuid
            .as_deref()
            .filter(|p| !p.is_empty())
            .or_else(|| {
                head.logical_parent_uuid
                    .as_deref()
                    .filter(|p| !p.is_empty())
            });
        let parent = parent_key
            .and_then(|p| self.by_id.get(p).copied())
            .unwrap_or(NO_PARENT);
        let id: Box<str> = uuid.as_ref().into();
        self.by_id.insert(id.clone(), index);
        self.records.push(ExtRecord {
            offset,
            len,
            parent,
            kind,
            id,
        });
    }

    // -----------------------------------------------------------------------
    // Codex lightweight streaming line indexer (older & newer formats)
    // -----------------------------------------------------------------------

    fn index_codex_line(&mut self, offset: u64, body: &[u8]) {
        #[derive(Deserialize)]
        struct CodexHead<'a> {
            #[serde(rename = "type", borrow, default)]
            kind: Option<Cow<'a, str>>,
            #[serde(borrow, default)]
            payload: Option<CodexPayloadHead<'a>>,
        }

        #[derive(Deserialize)]
        struct CodexPayloadHead<'a> {
            #[serde(rename = "type", borrow, default)]
            kind: Option<Cow<'a, str>>,
            #[serde(borrow, default)]
            role: Option<Cow<'a, str>>,
            #[serde(borrow, default)]
            id: Option<Cow<'a, str>>,
            #[serde(rename = "session_id", borrow, default)]
            session_id: Option<Cow<'a, str>>,
            #[serde(rename = "thread_id", borrow, default)]
            thread_id: Option<Cow<'a, str>>,
            #[serde(rename = "model_provider", borrow, default)]
            model_provider: Option<Cow<'a, str>>,
            #[serde(borrow, default)]
            call_id: Option<Cow<'a, str>>,
            #[serde(borrow, default)]
            status: Option<Cow<'a, str>>,
            #[serde(default)]
            is_error: Option<bool>,
            #[serde(borrow, default)]
            item: Option<CodexItemHead<'a>>,
        }

        #[derive(Deserialize)]
        struct CodexItemHead<'a> {
            #[serde(rename = "type", borrow, default)]
            kind: Option<Cow<'a, str>>,
            #[serde(borrow, default)]
            id: Option<Cow<'a, str>>,
        }

        let Ok(head) = serde_json::from_slice::<CodexHead>(body) else {
            self.malformed += 1;
            return;
        };
        let Ok(len) = u32::try_from(body.len()) else {
            self.malformed += 1;
            return;
        };
        let top_kind = head.kind.as_deref().unwrap_or_default();
        let payload = head.payload.as_ref();

        if top_kind == "session_meta" {
            if let Some(p) = payload {
                if let Some(sid) =
                    p.id.as_deref()
                        .or(p.session_id.as_deref())
                        .filter(|s| !s.is_empty())
                {
                    self.session_id = Some(sid.to_owned());
                }
                if let Some(provider) = p.model_provider.as_deref().filter(|s| !s.is_empty()) {
                    self.model_provider = Some(provider.to_owned());
                }
            }
            return;
        }
        if self.session_id.is_none() {
            if let Some(tid) = payload
                .and_then(|p| p.thread_id.as_deref())
                .filter(|s| !s.is_empty())
            {
                self.session_id = Some(tid.to_owned());
            }
        }

        let index = self.records.len() as u32;
        let mut preferred_id: Option<&str> = None;

        let kind = match top_kind {
            "turn_context" => ExtKind::ModelChange,
            "compacted" => {
                if self.prev_non_hidden_is_compaction() {
                    ExtKind::Hidden
                } else {
                    ExtKind::Compaction
                }
            }
            "event_msg" => match payload.and_then(|p| p.kind.as_deref()) {
                Some("user_message") => ExtKind::User,
                Some("item_completed") => match payload
                    .and_then(|p| p.item.as_ref())
                    .and_then(|item| item.kind.as_deref())
                {
                    // Newer Codex format (herdr#140): authoritative user turns
                    // arrive in `event_msg` `item_completed` `UserMessage`.
                    Some("UserMessage") => {
                        preferred_id = payload
                            .and_then(|p| p.item.as_ref())
                            .and_then(|item| item.id.as_deref());
                        ExtKind::User
                    }
                    // `AgentMessage`, `Reasoning`, `CommandExecution`, `FileChange`
                    // mirror `response_item` records; skip to avoid duplicates.
                    _ => return,
                },
                Some("task_started") => ExtKind::TurnStart,
                Some("task_complete") | Some("turn_aborted") => ExtKind::TurnEnd,
                Some("error") => ExtKind::Error,
                Some("context_compacted") => {
                    if self.prev_non_hidden_is_compaction() {
                        return;
                    }
                    ExtKind::Compaction
                }
                _ => return,
            },
            "response_item" => match payload.and_then(|p| p.kind.as_deref()) {
                Some("message") => match payload.and_then(|p| p.role.as_deref()) {
                    Some("assistant") => {
                        preferred_id = payload.and_then(|p| p.id.as_deref());
                        ExtKind::Assistant
                    }
                    // `role: "user"` duplicates `event_msg` user turns and
                    // carries injected AGENTS.md / environment_context.
                    _ => return,
                },
                Some("reasoning") => {
                    preferred_id = payload.and_then(|p| p.id.as_deref());
                    ExtKind::Reasoning
                }
                Some(
                    "function_call" | "custom_tool_call" | "local_shell_call" | "mcp_tool_call"
                    | "web_search_call",
                ) => {
                    preferred_id = payload.and_then(|p| p.call_id.as_deref().or(p.id.as_deref()));
                    ExtKind::ToolCall
                }
                Some("function_call_output" | "custom_tool_call_output") => {
                    if let Some(call_id) = payload
                        .and_then(|p| p.call_id.as_deref())
                        .filter(|id| !id.is_empty())
                    {
                        let failed = payload.and_then(|p| p.is_error).unwrap_or(false)
                            || payload.and_then(|p| p.status.as_deref()).is_some_and(|s| {
                                s.eq_ignore_ascii_case("failed") || s.eq_ignore_ascii_case("error")
                            })
                            || codex_output_bytes_indicate_error(body);
                        self.results.insert(call_id.into(), (index, failed));
                    }
                    ExtKind::ToolResult
                }
                _ => return,
            },
            _ => return,
        };

        let id: Box<str> =
            match preferred_id.filter(|id| !id.is_empty() && !self.by_id.contains_key(*id)) {
                Some(id) => id.into(),
                None => format!("c{index}").into(),
            };
        let parent = index.checked_sub(1).unwrap_or(NO_PARENT);
        self.by_id.insert(id.clone(), index);
        self.records.push(ExtRecord {
            offset,
            len,
            parent,
            kind,
            id,
        });
    }

    fn prev_non_hidden_is_compaction(&self) -> bool {
        self.records
            .iter()
            .rev()
            .find(|r| r.kind != ExtKind::Hidden)
            .is_some_and(|r| r.kind == ExtKind::Compaction)
    }
}

/// Fast byte-level check for non-zero exit codes in Codex tool outputs without
/// allocating a `serde_json::Value` during cold scanning.
fn codex_output_bytes_indicate_error(body: &[u8]) -> bool {
    // Check `"exit_code":<n>` where n != 0 (either raw or JSON-escaped `\"exit_code\":`).
    for needle in [b"\"exit_code\":" as &[u8], b"\\\"exit_code\\\":" as &[u8]] {
        if let Some(pos) = find_bytes(body, needle) {
            let rest = &body[pos + needle.len()..];
            let trimmed = trim_ascii_start(rest);
            if let Some(first) = trimmed.first() {
                if *first == b'-' || (b'1'..=b'9').contains(first) {
                    return true;
                }
            }
        }
    }
    // Check `Process exited with code <n>` where n != 0.
    let needle = b"Process exited with code ";
    if let Some(pos) = find_bytes(body, needle) {
        let rest = &body[pos + needle.len()..];
        if let Some(first) = rest.first() {
            if *first == b'-' || (b'1'..=b'9').contains(first) {
                return true;
            }
        }
    }
    false
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn trim_ascii_start(mut bytes: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = bytes.split_first() {
        if b.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn read_ext_line(file: &mut File, record: &ExtRecord) -> std::io::Result<Vec<u8>> {
    let mut line = vec![0u8; record.len as usize];
    file.seek(SeekFrom::Start(record.offset))?;
    file.read_exact(&mut line)?;
    Ok(line)
}

// ---------------------------------------------------------------------------
// View, paging, origin marking & rendering
// ---------------------------------------------------------------------------

struct ExternalView<'a> {
    index: &'a ExternalIndex,
    branch: &'a [u32],
    file: Mutex<File>,
}

impl HeldUsers for ExternalView<'_> {
    fn position(&self, number: u32) -> usize {
        self.branch.partition_point(|&record| record < number)
    }

    fn number(&self, position: usize) -> u32 {
        self.branch[position]
    }

    fn len(&self) -> usize {
        self.branch.len()
    }

    fn user_id(&self, position: usize) -> Result<Option<String>, TranscriptError> {
        if self.kind(position) != ExtKind::User {
            return Ok(None);
        }
        let record = self.branch[position];
        let Some((_, text)) = self.parse_user_turn(record)? else {
            return Ok(None);
        };
        if text.trim().is_empty() {
            return Ok(None);
        }
        Ok(Some(self.index.record(record).id.to_string()))
    }
}

impl ExternalView<'_> {
    fn kind(&self, position: usize) -> ExtKind {
        self.index.record(self.branch[position]).kind
    }

    fn position_of(&self, record: u32) -> Option<usize> {
        self.branch.binary_search(&record).ok()
    }

    fn valid_record(&self, record: u32, id: &str) -> Option<u32> {
        let found = self.index.records.get(record as usize)?;
        (*found.id == *id).then_some(record)
    }

    fn read_record_bytes(&self, record: u32) -> Result<Vec<u8>, TranscriptError> {
        #[cfg(test)]
        super::RECORD_READS.with(|reads| reads.set(reads.get() + 1));
        let mut file = self
            .file
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(read_ext_line(&mut file, self.index.record(record))?)
    }

    fn parse<T: serde::de::DeserializeOwned>(
        &self,
        record: u32,
    ) -> Result<Option<T>, TranscriptError> {
        let bytes = self.read_record_bytes(record)?;
        Ok(serde_json::from_slice(&bytes).ok())
    }

    fn page(
        &self,
        request: &PageRequest,
        limit: usize,
        fallback_session_id: &str,
    ) -> Result<Page, TranscriptError> {
        let session_id = self
            .index
            .session_id
            .as_deref()
            .unwrap_or(fallback_session_id)
            .to_owned();
        let brokered_prompts = request.brokered_prompts.as_slice();
        let origins = request.fingerprint(brokered_prompts);
        let marked = || -> Result<Vec<MarkedTurn>, TranscriptError> {
            Ok(request.visible(self.marked_user_turns(brokered_prompts)?))
        };

        let (start, end, changed_since, served_origins, served_floor, mut held) =
            match (&request.before, &request.after) {
                (Some(token), _) => {
                    let Cursor::Before { record, id } = Cursor::decode(token, &session_id)? else {
                        return Err(TranscriptError::CursorExpired);
                    };
                    let end = self
                        .valid_record(record, &id)
                        .and_then(|record| self.position_of(record))
                        .ok_or(TranscriptError::CursorExpired)?;
                    (self.page_start(end, limit), end, None, None, None, None)
                }
                (None, Some(token)) => {
                    let Cursor::After {
                        seen,
                        tip,
                        origins,
                        floor,
                        held,
                    } = Cursor::decode(token, &session_id)?
                    else {
                        return Err(TranscriptError::CursorExpired);
                    };
                    if seen as usize > self.index.records.len() {
                        return Err(TranscriptError::CursorExpired);
                    }
                    if let Some((tip, id)) = tip {
                        self.valid_record(tip, &id)
                            .and_then(|record| self.position_of(record))
                            .ok_or(TranscriptError::CursorExpired)?;
                    }
                    let start = self.branch.partition_point(|&record| record < seen);
                    let served_floor =
                        self.held_floor(request.held_from.as_deref(), &session_id, floor);
                    (
                        start,
                        self.budget_end(start),
                        Some(seen),
                        origins,
                        served_floor,
                        Some(held.unwrap_or_else(|| HeldOrigins::unknown_before(seen))),
                    )
                }
                (None, None) => {
                    let end = self.branch.len();
                    (self.page_start(end, limit), end, None, None, None, None)
                }
            };

        let mut entries = Vec::new();
        if let Some(seen) = changed_since {
            self.resend_changed(seen, start, &mut entries)?;
        }
        let resent = changed_since.map(|_| {
            entries
                .iter()
                .map(|entry| entry.id().to_owned())
                .collect::<Vec<_>>()
        });
        let mut marks = None;
        let start = match request.max_bytes {
            Some(max_bytes) if changed_since.is_none() => {
                let matched = marked()?;
                let start =
                    self.render_within(start, end, max_bytes as usize, &matched, &mut entries)?;
                marks = Some(matched);
                start
            }
            _ => {
                self.render_range(start, end, &mut entries)?;
                start
            }
        };

        let owed = match (changed_since, held.take()) {
            (Some(seen), Some(held)) => {
                let held = held.prepare(served_floor.unwrap_or(0), seen, request.guest);
                let new_user =
                    (start..self.branch.len()).any(|pos| self.kind(pos) == ExtKind::User);
                Some(
                    if served_origins != Some(origins) || new_user || held.owes() {
                        let now = match marks.take() {
                            Some(marks) => marks,
                            None => marked()?,
                        };
                        let owed = held.plan(&now, self)?;
                        marks = Some(now);
                        owed
                    } else {
                        held.settled()
                    },
                )
            }
            _ => None,
        };
        let has_user = entries
            .iter()
            .any(|entry| matches!(entry, TranscriptEntry::User { .. }));
        if marks.is_none() && has_user {
            marks = Some(marked()?);
        }
        let marks = marks.unwrap_or_default();
        mark_origins(&mut entries, &marks);

        let before = (changed_since.is_none() && start > 0).then(|| {
            let record = self.branch[start];
            Cursor::Before {
                record,
                id: self.index.record(record).id.to_string(),
            }
            .encode(&session_id)
        });
        let seen = match changed_since {
            Some(_) if end < self.branch.len() => self.branch[end],
            _ => self.index.records.len() as u32,
        };
        let tip = self.branch[..self.branch.partition_point(|&record| record < seen)]
            .last()
            .map(|&tip| (tip, self.index.record(tip).id.to_string()));
        let floor = match changed_since {
            Some(_) => served_floor,
            None => Some(
                self.branch
                    .get(start)
                    .copied()
                    .unwrap_or(self.index.records.len() as u32),
            ),
        };
        let (owed, delivered_from) = match owed {
            Some(owed) => (owed, changed_since),
            None if request.before.is_none() => {
                let floor = floor.unwrap_or(0);
                (
                    OwedUpdates::none(HeldOrigins::unknown_before(floor)),
                    Some(floor),
                )
            }
            None => (OwedUpdates::none(HeldOrigins::unknown_before(seen)), None),
        };

        let mut page = Page {
            session_id: session_id.clone(),
            entries,
            before,
            after: String::new(),
            pending_ask: None,
            working: self.current_working()?,
            compacting: request.compacting.clone(),
            model: self.current_model()?,
            plan: None,
            recap: None,
            subagents: None,
            reviews: None,
            ci_checks: Vec::new(),
            resent,
            origin_updates: Vec::new(),
            relay_entries: false,
            background_work: background_work::BackgroundCount::default(),
        };
        owed.fill(&mut page, request.reply.as_ref(), |mut held| {
            if let Some(from) = delivered_from {
                held.deliver(&marks, self, from, seen);
            }
            Cursor::After {
                seen,
                tip: tip.clone(),
                origins: Some(origins),
                floor,
                held: Some(held),
            }
            .encode(&session_id)
        });
        Ok(page)
    }

    fn held_floor(
        &self,
        held_from: Option<&str>,
        session_id: &str,
        floor: Option<u32>,
    ) -> Option<u32> {
        let held = match held_from {
            None => return floor,
            Some("") => 0,
            Some(token) => match Cursor::decode(token, session_id) {
                Ok(Cursor::Before { record, id }) if self.valid_record(record, &id).is_some() => {
                    record
                }
                _ => return floor,
            },
        };
        floor.map(|floor| floor.min(held))
    }

    fn page_start(&self, end: usize, limit: usize) -> usize {
        let mut turns = 0;
        let mut cost = 0;
        let mut last_turn_start = None;
        let mut position = end;
        while position > 0 {
            position -= 1;
            let kind = self.kind(position);
            if kind.is_rendered() {
                cost += 1;
            }
            if kind == ExtKind::User {
                turns += 1;
                last_turn_start = Some(position);
                if turns == limit {
                    return position;
                }
            }
            if cost >= PAGE_RECORD_BUDGET {
                return last_turn_start.unwrap_or(position);
            }
        }
        0
    }

    fn budget_end(&self, start: usize) -> usize {
        let mut cost = 0;
        for position in start..self.branch.len() {
            if self.kind(position).is_rendered() {
                cost += 1;
                if cost > PAGE_RECORD_BUDGET {
                    return position;
                }
            }
        }
        self.branch.len()
    }

    fn marked_user_turns(
        &self,
        prompts: &[BrokeredPrompt],
    ) -> Result<Vec<MarkedTurn>, TranscriptError> {
        let Some(earliest_ms) = origin::earliest_turn_ms(prompts) else {
            return Ok(Vec::new());
        };
        let mut positions = Vec::new();
        let mut turns = Vec::new();
        for position in (0..self.branch.len()).rev() {
            if self.kind(position) != ExtKind::User {
                continue;
            }
            let record = self.branch[position];
            let cached = self.index.user_turn_cache.borrow().get(&record).cloned();
            let entry = match cached {
                Some(entry) => entry,
                None => {
                    let computed = match self.parse_user_turn(record)? {
                        None => CachedUserTurn::Unparseable,
                        Some((ts_ms, text)) => {
                            let sha256 =
                                (!text.trim().is_empty()).then(|| origin::text_digest(&text));
                            CachedUserTurn::Parsed { ts_ms, sha256 }
                        }
                    };
                    self.index
                        .user_turn_cache
                        .borrow_mut()
                        .insert(record, computed.clone());
                    computed
                }
            };
            match entry {
                CachedUserTurn::Unparseable => continue,
                CachedUserTurn::Parsed { ts_ms, sha256 } => {
                    if ts_ms < earliest_ms {
                        break;
                    }
                    let Some(sha256) = sha256 else {
                        continue;
                    };
                    positions.push(position);
                    turns.push(origin::UserTurn {
                        id: self.index.record(record).id.to_string(),
                        ts_ms,
                        sha256,
                    });
                }
            }
        }
        positions.reverse();
        turns.reverse();
        let mut matched = origin::matched_turns(prompts, &turns);
        Ok(positions
            .into_iter()
            .zip(turns)
            .filter_map(|(position, turn)| {
                let origin = matched.remove(&turn.id)?;
                Some((position, turn.id, origin))
            })
            .collect())
    }

    fn render_within(
        &self,
        start: usize,
        end: usize,
        max_bytes: usize,
        marks: &[MarkedTurn],
        entries: &mut Vec<TranscriptEntry>,
    ) -> Result<usize, TranscriptError> {
        if start == end {
            return Ok(start);
        }
        let mut total = 1;
        let mut kept_any = false;
        let mut kept = end;
        let mut rendered: Vec<Vec<TranscriptEntry>> = Vec::new();
        for position in (start..end).rev() {
            let mut record_entries = Vec::new();
            self.render_position(position, None, &mut record_entries)?;
            mark_origins(&mut record_entries, marks);
            let size: usize = record_entries.iter().map(|e| json_len(e) + 1).sum();
            if size > 0 && kept_any && total + size > max_bytes {
                break;
            }
            total += size;
            kept_any |= size > 0;
            kept = position;
            rendered.push(record_entries);
        }
        entries.extend(rendered.into_iter().rev().flatten());
        Ok(kept)
    }

    fn render_range(
        &self,
        start: usize,
        end: usize,
        entries: &mut Vec<TranscriptEntry>,
    ) -> Result<(), TranscriptError> {
        for position in start..end {
            self.render_position(position, None, entries)?;
        }
        Ok(())
    }

    fn resend_changed(
        &self,
        seen: u32,
        start: usize,
        entries: &mut Vec<TranscriptEntry>,
    ) -> Result<(), TranscriptError> {
        // Walk back through the current turn (up to the previous User turn) so
        // parallel tool calls spread across multiple JSONL lines all update.
        let turn_floor = (0..start)
            .rev()
            .find(|&pos| self.kind(pos) == ExtKind::User)
            .unwrap_or(0);
        for position in turn_floor..start {
            if matches!(self.kind(position), ExtKind::Assistant | ExtKind::ToolCall) {
                self.render_position(position, Some(seen), entries)?;
            }
        }
        Ok(())
    }

    fn render_position(
        &self,
        position: usize,
        changed_since: Option<u32>,
        entries: &mut Vec<TranscriptEntry>,
    ) -> Result<(), TranscriptError> {
        match self.index.format {
            ExternalFormat::Claude => self.render_claude_position(position, changed_since, entries),
            ExternalFormat::Codex => self.render_codex_position(position, changed_since, entries),
        }
    }

    fn parse_user_turn(&self, record: u32) -> Result<Option<(u64, String)>, TranscriptError> {
        match self.index.format {
            ExternalFormat::Claude => self.parse_claude_user_turn(record),
            ExternalFormat::Codex => self.parse_codex_user_turn(record),
        }
    }

    fn current_model(&self) -> Result<Option<TranscriptModel>, TranscriptError> {
        match self.index.format {
            ExternalFormat::Claude => self.claude_current_model(),
            ExternalFormat::Codex => self.codex_current_model(),
        }
    }

    fn current_working(&self) -> Result<Option<TranscriptWorking>, TranscriptError> {
        match self.index.format {
            ExternalFormat::Claude => self.claude_current_working(),
            ExternalFormat::Codex => self.codex_current_working(),
        }
    }

    fn contains_reply_image(&self, target_path: &Path) -> Result<bool, TranscriptError> {
        for &record in self.branch.iter().rev() {
            if self.index.record(record).kind != ExtKind::Assistant {
                continue;
            }
            let Some(reply) = self.assistant_reply_text(record)? else {
                continue;
            };
            if inline_images::reply_may_contain_image(&reply)
                && inline_images::extract_local_image_paths(&reply)
                    .iter()
                    .any(|p| p == target_path)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn assistant_reply_text(&self, record: u32) -> Result<Option<String>, TranscriptError> {
        match self.index.format {
            ExternalFormat::Claude => {
                let Some(line) = self.parse::<ClaudeAssistantLine>(record)? else {
                    return Ok(None);
                };
                if line.is_api_error_message == Some(true) {
                    return Ok(None);
                }
                Ok(claude_reply_text(&line.message.content))
            }
            ExternalFormat::Codex => {
                let Some(line) = self.parse::<CodexResponseItemLine>(record)? else {
                    return Ok(None);
                };
                Ok(codex_message_reply_text(&line.payload.content))
            }
        }
    }

    // -----------------------------------------------------------------------
    // Claude Code record rendering & live state
    // -----------------------------------------------------------------------

    fn parse_claude_user_turn(
        &self,
        record: u32,
    ) -> Result<Option<(u64, String)>, TranscriptError> {
        let Some(line) = self.parse::<ClaudeUserLine>(record)? else {
            return Ok(None);
        };
        let ts_ms = normalize::ts_ms(None, line.timestamp.as_deref());
        let raw = extract_claude_user_text(&line.message.content);
        let cleaned = strip_injected_wrappers(&raw);
        if cleaned.is_empty() {
            return Ok(None);
        }
        Ok(Some((ts_ms, cleaned)))
    }

    fn claude_continues_after(&self, position: usize) -> bool {
        matches!(
            (position + 1..self.branch.len())
                .map(|p| self.kind(p))
                .find(|k| matches!(
                    k,
                    ExtKind::User | ExtKind::Assistant | ExtKind::Error | ExtKind::TurnEnd
                )),
            Some(ExtKind::Assistant | ExtKind::Error)
        )
    }

    fn claude_assistant_after(&self, position: usize) -> bool {
        // A later turn (User/TurnEnd) or another assistant message after tool
        // results means an open tool_use will never receive a result.
        (position + 1..self.branch.len())
            .any(|p| matches!(self.kind(p), ExtKind::User | ExtKind::TurnEnd))
    }

    fn render_claude_position(
        &self,
        position: usize,
        changed_since: Option<u32>,
        entries: &mut Vec<TranscriptEntry>,
    ) -> Result<(), TranscriptError> {
        let record = self.branch[position];
        let id = &*self.index.record(record).id;
        match self.kind(position) {
            ExtKind::User if changed_since.is_none() => {
                if let Some((ts_ms, text)) = self.parse_claude_user_turn(record)? {
                    entries.push(user_entry(id.to_owned(), ts_ms, &text));
                }
            }
            ExtKind::Assistant => {
                let Some(line) = self.parse::<ClaudeAssistantLine>(record)? else {
                    return Ok(());
                };
                let ts_ms = normalize::ts_ms(None, line.timestamp.as_deref());
                let resend_only = changed_since.is_some();
                let is_api_error = line.is_api_error_message == Some(true)
                    || line.error.as_deref().is_some_and(|e| !e.trim().is_empty());

                if !resend_only {
                    let thinking = line
                        .message
                        .content
                        .iter()
                        .filter(|b| b.kind == "thinking")
                        .filter_map(|b| b.thinking.as_deref())
                        .filter(|t| !t.trim().is_empty())
                        .collect::<Vec<_>>()
                        .join("\n\n");
                    if !thinking.is_empty() {
                        entries.push(TranscriptEntry::Thinking {
                            id: format!("{id}:thinking"),
                            ts_ms,
                            text: thinking,
                        });
                    }
                    if !is_api_error {
                        if let Some(reply) = claude_reply_text(&line.message.content) {
                            let is_final = matches!(
                                line.message.stop_reason.as_deref(),
                                Some("end_turn" | "stop_sequence" | "max_tokens")
                            );
                            entries.push(TranscriptEntry::Reply {
                                id: format!("{id}:reply"),
                                ts_ms,
                                text: reply,
                                is_final,
                            });
                        }
                    }
                }

                let lost = self.claude_assistant_after(position);
                for block in line.message.content.iter().filter(|b| b.kind == "tool_use") {
                    let (Some(call_id), Some(tool)) = (block.id.as_deref(), block.name.as_deref())
                    else {
                        continue;
                    };
                    let result = self.index.result_for(call_id);
                    if let Some(seen) = changed_since {
                        let moved = match result {
                            Some((rec, _)) => rec >= seen,
                            None => lost,
                        };
                        if !moved {
                            continue;
                        }
                    }
                    let status = match result {
                        Some((_, true)) => TranscriptStepStatus::Error,
                        Some((_, false)) => TranscriptStepStatus::Ok,
                        None if lost => TranscriptStepStatus::Error,
                        None => TranscriptStepStatus::Running,
                    };
                    entries.push(TranscriptEntry::Step {
                        id: format!("{id}:{call_id}"),
                        ts_ms,
                        tool: tool.to_owned(),
                        intent: ext_step_intent(tool, block.input.as_ref()),
                        status,
                        detail: ext_step_detail(block.input.as_ref()),
                    });
                }

                if resend_only {
                    return Ok(());
                }
                if is_api_error {
                    if !self.claude_continues_after(position) {
                        let error_text = line
                            .error
                            .filter(|e| !e.trim().is_empty())
                            .or_else(|| claude_reply_text(&line.message.content));
                        entries.push(TranscriptEntry::TurnEnd {
                            id: format!("{id}:end"),
                            ts_ms,
                            status: TranscriptTurnStatus::Error,
                            error: error_text,
                        });
                    }
                } else if matches!(
                    line.message.stop_reason.as_deref(),
                    Some("end_turn" | "stop_sequence" | "max_tokens")
                ) && !self.claude_continues_after(position)
                {
                    entries.push(TranscriptEntry::TurnEnd {
                        id: format!("{id}:end"),
                        ts_ms,
                        status: TranscriptTurnStatus::Done,
                        error: None,
                    });
                }
            }
            ExtKind::Compaction if changed_since.is_none() => {
                let line = self.parse::<ClaudeCompactLine>(record)?;
                let ts_ms = line
                    .as_ref()
                    .map(|l| normalize::ts_ms(None, l.timestamp.as_deref()))
                    .unwrap_or(0);
                let tokens_before = line
                    .as_ref()
                    .and_then(|l| l.compact_metadata.as_ref())
                    .and_then(|m| m.pre_tokens);
                entries.push(TranscriptEntry::Summary {
                    id: id.to_owned(),
                    ts_ms,
                    text: SUMMARY_TEXT.to_owned(),
                    tokens_before,
                    tokens_after: None,
                });
            }
            ExtKind::TurnEnd if changed_since.is_none() => {
                if !self.claude_continues_after(position) {
                    let line = self.parse::<StampOnlyLine>(record)?;
                    let ts_ms = line
                        .as_ref()
                        .map(|l| normalize::ts_ms(None, l.timestamp.as_deref()))
                        .unwrap_or(0);
                    entries.push(TranscriptEntry::TurnEnd {
                        id: format!("{id}:end"),
                        ts_ms,
                        status: TranscriptTurnStatus::Aborted,
                        error: None,
                    });
                }
            }
            ExtKind::Error if changed_since.is_none() => {
                if !self.claude_continues_after(position) {
                    let line = self.parse::<ClaudeErrorLine>(record)?;
                    let ts_ms = line
                        .as_ref()
                        .map(|l| normalize::ts_ms(None, l.timestamp.as_deref()))
                        .unwrap_or(0);
                    let error =
                        line.and_then(|l| l.error.or(l.content).filter(|s| !s.trim().is_empty()));
                    entries.push(TranscriptEntry::TurnEnd {
                        id: format!("{id}:end"),
                        ts_ms,
                        status: TranscriptTurnStatus::Error,
                        error,
                    });
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn claude_current_model(&self) -> Result<Option<TranscriptModel>, TranscriptError> {
        let mut found_model: Option<String> = None;
        let mut found_effort: Option<String> = None;
        // Bound the effort lookback so a session that never writes `effort`
        // never scans the entire branch on every poll.
        let mut inspected = 0usize;
        for &record in self.branch.iter().rev() {
            if self.index.record(record).kind != ExtKind::Assistant {
                continue;
            }
            inspected += 1;
            let Some(line) = self.parse::<ClaudeAssistantLine>(record)? else {
                continue;
            };
            if found_model.is_none() {
                found_model = line
                    .message
                    .model
                    .filter(|m| !m.is_empty() && m != "<synthetic>");
            }
            if found_effort.is_none() {
                found_effort = line
                    .effort
                    .filter(|e| THINKING_LEVELS.contains(&e.as_str()));
            }
            if found_model.is_some() && (found_effort.is_some() || inspected >= 8) {
                break;
            }
        }
        Ok(found_model.map(|id| TranscriptModel {
            provider: "anthropic".to_owned(),
            id,
            harness: Some(self.index.format.harness_name().to_owned()),
            thinking_level: found_effort,
            thinking_auto: false,
        }))
    }

    fn claude_current_working(&self) -> Result<Option<TranscriptWorking>, TranscriptError> {
        let turn_start = (0..self.branch.len())
            .rev()
            .find(|&p| matches!(self.kind(p), ExtKind::User | ExtKind::TurnEnd))
            .map_or(0, |p| p + 1);
        for position in (turn_start..self.branch.len()).rev() {
            if self.kind(position) != ExtKind::Assistant {
                continue;
            }
            let Some(line) = self.parse::<ClaudeAssistantLine>(self.branch[position])? else {
                continue;
            };
            let ts_ms = normalize::ts_ms(None, line.timestamp.as_deref());
            for block in line
                .message
                .content
                .iter()
                .rev()
                .filter(|b| b.kind == "tool_use")
            {
                let (Some(call_id), Some(tool)) = (block.id.as_deref(), block.name.as_deref())
                else {
                    continue;
                };
                if self.index.result_for(call_id).is_none() {
                    return Ok(Some(TranscriptWorking {
                        intent: ext_step_intent(tool, block.input.as_ref()),
                        tool: tool.to_owned(),
                        since_ms: ts_ms,
                    }));
                }
            }
        }
        Ok(None)
    }

    // -----------------------------------------------------------------------
    // Codex record rendering & live state
    // -----------------------------------------------------------------------

    fn parse_codex_user_turn(&self, record: u32) -> Result<Option<(u64, String)>, TranscriptError> {
        let Some(line) = self.parse::<CodexEventLine>(record)? else {
            return Ok(None);
        };
        let ts_ms = normalize::ts_ms(None, line.timestamp.as_deref());
        let raw = match line.payload.kind.as_deref() {
            Some("user_message") => line.payload.message.unwrap_or_default(),
            Some("item_completed") => line
                .payload
                .item
                .as_ref()
                .map(|item| extract_codex_content_text(&item.content))
                .unwrap_or_default(),
            _ => return Ok(None),
        };
        let cleaned = strip_injected_wrappers(&raw);
        if cleaned.is_empty() {
            return Ok(None);
        }
        Ok(Some((ts_ms, cleaned)))
    }

    fn codex_turn_settled_after(&self, position: usize) -> bool {
        (position + 1..self.branch.len())
            .any(|p| matches!(self.kind(p), ExtKind::User | ExtKind::TurnEnd))
    }

    fn codex_more_output_before_turn_end(&self, position: usize) -> bool {
        (position + 1..self.branch.len())
            .map(|p| self.kind(p))
            .take_while(|k| !matches!(k, ExtKind::User | ExtKind::TurnEnd))
            .any(|k| matches!(k, ExtKind::Assistant | ExtKind::ToolCall | ExtKind::Error))
    }

    fn render_codex_position(
        &self,
        position: usize,
        changed_since: Option<u32>,
        entries: &mut Vec<TranscriptEntry>,
    ) -> Result<(), TranscriptError> {
        let record = self.branch[position];
        let id = &*self.index.record(record).id;
        match self.kind(position) {
            ExtKind::User if changed_since.is_none() => {
                if let Some((ts_ms, text)) = self.parse_codex_user_turn(record)? {
                    entries.push(user_entry(id.to_owned(), ts_ms, &text));
                }
            }
            ExtKind::Assistant if changed_since.is_none() => {
                let Some(line) = self.parse::<CodexResponseItemLine>(record)? else {
                    return Ok(());
                };
                let Some(reply) = codex_message_reply_text(&line.payload.content) else {
                    return Ok(());
                };
                let ts_ms = normalize::ts_ms(None, line.timestamp.as_deref());
                let is_final = match line.payload.phase.as_deref() {
                    Some("final_answer") => true,
                    Some("commentary") => false,
                    _ => !self.codex_more_output_before_turn_end(position),
                };
                entries.push(TranscriptEntry::Reply {
                    id: format!("{id}:reply"),
                    ts_ms,
                    text: reply,
                    is_final,
                });
            }
            ExtKind::Reasoning if changed_since.is_none() => {
                let Some(line) = self.parse::<CodexResponseItemLine>(record)? else {
                    return Ok(());
                };
                let summary = line
                    .payload
                    .summary
                    .iter()
                    .filter_map(|s| s.text.as_deref())
                    .filter(|t| !t.trim().is_empty())
                    .collect::<Vec<_>>()
                    .join("\n\n");
                if !summary.is_empty() {
                    entries.push(TranscriptEntry::Thinking {
                        id: format!("{id}:thinking"),
                        ts_ms: normalize::ts_ms(None, line.timestamp.as_deref()),
                        text: summary,
                    });
                }
            }
            ExtKind::ToolCall => {
                let Some(line) = self.parse::<CodexResponseItemLine>(record)? else {
                    return Ok(());
                };
                let call_id = line
                    .payload
                    .call_id
                    .as_deref()
                    .or(line.payload.id.as_deref())
                    .unwrap_or(id);
                let result = self.index.result_for(call_id);
                let lost = self.codex_turn_settled_after(position);
                if let Some(seen) = changed_since {
                    let moved = match result {
                        Some((rec, _)) => rec >= seen,
                        None => lost,
                    };
                    if !moved {
                        return Ok(());
                    }
                }
                let tool = line
                    .payload
                    .name
                    .as_deref()
                    .or(line.payload.kind.as_deref())
                    .unwrap_or("tool");
                let status = match result {
                    Some((_, true)) => TranscriptStepStatus::Error,
                    Some((_, false)) => TranscriptStepStatus::Ok,
                    None if line.payload.kind.as_deref() == Some("web_search_call")
                        && line.payload.status.as_deref() == Some("completed") =>
                    {
                        TranscriptStepStatus::Ok
                    }
                    None if lost => TranscriptStepStatus::Error,
                    None => TranscriptStepStatus::Running,
                };
                let (intent, detail) = codex_tool_intent_and_detail(tool, &line.payload);
                entries.push(TranscriptEntry::Step {
                    id: format!("{id}:{call_id}"),
                    ts_ms: normalize::ts_ms(None, line.timestamp.as_deref()),
                    tool: tool.to_owned(),
                    intent,
                    status,
                    detail,
                });
            }
            ExtKind::Compaction if changed_since.is_none() => {
                let line = self.parse::<StampOnlyLine>(record)?;
                let ts_ms = line
                    .as_ref()
                    .map(|l| normalize::ts_ms(None, l.timestamp.as_deref()))
                    .unwrap_or(0);
                entries.push(TranscriptEntry::Summary {
                    id: id.to_owned(),
                    ts_ms,
                    text: SUMMARY_TEXT.to_owned(),
                    tokens_before: None,
                    tokens_after: None,
                });
            }
            ExtKind::TurnEnd if changed_since.is_none() => {
                let Some(line) = self.parse::<CodexEventLine>(record)? else {
                    return Ok(());
                };
                let ts_ms = normalize::ts_ms(None, line.timestamp.as_deref());
                let (status, error) = match line.payload.kind.as_deref() {
                    Some("turn_aborted") => (TranscriptTurnStatus::Aborted, None),
                    Some("task_complete") => {
                        let err = line.payload.error.filter(|e| !e.trim().is_empty());
                        if err.is_some() {
                            (TranscriptTurnStatus::Error, err)
                        } else {
                            (TranscriptTurnStatus::Done, None)
                        }
                    }
                    _ => return Ok(()),
                };
                entries.push(TranscriptEntry::TurnEnd {
                    id: format!("{id}:end"),
                    ts_ms,
                    status,
                    error,
                });
            }
            ExtKind::Error if changed_since.is_none() => {
                if !self.codex_more_output_before_turn_end(position) {
                    let Some(line) = self.parse::<CodexEventLine>(record)? else {
                        return Ok(());
                    };
                    let err = line
                        .payload
                        .message
                        .or(line.payload.error)
                        .filter(|e| !e.trim().is_empty());
                    entries.push(TranscriptEntry::TurnEnd {
                        id: format!("{id}:end"),
                        ts_ms: normalize::ts_ms(None, line.timestamp.as_deref()),
                        status: TranscriptTurnStatus::Error,
                        error: err,
                    });
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn codex_current_model(&self) -> Result<Option<TranscriptModel>, TranscriptError> {
        for &record in self.branch.iter().rev() {
            if self.index.record(record).kind != ExtKind::ModelChange {
                continue;
            }
            let Some(line) = self.parse::<CodexTurnContextLine>(record)? else {
                continue;
            };
            let Some(model) = line.payload.model.filter(|m| !m.is_empty()) else {
                continue;
            };
            let thinking_level = line
                .payload
                .effort
                .filter(|e| THINKING_LEVELS.contains(&e.as_str()));
            return Ok(Some(TranscriptModel {
                provider: self
                    .index
                    .model_provider
                    .clone()
                    .unwrap_or_else(|| "openai".to_owned()),
                id: model,
                harness: Some(self.index.format.harness_name().to_owned()),
                thinking_level,
                thinking_auto: false,
            }));
        }
        Ok(None)
    }

    fn codex_current_working(&self) -> Result<Option<TranscriptWorking>, TranscriptError> {
        let last_turn_end = (0..self.branch.len())
            .rev()
            .find(|&p| self.kind(p) == ExtKind::TurnEnd);
        let search_start = last_turn_end.map_or(0, |p| p + 1);
        for position in (search_start..self.branch.len()).rev() {
            if self.kind(position) == ExtKind::ToolCall {
                let record = self.branch[position];
                let Some(line) = self.parse::<CodexResponseItemLine>(record)? else {
                    continue;
                };
                let id = &*self.index.record(record).id;
                let call_id = line
                    .payload
                    .call_id
                    .as_deref()
                    .or(line.payload.id.as_deref())
                    .unwrap_or(id);
                if self.index.result_for(call_id).is_none()
                    && !(line.payload.kind.as_deref() == Some("web_search_call")
                        && line.payload.status.as_deref() == Some("completed"))
                {
                    let tool = line
                        .payload
                        .name
                        .as_deref()
                        .or(line.payload.kind.as_deref())
                        .unwrap_or("tool");
                    let (intent, _) = codex_tool_intent_and_detail(tool, &line.payload);
                    return Ok(Some(TranscriptWorking {
                        intent,
                        tool: tool.to_owned(),
                        since_ms: normalize::ts_ms(None, line.timestamp.as_deref()),
                    }));
                }
            }
        }
        // If `task_started` or `User` appeared after the last `TurnEnd`, the
        // model is actively working on a turn.
        if let Some(pos) = (search_start..self.branch.len())
            .rev()
            .find(|&p| matches!(self.kind(p), ExtKind::TurnStart | ExtKind::User))
        {
            let since_ms = self
                .parse::<StampOnlyLine>(self.branch[pos])?
                .map(|l| normalize::ts_ms(None, l.timestamp.as_deref()))
                .unwrap_or(0);
            return Ok(Some(TranscriptWorking {
                intent: "Thinking".to_owned(),
                tool: "codex".to_owned(),
                since_ms,
            }));
        }
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// Per-line serde models (parsed only for rendered records on the page)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct StampOnlyLine {
    #[serde(default)]
    timestamp: Option<String>,
}

#[derive(Deserialize)]
struct ClaudeUserLine {
    #[serde(default)]
    timestamp: Option<String>,
    message: ClaudeUserMessage,
}

#[derive(Deserialize)]
struct ClaudeUserMessage {
    #[serde(default)]
    content: Value,
}

#[derive(Deserialize)]
struct ClaudeAssistantLine {
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(rename = "isApiErrorMessage", default)]
    is_api_error_message: Option<bool>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    effort: Option<String>,
    message: ClaudeAssistantMessage,
}

#[derive(Deserialize)]
struct ClaudeAssistantMessage {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    content: Vec<ClaudeAssistantBlock>,
    #[serde(default)]
    stop_reason: Option<String>,
}

#[derive(Deserialize)]
struct ClaudeAssistantBlock {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    thinking: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    input: Option<Value>,
}

#[derive(Deserialize)]
struct ClaudeCompactLine {
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(rename = "compactMetadata", default)]
    compact_metadata: Option<ClaudeCompactMeta>,
}

#[derive(Deserialize)]
struct ClaudeCompactMeta {
    #[serde(rename = "preTokens", default)]
    pre_tokens: Option<u64>,
}

#[derive(Deserialize)]
struct ClaudeErrorLine {
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    content: Option<String>,
}

#[derive(Deserialize)]
struct CodexEventLine {
    #[serde(default)]
    timestamp: Option<String>,
    payload: CodexEventPayload,
}

#[derive(Deserialize)]
struct CodexEventPayload {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    item: Option<CodexEventItem>,
}

#[derive(Deserialize)]
struct CodexEventItem {
    #[serde(default)]
    content: Vec<CodexContentBlock>,
}

#[derive(Deserialize)]
struct CodexContentBlock {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    text: Option<String>,
}

#[derive(Deserialize)]
struct CodexResponseItemLine {
    #[serde(default)]
    timestamp: Option<String>,
    payload: CodexResponseItemPayload,
}

#[derive(Deserialize)]
struct CodexResponseItemPayload {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    call_id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    phase: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    arguments: Option<String>,
    #[serde(default)]
    input: Option<Value>,
    #[serde(default)]
    action: Option<Value>,
    #[serde(default)]
    content: Vec<CodexContentBlock>,
    #[serde(default)]
    summary: Vec<CodexSummaryBlock>,
}

#[derive(Deserialize)]
struct CodexSummaryBlock {
    #[serde(default)]
    text: Option<String>,
}

#[derive(Deserialize)]
struct CodexTurnContextLine {
    payload: CodexTurnContextPayload,
}

#[derive(Deserialize)]
struct CodexTurnContextPayload {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    effort: Option<String>,
}

// ---------------------------------------------------------------------------
// Normalization helpers
// ---------------------------------------------------------------------------

fn is_claude_interrupt_marker(text: &str) -> bool {
    let trimmed = text.trim();
    trimmed == "[Request interrupted by user]"
        || trimmed == "[Request interrupted by user for tool use]"
}

fn extract_claude_user_text(content: &Value) -> String {
    match content {
        Value::String(text) => text.clone(),
        Value::Array(blocks) => blocks
            .iter()
            .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|b| b.get("text").and_then(Value::as_str))
            .filter(|t| !t.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n\n"),
        _ => String::new(),
    }
}

fn claude_reply_text(blocks: &[ClaudeAssistantBlock]) -> Option<String> {
    let reply = blocks
        .iter()
        .filter(|b| b.kind == "text")
        .filter_map(|b| b.text.as_deref())
        .filter(|t| !t.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");
    (!reply.is_empty()).then_some(reply)
}

fn extract_codex_content_text(blocks: &[CodexContentBlock]) -> String {
    blocks
        .iter()
        .filter(|b| {
            matches!(
                b.kind.as_str(),
                "text" | "input_text" | "output_text" | "Text"
            )
        })
        .filter_map(|b| b.text.as_deref())
        .filter(|t| !t.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn codex_message_reply_text(blocks: &[CodexContentBlock]) -> Option<String> {
    let reply = extract_codex_content_text(blocks);
    (!reply.is_empty()).then_some(reply)
}

/// Remove injected reminder, hook-output, and command-wrapper blocks from user
/// text while preserving any real user text outside them.
fn strip_injected_wrappers(text: &str) -> String {
    let mut out = text.to_owned();
    for tag in HIDDEN_XML_TAGS {
        let open = format!("<{tag}");
        let close = format!("</{tag}>");
        loop {
            let Some(start) = out.find(&open) else {
                break;
            };
            // Ensure the tag name ends at `>` or whitespace so `<skill>` does
            // not match `<skilled>`.
            let after_name = start + open.len();
            let valid_boundary = out
                .as_bytes()
                .get(after_name)
                .is_some_and(|&b| b == b'>' || b.is_ascii_whitespace());
            if !valid_boundary {
                break;
            }
            let Some(rel_end) = out[after_name..].find(&close) else {
                // Unclosed wrapper tag: stop so we never loop infinitely.
                break;
            };
            let end = after_name + rel_end + close.len();
            out.replace_range(start..end, "");
        }
    }
    let trimmed = out.trim();
    if trimmed.starts_with("# AGENTS.md instructions for ") && trimmed.contains("<INSTRUCTIONS>") {
        return String::new();
    }
    trimmed.to_owned()
}

fn ext_step_intent(tool: &str, args: Option<&Value>) -> String {
    args.and_then(|v| {
        v.get("description")
            .or_else(|| v.get("justification"))
            .or_else(|| v.get("intent"))
            .and_then(Value::as_str)
    })
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or(tool)
    .to_owned()
}

fn ext_step_detail(args: Option<&Value>) -> Option<String> {
    let args = args?;
    let raw = match args {
        Value::String(s) => s.clone(),
        Value::Object(map) => EXT_DETAIL_KEYS
            .iter()
            .find_map(|key| map.get(*key).and_then(Value::as_str))
            .map(str::to_owned)
            .or_else(|| (!map.is_empty()).then(|| args.to_string()))?,
        _ => return None,
    };
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| truncate_chars(trimmed, DETAIL_MAX_CHARS))
}

fn codex_tool_intent_and_detail(
    tool: &str,
    payload: &CodexResponseItemPayload,
) -> (String, Option<String>) {
    if let Some(args_str) = payload.arguments.as_deref() {
        if let Ok(parsed) = serde_json::from_str::<Value>(args_str) {
            return (
                ext_step_intent(tool, Some(&parsed)),
                ext_step_detail(Some(&parsed)),
            );
        }
        let trimmed = args_str.trim();
        let detail = (!trimmed.is_empty()).then(|| truncate_chars(trimmed, DETAIL_MAX_CHARS));
        return (tool.to_owned(), detail);
    }
    if let Some(input) = payload.input.as_ref() {
        match input {
            Value::String(s) => {
                if let Ok(parsed) = serde_json::from_str::<Value>(s) {
                    if parsed.is_object() {
                        return (
                            ext_step_intent(tool, Some(&parsed)),
                            ext_step_detail(Some(&parsed)),
                        );
                    }
                }
                let detail = summarize_codex_text_input(s);
                return (tool.to_owned(), detail);
            }
            other => {
                return (
                    ext_step_intent(tool, Some(other)),
                    ext_step_detail(Some(other)),
                );
            }
        }
    }
    if let Some(action) = payload.action.as_ref() {
        return (
            ext_step_intent(tool, Some(action)),
            ext_step_detail(Some(action)),
        );
    }
    (tool.to_owned(), None)
}

fn summarize_codex_text_input(input: &str) -> Option<String> {
    // For `apply_patch`, surface the first patched file path instead of `*** Begin Patch`.
    for line in input.lines() {
        let trimmed = line.trim();
        for prefix in [
            "*** Update File: ",
            "*** Add File: ",
            "*** Delete File: ",
            "*** Move to: ",
        ] {
            if let Some(path) = trimmed.strip_prefix(prefix) {
                let path = path.trim();
                if !path.is_empty() {
                    return Some(truncate_chars(path, DETAIL_MAX_CHARS));
                }
            }
        }
    }
    input
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| truncate_chars(line, DETAIL_MAX_CHARS))
}

fn truncate_chars(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::time::Instant;

    use serde_json::json;

    use super::*;
    use crate::api::schema::TranscriptAuthor;
    use crate::terminal::TurnOrigin;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "herdr-ext-transcript-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_lines(path: &Path, lines: &[Value]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut f = File::create(path).unwrap();
        for line in lines {
            writeln!(f, "{}", serde_json::to_string(line).unwrap()).unwrap();
        }
    }

    fn append_raw(path: &Path, text: &str) {
        let mut f = fs::OpenOptions::new().append(true).open(path).unwrap();
        f.write_all(text.as_bytes()).unwrap();
    }

    fn default_req() -> PageRequest {
        PageRequest::default()
    }

    // -----------------------------------------------------------------------
    // Claude Code tests
    // -----------------------------------------------------------------------

    #[test]
    fn claude_maps_turns_thinking_tools_compaction_wrappers_and_errors() {
        let dir = temp_dir("claude-full");
        let sid = "claude-sess-1";
        let path = dir.join(format!("{sid}.jsonl"));

        write_lines(
            &path,
            &[
                // Hidden metadata & wrapper-only user lines
                json!({"type": "file-history-snapshot", "messageId": "m0"}),
                json!({
                    "type": "user", "uuid": "u0", "parentUuid": null, "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:00.000Z", "isMeta": true,
                    "message": {"role": "user", "content": "meta prompt"}
                }),
                json!({
                    "type": "user", "uuid": "u1", "parentUuid": "u0", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:01.000Z",
                    "message": {"role": "user", "content": "<local-command-caveat>caveat</local-command-caveat><command-name>/clear</command-name>"}
                }),
                // Real user turn with an injected reminder attached
                json!({
                    "type": "user", "uuid": "u2", "parentUuid": "u1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:02.000Z",
                    "message": {"role": "user", "content": "<system-reminder>secret hint</system-reminder>\nCheck the build"}
                }),
                // Sidechain record must be ignored and must not steal the branch leaf
                json!({
                    "type": "assistant", "uuid": "side1", "parentUuid": "u2", "sessionId": sid,
                    "isSidechain": true, "timestamp": "2026-12-27T10:00:02.500Z",
                    "message": {"role": "assistant", "model": "claude-sonnet-4-6", "content": [{"type": "text", "text": "sidechain"}]}
                }),
                // Multi-line assistant message: thinking, then tool_use
                json!({
                    "type": "assistant", "uuid": "a1", "parentUuid": "u2", "sessionId": sid,
                    "effort": "high", "timestamp": "2026-12-27T10:00:03.000Z",
                    "message": {"id": "msg_1", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": null,
                        "content": [{"type": "thinking", "thinking": "Inspecting cargo output"}]}
                }),
                json!({
                    "type": "assistant", "uuid": "a2", "parentUuid": "a1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:04.000Z",
                    "message": {"id": "msg_1", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "tool_use",
                        "content": [
                            {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "cargo check", "description": "Run cargo check"}},
                            {"type": "tool_use", "id": "t2", "name": "Read", "input": {"file_path": "/tmp/foo.rs"}}
                        ]}
                }),
                // Tool results: one ok, one error
                json!({
                    "type": "user", "uuid": "tr1", "parentUuid": "a2", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:05.000Z",
                    "message": {"role": "user", "content": [
                        {"type": "tool_result", "tool_use_id": "t1", "content": "ok", "is_error": false},
                        {"type": "tool_result", "tool_use_id": "t2", "content": "missing", "is_error": true}
                    ]}
                }),
                // Attachment node on the parent chain (must stay in by_id so chain doesn't break!)
                json!({
                    "type": "attachment", "uuid": "att1", "parentUuid": "tr1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:05.500Z"
                }),
                // Final reply
                json!({
                    "type": "assistant", "uuid": "a3", "parentUuid": "att1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:06.000Z",
                    "message": {"id": "msg_2", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                        "content": [{"type": "text", "text": "Build passed; `/tmp/foo.rs` was missing."}]}
                }),
                // Compaction boundary using logicalParentUuid
                json!({
                    "type": "system", "subtype": "compact_boundary", "uuid": "c1",
                    "parentUuid": null, "logicalParentUuid": "a3", "sessionId": sid,
                    "timestamp": "2026-12-27T10:01:00.000Z",
                    "compactMetadata": {"trigger": "auto", "preTokens": 120000}
                }),
                // Post-compaction hidden summary user message
                json!({
                    "type": "user", "uuid": "cs1", "parentUuid": "c1", "sessionId": sid,
                    "isCompactSummary": true, "timestamp": "2026-12-27T10:01:01.000Z",
                    "message": {"role": "user", "content": "Auto-generated summary for model"}
                }),
                // Follow-up turn that hits an API error
                json!({
                    "type": "user", "uuid": "u3", "parentUuid": "cs1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:02:00.000Z",
                    "message": {"role": "user", "content": "Deploy it"}
                }),
                json!({
                    "type": "assistant", "uuid": "a4", "parentUuid": "u3", "sessionId": sid,
                    "isApiErrorMessage": true, "error": "rate_limit_error",
                    "timestamp": "2026-12-27T10:02:01.000Z",
                    "message": {"id": "msg_3", "role": "assistant", "model": "<synthetic>", "stop_reason": "stop_sequence",
                        "content": [{"type": "text", "text": "Rate limit exceeded"}]}
                }),
            ],
        );

        let page = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        assert_eq!(page.session_id, sid);
        assert_eq!(page.working, None);
        assert_eq!(
            page.model,
            Some(TranscriptModel {
                provider: "anthropic".into(),
                id: "claude-sonnet-4-6".into(),
                harness: Some("claude".into()),
                thinking_level: Some("high".into()),
                thinking_auto: false,
            })
        );

        // Verify entries in exact order
        assert_eq!(page.entries.len(), 9, "entries: {:?}", page.entries);
        match &page.entries[0] {
            TranscriptEntry::User {
                id, text, author, ..
            } => {
                assert_eq!(id, "u2");
                assert_eq!(text, "Check the build");
                assert_eq!(*author, TranscriptAuthor::Owner);
            }
            other => panic!("expected user, got {other:?}"),
        }
        assert!(
            matches!(&page.entries[1], TranscriptEntry::Thinking { text, .. } if text == "Inspecting cargo output")
        );
        assert!(matches!(
            &page.entries[2],
            TranscriptEntry::Step { tool, intent, status, detail, .. }
            if tool == "Bash" && intent == "Run cargo check" && *status == TranscriptStepStatus::Ok && detail.as_deref() == Some("cargo check")
        ));
        assert!(matches!(
            &page.entries[3],
            TranscriptEntry::Step { tool, intent, status, detail, .. }
            if tool == "Read" && intent == "Read" && *status == TranscriptStepStatus::Error && detail.as_deref() == Some("/tmp/foo.rs")
        ));
        assert!(matches!(
            &page.entries[4],
            TranscriptEntry::Reply { text, is_final, .. }
            if text.contains("Build passed") && *is_final
        ));
        assert!(matches!(
            &page.entries[5],
            TranscriptEntry::TurnEnd {
                status: TranscriptTurnStatus::Done,
                error: None,
                ..
            }
        ));
        assert!(matches!(
            &page.entries[6],
            TranscriptEntry::Summary {
                tokens_before: Some(120000),
                ..
            }
        ));
        assert!(
            matches!(&page.entries[7], TranscriptEntry::User { id, text, .. } if id == "u3" && text == "Deploy it")
        );
        assert!(matches!(
            &page.entries[8],
            TranscriptEntry::TurnEnd { status: TranscriptTurnStatus::Error, error: Some(e), .. }
            if e == "rate_limit_error"
        ));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn claude_partial_line_running_tool_and_incremental_after_poll() {
        let dir = temp_dir("claude-partial");
        let sid = "claude-sess-partial";
        let path = dir.join(format!("{sid}.jsonl"));

        write_lines(
            &path,
            &[
                json!({
                    "type": "user", "uuid": "u1", "parentUuid": null, "sessionId": sid,
                    "timestamp": "2026-12-27T11:00:00.000Z",
                    "message": {"role": "user", "content": "Run tests"}
                }),
                json!({
                    "type": "assistant", "uuid": "a1", "parentUuid": "u1", "sessionId": sid,
                    "timestamp": "2026-12-27T11:00:01.000Z",
                    "message": {"id": "m1", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "tool_use",
                        "content": [{"type": "tool_use", "id": "call1", "name": "Bash", "input": {"command": "pytest", "description": "Run pytest"}}]}
                }),
            ],
        );
        // Append an incomplete (partial) JSONL line without trailing newline.
        append_raw(
            &path,
            r#"{"type":"user","uuid":"tr1","parentUuid":"a1","sessionId":"claude-sess-partial""#,
        );

        let page1 = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        assert!(matches!(
            page1.working.as_ref(),
            Some(TranscriptWorking { tool, intent, .. }) if tool == "Bash" && intent == "Run pytest"
        ));
        assert!(matches!(
            page1.entries.last(),
            Some(TranscriptEntry::Step {
                status: TranscriptStepStatus::Running,
                ..
            })
        ));

        // Finish writing the partial line + a final reply.
        append_raw(
            &path,
            r#","timestamp":"2026-12-27T11:00:02.000Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"call1","content":"all passed","is_error":false}]}}"#,
        );
        append_raw(&path, "\n");
        append_raw(
            &path,
            &format!(
                "{}\n",
                json!({
                    "type": "assistant", "uuid": "a2", "parentUuid": "tr1", "sessionId": sid,
                    "timestamp": "2026-12-27T11:00:03.000Z",
                    "message": {"id": "m2", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                        "content": [{"type": "text", "text": "All tests passed."}]}
                })
            ),
        );

        let page2 = read_page(
            ExternalFormat::Claude,
            &path,
            Some(sid),
            &PageRequest {
                after: Some(page1.after.clone()),
                ..default_req()
            },
        )
        .unwrap();
        assert_eq!(page2.working, None);
        // Step call1 must be re-sent as Ok, followed by Reply + TurnEnd.
        assert_eq!(page2.resent.as_deref(), Some(&["a1:call1".to_string()][..]));
        assert!(matches!(
            &page2.entries[0],
            TranscriptEntry::Step { id, status: TranscriptStepStatus::Ok, .. } if id == "a1:call1"
        ));
        assert!(matches!(
            &page2.entries[1],
            TranscriptEntry::Reply { text, is_final: true, .. } if text == "All tests passed."
        ));
        assert!(matches!(
            &page2.entries[2],
            TranscriptEntry::TurnEnd {
                status: TranscriptTurnStatus::Done,
                ..
            }
        ));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn claude_fork_and_resume_branch_switch_and_wrong_session_refusal() {
        let dir = temp_dir("claude-resolve");
        let cfg1 = dir.join("claude-work");
        let cfg2 = dir.join("claude-personal");
        let sid = "sess-abc-123";
        let other_sid = "sess-other-999";
        let p1 = cfg1
            .join("projects")
            .join("proj-a")
            .join(format!("{sid}.jsonl"));
        let p_other = cfg2
            .join("projects")
            .join("proj-b")
            .join(format!("{other_sid}.jsonl"));

        write_lines(
            &p1,
            &[
                json!({
                    "type": "user", "uuid": "u1", "parentUuid": null, "sessionId": sid,
                    "timestamp": "2026-12-27T12:00:00.000Z",
                    "message": {"role": "user", "content": "First"}
                }),
                json!({
                    "type": "assistant", "uuid": "a1", "parentUuid": "u1", "sessionId": sid,
                    "timestamp": "2026-12-27T12:00:01.000Z",
                    "message": {"role": "assistant", "stop_reason": "end_turn", "content": [{"type": "text", "text": "Old branch"}]}
                }),
                // Forked/resumed branch rooted at u1
                json!({
                    "type": "assistant", "uuid": "a2", "parentUuid": "u1", "sessionId": sid,
                    "timestamp": "2026-12-27T12:00:02.000Z",
                    "message": {"role": "assistant", "stop_reason": "end_turn", "content": [{"type": "text", "text": "New branch"}]}
                }),
            ],
        );
        write_lines(
            &p_other,
            &[json!({
                "type": "user", "uuid": "x1", "parentUuid": null, "sessionId": other_sid,
                "timestamp": "2026-12-27T12:00:00.000Z",
                "message": {"role": "user", "content": "Private other session"}
            })],
        );

        // Discovery across per-account config dirs finds the exact session.
        let found = resolve_session_path(
            ExternalFormat::Claude,
            Some(sid),
            None,
            &[cfg1.clone(), cfg2.clone()],
        );
        assert_eq!(
            found.as_deref(),
            Some(fs::canonicalize(&p1).unwrap().as_path())
        );

        // Wrong-session refusal: reported path belongs to other_sid, not sid.
        assert_eq!(
            resolve_session_path(ExternalFormat::Claude, Some(sid), Some(&p_other), &[]),
            None
        );
        // No session id and no path -> refused.
        assert_eq!(
            resolve_session_path(ExternalFormat::Claude, None, None, &[cfg1.clone()]),
            None
        );
        // Ambiguous duplicate across two config dirs -> refused.
        let dup = cfg2
            .join("projects")
            .join("proj-a")
            .join(format!("{sid}.jsonl"));
        fs::create_dir_all(dup.parent().unwrap()).unwrap();
        fs::copy(&p1, &dup).unwrap();
        assert_eq!(
            resolve_session_path(
                ExternalFormat::Claude,
                Some(sid),
                None,
                &[cfg1.clone(), cfg2.clone()]
            ),
            None
        );

        // Active branch only shows "New branch", never "Old branch".
        let page = read_page(ExternalFormat::Claude, &p1, Some(sid), &default_req()).unwrap();
        assert!(page
            .entries
            .iter()
            .any(|e| matches!(e, TranscriptEntry::Reply { text, .. } if text == "New branch")));
        assert!(!page
            .entries
            .iter()
            .any(|e| matches!(e, TranscriptEntry::Reply { text, .. } if text == "Old branch")));

        let _ = fs::remove_dir_all(dir);
    }

    // -----------------------------------------------------------------------
    // Codex tests (older + newer issue #140 format)
    // -----------------------------------------------------------------------

    #[test]
    fn codex_newer_and_older_formats_dedup_tools_compaction_and_errors() {
        let dir = temp_dir("codex-full");
        let tid = "019b1234-5678-7000-8000-000000000001";
        let path = dir.join(format!("rollout-2026-12-27T10-00-00-{tid}.jsonl"));

        write_lines(
            &path,
            &[
                json!({
                    "type": "session_meta", "timestamp": "2026-12-27T10:00:00.000Z",
                    "payload": {"id": tid, "model_provider": "openai"}
                }),
                json!({
                    "type": "turn_context", "timestamp": "2026-12-27T10:00:00.100Z",
                    "payload": {"model": "gpt-5.3-codex", "effort": "high"}
                }),
                json!({
                    "type": "event_msg", "timestamp": "2026-12-27T10:00:01.000Z",
                    "payload": {"type": "task_started", "turn_id": "t1"}
                }),
                // Hidden developer + AGENTS.md + duplicate response_item user message
                json!({
                    "type": "response_item", "timestamp": "2026-12-27T10:00:01.100Z",
                    "payload": {"type": "message", "role": "developer", "content": [{"type": "input_text", "text": "dev instructions"}]}
                }),
                json!({
                    "type": "response_item", "timestamp": "2026-12-27T10:00:01.200Z",
                    "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "<environment_context>cwd=/tmp</environment_context>"}]}
                }),
                json!({
                    "type": "response_item", "timestamp": "2026-12-27T10:00:01.300Z",
                    "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Fix the bug"}]}
                }),
                // Newer format (herdr#140): UserMessage inside item_completed
                json!({
                    "type": "event_msg", "timestamp": "2026-12-27T10:00:01.400Z",
                    "payload": {"type": "item_completed", "item": {
                        "type": "UserMessage", "id": "um1",
                        "content": [{"type": "text", "text": "Fix the bug"}]
                    }}
                }),
                // Duplicate reasoning event + authoritative response_item reasoning
                json!({
                    "type": "event_msg", "timestamp": "2026-12-27T10:00:02.000Z",
                    "payload": {"type": "item_completed", "item": {"type": "Reasoning", "id": "r1", "summary_text": ["Checking parser"]}}
                }),
                json!({
                    "type": "response_item", "timestamp": "2026-12-27T10:00:02.100Z",
                    "payload": {"type": "reasoning", "id": "r1", "summary": [{"type": "summary_text", "text": "Checking parser"}]}
                }),
                // Newer custom_tool_call + duplicate CommandExecution + output with exit_code 0
                json!({
                    "type": "response_item", "timestamp": "2026-12-27T10:00:03.000Z",
                    "payload": {"type": "custom_tool_call", "call_id": "call_1", "name": "exec", "input": "{\"cmd\":\"cargo test\",\"description\":\"Run unit tests\"}"}
                }),
                json!({
                    "type": "event_msg", "timestamp": "2026-12-27T10:00:03.500Z",
                    "payload": {"type": "item_completed", "item": {"type": "CommandExecution", "id": "ce1", "command": "cargo test"}}
                }),
                json!({
                    "type": "response_item", "timestamp": "2026-12-27T10:00:04.000Z",
                    "payload": {"type": "custom_tool_call_output", "call_id": "call_1", "output": "{\"metadata\":{\"exit_code\":0}}"}
                }),
                // Duplicate AgentMessage + authoritative response_item assistant message
                json!({
                    "type": "event_msg", "timestamp": "2026-12-27T10:00:05.000Z",
                    "payload": {"type": "item_completed", "item": {"type": "AgentMessage", "id": "am1", "phase": "final_answer", "content": [{"type": "text", "text": "Fixed it."}]}}
                }),
                json!({
                    "type": "response_item", "timestamp": "2026-12-27T10:00:05.100Z",
                    "payload": {"type": "message", "id": "am1", "role": "assistant", "phase": "final_answer", "content": [{"type": "output_text", "text": "Fixed it."}]}
                }),
                json!({
                    "type": "event_msg", "timestamp": "2026-12-27T10:00:05.200Z",
                    "payload": {"type": "task_complete", "turn_id": "t1"}
                }),
                // Compaction (both compacted + context_compacted back-to-back must dedup to 1 Summary)
                json!({"type": "compacted", "timestamp": "2026-12-27T10:01:00.000Z", "payload": {"message": "summary"}}),
                json!({"type": "event_msg", "timestamp": "2026-12-27T10:01:00.100Z", "payload": {"type": "context_compacted"}}),
                // Older format turn: user_message + function_call + failing output + turn_aborted
                json!({
                    "type": "event_msg", "timestamp": "2026-12-27T10:02:00.000Z",
                    "payload": {"type": "user_message", "message": "Try again"}
                }),
                json!({
                    "type": "response_item", "timestamp": "2026-12-27T10:02:01.000Z",
                    "payload": {"type": "function_call", "call_id": "fc1", "name": "shell_command", "arguments": "{\"command\":\"false\"}"}
                }),
                json!({
                    "type": "response_item", "timestamp": "2026-12-27T10:02:02.000Z",
                    "payload": {"type": "function_call_output", "call_id": "fc1", "output": "Process exited with code 1"}
                }),
                json!({
                    "type": "event_msg", "timestamp": "2026-12-27T10:02:03.000Z",
                    "payload": {"type": "turn_aborted", "reason": "interrupted"}
                }),
            ],
        );

        let page = read_page(ExternalFormat::Codex, &path, Some(tid), &default_req()).unwrap();
        assert_eq!(page.session_id, tid);
        assert_eq!(page.working, None);
        assert_eq!(
            page.model,
            Some(TranscriptModel {
                provider: "openai".into(),
                id: "gpt-5.3-codex".into(),
                harness: Some("codex".into()),
                thinking_level: Some("high".into()),
                thinking_auto: false,
            })
        );

        // No duplicate user, thinking, reply, tool, or summary entries!
        assert_eq!(page.entries.len(), 9, "entries: {:?}", page.entries);
        assert!(
            matches!(&page.entries[0], TranscriptEntry::User { text, .. } if text == "Fix the bug")
        );
        assert!(
            matches!(&page.entries[1], TranscriptEntry::Thinking { text, .. } if text == "Checking parser")
        );
        assert!(matches!(
            &page.entries[2],
            TranscriptEntry::Step { tool, intent, status: TranscriptStepStatus::Ok, detail, .. }
            if tool == "exec" && intent == "Run unit tests" && detail.as_deref() == Some("cargo test")
        ));
        assert!(
            matches!(&page.entries[3], TranscriptEntry::Reply { text, is_final: true, .. } if text == "Fixed it.")
        );
        assert!(matches!(
            &page.entries[4],
            TranscriptEntry::TurnEnd {
                status: TranscriptTurnStatus::Done,
                ..
            }
        ));
        assert!(matches!(&page.entries[5], TranscriptEntry::Summary { .. }));
        assert!(
            matches!(&page.entries[6], TranscriptEntry::User { text, .. } if text == "Try again")
        );
        assert!(matches!(
            &page.entries[7],
            TranscriptEntry::Step { tool, status: TranscriptStepStatus::Error, detail, .. }
            if tool == "shell_command" && detail.as_deref() == Some("false")
        ));
        assert!(matches!(
            &page.entries[8],
            TranscriptEntry::TurnEnd {
                status: TranscriptTurnStatus::Aborted,
                ..
            }
        ));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn codex_rollout_discovery_wrong_session_refusal_paging_and_origin_marking() {
        let dir = temp_dir("codex-paging");
        let codex_home = dir.join("codex-home");
        let tid = "019b9999-0000-7000-8000-000000000002";
        let other_tid = "019b9999-0000-7000-8000-000000000003";
        let rollout = codex_home
            .join("sessions")
            .join("2026")
            .join("12")
            .join("27")
            .join(format!("rollout-2026-12-27T12-00-00-{tid}.jsonl"));
        let other_rollout = codex_home
            .join("sessions")
            .join("2026")
            .join("12")
            .join("27")
            .join(format!("rollout-2026-12-27T12-00-00-{other_tid}.jsonl"));

        let mut lines = vec![json!({
            "type": "session_meta", "timestamp": "2026-12-27T12:00:00.000Z",
            "payload": {"id": tid, "model_provider": "openai"}
        })];
        for i in 0..6 {
            lines.push(json!({
                "type": "event_msg", "timestamp": format!("2026-12-27T12:00:{:02}.000Z", i * 2 + 1),
                "payload": {"type": "item_completed", "item": {
                    "type": "UserMessage", "id": format!("u{i}"),
                    "content": [{"type": "text", "text": format!("Question {i}")}]
                }}
            }));
            lines.push(json!({
                "type": "response_item", "timestamp": format!("2026-12-27T12:00:{:02}.500Z", i * 2 + 1),
                "payload": {"type": "message", "id": format!("a{i}"), "role": "assistant", "phase": "final_answer",
                    "content": [{"type": "output_text", "text": format!("Answer {i} ![plot](/tmp/plot-{i}.png)")}]}
            }));
        }
        write_lines(&rollout, &lines);
        write_lines(
            &other_rollout,
            &[json!({
                "type": "session_meta", "timestamp": "2026-12-27T12:00:00.000Z",
                "payload": {"id": other_tid}
            })],
        );

        // Discovery by CODEX_HOME/sessions finds the exact rollout.
        assert_eq!(
            resolve_session_path(
                ExternalFormat::Codex,
                Some(tid),
                None,
                &[codex_home.clone()]
            ),
            Some(fs::canonicalize(&rollout).unwrap())
        );
        // Wrong-session refusal when reported path declares other_tid.
        assert_eq!(
            resolve_session_path(ExternalFormat::Codex, Some(tid), Some(&other_rollout), &[]),
            None
        );

        // Paging with limit=2 + origin marking (owner vs guest).
        let q5_ms = normalize::parse_iso8601_ms("2026-12-27T12:00:11.000Z").unwrap();
        let brokered = vec![BrokeredPrompt {
            submitted_unix_ms: q5_ms,
            sha256: origin::text_digest("Question 5"),
            origin: TurnOrigin::Mine,
        }];
        let newest = read_page(
            ExternalFormat::Codex,
            &rollout,
            Some(tid),
            &PageRequest {
                limit: Some(2),
                brokered_prompts: brokered.clone(),
                ..default_req()
            },
        )
        .unwrap();
        assert!(newest.before.is_some());
        assert_eq!(newest.entries.len(), 4); // Q4, A4, Q5, A5
        assert!(matches!(
            &newest.entries[2],
            TranscriptEntry::User { text, origin: Some(TurnOrigin::Mine), .. } if text == "Question 5"
        ));

        // Guest view must hide `Mine` origin.
        let guest_page = read_page(
            ExternalFormat::Codex,
            &rollout,
            Some(tid),
            &PageRequest {
                limit: Some(2),
                brokered_prompts: brokered,
                guest: true,
                ..default_req()
            },
        )
        .unwrap();
        assert!(matches!(
            &guest_page.entries[2],
            TranscriptEntry::User { text, origin: None, .. } if text == "Question 5"
        ));

        // Backward paging with `before` cursor.
        let older = read_page(
            ExternalFormat::Codex,
            &rollout,
            Some(tid),
            &PageRequest {
                before: newest.before.clone(),
                limit: Some(2),
                ..default_req()
            },
        )
        .unwrap();
        assert!(
            matches!(&older.entries[0], TranscriptEntry::User { text, .. } if text == "Question 2")
        );
        assert!(older.before.is_some());

        // Inline image authorization sees images in replies only.
        assert!(contains_reply_image(
            ExternalFormat::Codex,
            &rollout,
            &ImageScope::default(),
            Path::new("/tmp/plot-5.png"),
        )
        .unwrap());
        assert!(!contains_reply_image(
            ExternalFormat::Codex,
            &rollout,
            &ImageScope::default(),
            Path::new("/tmp/not-referenced.png"),
        )
        .unwrap());

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn fifty_megabyte_session_read_cost_is_bounded() {
        let dir = temp_dir("bench-50mb");
        let sid = "bench-claude-50mb";
        let path = dir.join(format!("{sid}.jsonl"));
        let pad = "x".repeat(8192);
        {
            let mut f = std::io::BufWriter::with_capacity(1 << 20, File::create(&path).unwrap());
            let mut parent = "null".to_owned();
            let mut written = 0usize;
            let mut turn = 0usize;
            while written < 50 * 1024 * 1024 {
                let u = format!("u{turn}");
                let a = format!("a{turn}");
                let tr = format!("tr{turn}");
                let l1 = format!(
                    r#"{{"type":"user","uuid":"{u}","parentUuid":{parent},"sessionId":"{sid}","timestamp":"2026-12-27T10:00:00.000Z","message":{{"role":"user","content":"Turn {turn}"}}}}"#
                );
                let l2 = format!(
                    r#"{{"type":"assistant","uuid":"{a}","parentUuid":"{u}","sessionId":"{sid}","timestamp":"2026-12-27T10:00:01.000Z","message":{{"role":"assistant","model":"claude-sonnet-4-6","stop_reason":"tool_use","content":[{{"type":"tool_use","id":"c{turn}","name":"Bash","input":{{"command":"echo {turn}"}}}}]}}}}"#
                );
                let l3 = format!(
                    r#"{{"type":"user","uuid":"{tr}","parentUuid":"{a}","sessionId":"{sid}","timestamp":"2026-12-27T10:00:02.000Z","message":{{"role":"user","content":[{{"type":"tool_result","tool_use_id":"c{turn}","content":"{pad}","is_error":false}}]}}}}"#
                );
                writeln!(f, "{l1}").unwrap();
                writeln!(f, "{l2}").unwrap();
                writeln!(f, "{l3}").unwrap();
                written += l1.len() + l2.len() + l3.len() + 3;
                parent = format!(r#""{tr}""#);
                turn += 1;
            }
            f.flush().unwrap();
        }
        let file_bytes = fs::metadata(&path).unwrap().len();
        assert!(file_bytes >= 50 * 1024 * 1024);

        super::super::RECORD_READS.with(|r| r.set(0));
        let t0 = Instant::now();
        let page1 = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let cold_reads = super::super::RECORD_READS.with(|r| r.get());

        super::super::RECORD_READS.with(|r| r.set(0));
        let t1 = Instant::now();
        let page2 = read_page(
            ExternalFormat::Claude,
            &path,
            Some(sid),
            &PageRequest {
                after: Some(page1.after.clone()),
                ..default_req()
            },
        )
        .unwrap();
        let warm_poll_ms = t1.elapsed().as_secs_f64() * 1000.0;
        let warm_poll_reads = super::super::RECORD_READS.with(|r| r.get());

        super::super::RECORD_READS.with(|r| r.set(0));
        let t2 = Instant::now();
        let older = read_page(
            ExternalFormat::Claude,
            &path,
            Some(sid),
            &PageRequest {
                before: page1.before.clone(),
                ..default_req()
            },
        )
        .unwrap();
        let warm_page_ms = t2.elapsed().as_secs_f64() * 1000.0;
        let warm_page_reads = super::super::RECORD_READS.with(|r| r.get());

        eprintln!(
            "50MB_BENCH bytes={file_bytes} cold_ms={cold_ms:.1} cold_reads={cold_reads} warm_poll_ms={warm_poll_ms:.2} warm_poll_reads={warm_poll_reads} warm_page_ms={warm_page_ms:.2} warm_page_reads={warm_page_reads}"
        );
        assert!(page1.before.is_some());
        assert!(page2.entries.is_empty());
        assert!(!older.entries.is_empty());
        // Warm poll of an unchanged 50 MB file should read only a tiny constant
        // number of records (model + bounded effort lookback + live state), never the whole file.
        assert!(warm_poll_reads <= 12, "warm_poll_reads={warm_poll_reads}");
        assert!(warm_page_reads <= 80, "warm_page_reads={warm_page_reads}");

        let _ = fs::remove_dir_all(dir);
    }
}
