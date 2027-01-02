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
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead as _, BufReader, Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

use serde::Deserialize;
use serde_json::Value;

use crate::api::schema::{
    TranscriptEntry, TranscriptModel, TranscriptStepStatus, TranscriptTurnStatus, TranscriptWorking,
};

use super::index::{AppendScanTarget, CachedUserTurn, ScannedIndex, NO_PARENT};
use super::inline_images::ReplyImage;
use super::normalize::{self, DETAIL_MAX_CHARS, SUMMARY_TEXT, THINKING_LEVELS};
use super::origin::{self, BrokeredPrompt};
use super::origin_updates::{HeldOrigins, HeldUsers, OwedUpdates};
use super::{
    background_work, json_len, mark_origins, not_written_yet, unwritten_page_with_id, user_entry,
    Cursor, ImageScope, MarkedTurn, Page, PageRequest, TranscriptError, CACHED_SESSIONS,
    DEFAULT_TURNS, MAX_TURNS, PAGE_RECORD_BUDGET,
};

/// Upper bound on filesystem entries walked when locating a Codex rollout file
/// by thread id without an explicit reported path.
const MAX_ROLLOUT_SCAN_ENTRIES: usize = 16_384;
/// Upper bound on bytes read per line while probing a rollout header for
/// `session_meta`.
const MAX_HEADER_PROBE_LINE_BYTES: usize = 256 * 1024;
/// Number of initial lines checked when verifying a session file's declared id.
const HEADER_PROBE_LINES: usize = 32;

/// Extra tool detail keys used by Claude Code / Codex in addition to
/// [`normalize::DETAIL_KEYS`].
const EXT_EXTRA_DETAIL_KEYS: &[&str] = &["cmd", "file_path", "prompt"];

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
    pub(crate) fn harness_name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
        }
    }

    pub(crate) fn default_config_subdir(self) -> &'static str {
        match self {
            Self::Claude => ".claude",
            Self::Codex => ".codex",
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
    if probe_claude_session_id_head(&mut file, session_id) {
        return true;
    }
    probe_claude_session_id_tail(&mut file, session_id)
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

fn probe_claude_session_id_head(file: &mut File, expected: &str) -> bool {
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
            if probe.id() == Some(expected) {
                return true;
            }
        }
    }
    false
}

fn probe_claude_session_id_tail(file: &mut File, expected: &str) -> bool {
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
            if probe.id() == Some(expected) {
                return true;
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
    image: &ReplyImage,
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
    match with_index(format, path, |view| view.contains_reply_image(image)) {
        Err(TranscriptError::Unavailable(error)) if not_written_yet(path, &error) => Ok(false),
        result => result,
    }
}

/// Narrow seam for `agent_files`: return `(session_id, [(timestamp_ms, reply_text)])`
/// for every assistant `reply` entry on the active visible branch, oldest first.
pub(super) fn read_assistant_replies(
    format: ExternalFormat,
    path: &Path,
    reported_session_id: Option<&str>,
) -> Result<(String, Vec<(u64, String)>), TranscriptError> {
    let fallback_id = reported_session_id
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| fallback_session_id(path))
        .unwrap_or_default();
    match with_index(format, path, |view| view.assistant_replies(&fallback_id)) {
        Err(TranscriptError::Unavailable(error)) if not_written_yet(path, &error) => {
            Ok((fallback_id, Vec::new()))
        }
        res => res,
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

type ExternalIndex = ScannedIndex<ExternalRecords>;

impl ExternalIndex {
    fn new(format: ExternalFormat, path: &Path) -> Self {
        ScannedIndex::with_target(path.to_path_buf(), ExternalRecords::new(format))
    }
}

#[derive(Debug)]
struct ExternalRecords {
    format: ExternalFormat,
    session_id: Option<String>,
    model_provider: Option<String>,
    records: Vec<ExtRecord>,
    /// Up to 64 leading bytes of the newest indexed record for rewrite checks.
    last_record_prefix: Vec<u8>,
    by_id: HashMap<Box<str>, u32>,
    /// Claude record index of the original of the last copied row, while that
    /// copy is the newest row of the tree.
    last_copied: Option<u32>,
    /// Claude `parent_uuid` -> child record indices waiting for that parent.
    waiting_children: HashMap<Box<str>, Vec<u32>>,
    /// Claude record indices whose declared parent has not appeared yet.
    unresolved_parents: HashSet<u32>,
    /// Claude `parent_idx` -> child record indices in file order.
    children: HashMap<u32, Vec<u32>>,
    /// Claude `message.id` -> assistant record indices sharing that message.
    by_message_id: HashMap<Box<str>, Vec<u32>>,
    /// Claude assistant record index -> its `message.id`.
    message_ids: HashMap<u32, Box<str>>,
    /// Claude assistant record index -> its `tool_use` call ids.
    tool_calls: HashMap<u32, Vec<Box<str>>>,
    /// Forces a full Claude branch rebuild on the next `extend_branch`.
    needs_branch_rebuild: bool,
    /// Codex `thread_rolled_back` record index -> `num_turns` to drop.
    codex_rollbacks: HashMap<u32, usize>,
    /// `tool_call_id` -> `(result_record_index, is_error)`
    results: HashMap<Box<str>, (u32, bool)>,
    /// Record indices on the active branch, in file order.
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

impl AppendScanTarget for ExternalRecords {
    fn last_record_intact(&self, file: &mut File) -> std::io::Result<bool> {
        let Some(last) = self.records.last() else {
            return Ok(true);
        };
        let mut prefix = vec![0u8; last.len.min(256) as usize];
        file.seek(SeekFrom::Start(last.offset))?;
        if file.read_exact(&mut prefix).is_err() {
            return Ok(false);
        }
        if !prefix.starts_with(&self.last_record_prefix) {
            return Ok(false);
        }
        if self.format == ExternalFormat::Claude {
            let needle = format!("\"uuid\":\"{}\"", last.id);
            if contains_bytes(&prefix, needle.as_bytes()) {
                return Ok(true);
            }
            #[derive(Deserialize)]
            struct UuidOnly<'a> {
                #[serde(borrow, default)]
                uuid: Option<Cow<'a, str>>,
            }
            let line = read_ext_line(file, last)?;
            return Ok(serde_json::from_slice::<UuidOnly>(&line)
                .ok()
                .and_then(|u| u.uuid.map(|id| *id == *last.id))
                .unwrap_or(false));
        }
        Ok(true)
    }

    fn reset(&mut self) {
        *self = Self::new(self.format);
    }

    fn index_line(&mut self, offset: u64, body: &[u8]) {
        match self.format {
            ExternalFormat::Claude => self.index_claude_line(offset, body),
            ExternalFormat::Codex => self.index_codex_line(offset, body),
        }
    }

    fn finish_scan(&mut self, before_records: usize) {
        self.extend_branch(before_records);
    }

    fn record_count(&self) -> usize {
        self.records.len()
    }
}

impl ExternalRecords {
    fn new(format: ExternalFormat) -> Self {
        Self {
            format,
            session_id: None,
            model_provider: None,
            records: Vec::new(),
            last_record_prefix: Vec::new(),
            by_id: HashMap::new(),
            last_copied: None,
            waiting_children: HashMap::new(),
            unresolved_parents: HashSet::new(),
            children: HashMap::new(),
            by_message_id: HashMap::new(),
            message_ids: HashMap::new(),
            tool_calls: HashMap::new(),
            needs_branch_rebuild: false,
            codex_rollbacks: HashMap::new(),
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

    fn extend_branch(&mut self, first_new: usize) {
        if self.records.is_empty() {
            return;
        }
        if self.format == ExternalFormat::Codex {
            for idx in first_new..self.records.len() {
                let idx = idx as u32;
                if let Some(&num_turns) = self.codex_rollbacks.get(&idx) {
                    self.rollback_codex_branch(num_turns);
                }
                self.branch.push(idx);
            }
            return;
        }
        if self.needs_branch_rebuild || first_new == 0 || self.branch.is_empty() {
            self.needs_branch_rebuild = false;
            self.rebuild_branch();
            return;
        }
        if first_new == self.records.len() {
            return;
        }
        let leaf = (self.records.len() - 1) as u32;
        let old_leaf = *self.branch.last().unwrap_or(&NO_PARENT);
        let mut tail = Vec::new();
        let mut cursor = leaf;
        while cursor != NO_PARENT && cursor as usize >= first_new {
            tail.push(cursor);
            cursor = self.records[cursor as usize].parent;
        }
        if cursor != old_leaf || tail.len() != self.records.len() - first_new {
            self.rebuild_branch();
            return;
        }
        tail.reverse();
        self.branch.extend(tail);
    }

    fn rollback_codex_branch(&mut self, num_turns: usize) {
        if num_turns == 0 {
            return;
        }
        let mut remaining = num_turns;
        let mut cut = 0usize;
        for pos in (0..self.branch.len()).rev() {
            if self.records[self.branch[pos] as usize].kind == ExtKind::User {
                remaining -= 1;
                cut = pos;
                if remaining == 0 {
                    break;
                }
            }
        }
        if remaining < num_turns {
            // Walk back over prelude records of the rolled-back turn (such as
            // `turn_context` / `Hidden`) to include its opening `TurnStart`,
            // without crossing a prior turn's end, user prompt, or output.
            let mut probe = cut;
            while probe > 0 {
                match self.records[self.branch[probe - 1] as usize].kind {
                    ExtKind::TurnStart => {
                        cut = probe - 1;
                        probe -= 1;
                    }
                    ExtKind::ModelChange | ExtKind::Hidden => {
                        probe -= 1;
                    }
                    _ => break,
                }
            }
            self.branch.truncate(cut);
        }
    }

    fn tip_from(&self, start: u32) -> u32 {
        // If the newest record was written after its own child (swapped pair or
        // late-arriving parent), walk forward to the newest descendant so the
        // child stays on the branch.
        let mut tip = start;
        let mut fwd_seen = HashSet::new();
        fwd_seen.insert(tip);
        while let Some(kids) = self.children.get(&tip) {
            if let Some(&next) = kids.iter().rev().find(|k| !fwd_seen.contains(k)) {
                fwd_seen.insert(next);
                tip = next;
            } else {
                break;
            }
        }
        tip
    }

    fn rebuild_branch(&mut self) {
        self.branch.clear();
        let len = self.records.len();
        if len == 0 {
            return;
        }
        let tip = self.tip_from((len - 1) as u32);

        // One rule for the parent walk: follow `parent` when it is present and
        // not yet on the branch. When a record's declared parent is missing OR
        // already on the branch (a cycle), continue from the nearest earlier
        // record in file order that is not yet on the branch. Every record in
        // `self.records` has a distinct uuid (re-appended copies are not added),
        // so index membership alone prevents duplicate entries.
        // Stop only at the start of the file or at a true rewind/root:
        // - A rewind to an earlier turn sets `parent` to that earlier record
        //   (present and not yet on the branch), so the walk jumps over the
        //   abandoned turns between them without triggering the bridge.
        // - A rewind to an empty conversation (or the real root at row 0) has
        //   no declared parent (`parent == NO_PARENT` and not in
        //   `unresolved_parents`), so the walk stops there and leaves earlier
        //   abandoned turns hidden.
        let mut in_branch = vec![false; len];
        // Path-compressed union-find for the nearest earlier index not yet
        // marked in `in_branch`, keeping repeated long bridges O(N).
        let mut prev_free: Vec<u32> = (0..len as u32).collect();
        fn find_prev(prev_free: &mut [u32], mut x: u32) -> u32 {
            let mut root = x;
            while root != NO_PARENT && prev_free[root as usize] != root {
                root = prev_free[root as usize];
            }
            while x != root {
                let next = prev_free[x as usize];
                prev_free[x as usize] = root;
                x = next;
            }
            root
        }

        let mut cursor = tip;
        while cursor != NO_PARENT {
            in_branch[cursor as usize] = true;
            prev_free[cursor as usize] = cursor.checked_sub(1).unwrap_or(NO_PARENT);

            let next = self.records[cursor as usize].parent;
            let need_bridge = if next != NO_PARENT {
                in_branch[next as usize]
            } else {
                self.unresolved_parents.contains(&cursor)
            };

            cursor = if !need_bridge {
                next
            } else {
                cursor
                    .checked_sub(1)
                    .map_or(NO_PARENT, |p| find_prev(&mut prev_free, p))
            };
        }

        // Parallel Claude tool calls emit one assistant line per call with the
        // same `message.id`, and each tool result points to its own call line.
        // Recover sibling assistant lines, their tool results, and any hidden
        // attachment descendants so neither calls nor active `after` cursors
        // vanish while results arrive out of order.
        let active_message_ids: Vec<Box<str>> = (0..len)
            .filter(|&idx| in_branch[idx])
            .filter_map(|idx| self.message_ids.get(&(idx as u32)).cloned())
            .collect();
        let mut hidden_queue = VecDeque::new();
        for mid in active_message_ids {
            if let Some(siblings) = self.by_message_id.get(&mid) {
                for &sib in siblings {
                    in_branch[sib as usize] = true;
                    hidden_queue.push_back(sib);
                    if let Some(calls) = self.tool_calls.get(&sib) {
                        for call_id in calls {
                            if let Some(&(res_idx, _)) = self.results.get(call_id) {
                                in_branch[res_idx as usize] = true;
                                hidden_queue.push_back(res_idx);
                            }
                        }
                    }
                }
            }
        }
        while let Some(parent_idx) = hidden_queue.pop_front() {
            if let Some(kids) = self.children.get(&parent_idx) {
                for &kid in kids {
                    if self.records[kid as usize].kind == ExtKind::Hidden
                        && !in_branch[kid as usize]
                    {
                        in_branch[kid as usize] = true;
                        hidden_queue.push_back(kid);
                    }
                }
            }
        }

        self.branch = (0..len)
            .filter(|&idx| in_branch[idx])
            .map(|idx| idx as u32)
            .collect();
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
            #[serde(rename = "retryAttempt", default)]
            retry_attempt: Option<u32>,
            #[serde(rename = "maxRetries", default)]
            max_retries: Option<u32>,
            #[serde(borrow, default)]
            message: Option<ClaudeMsgHead<'a>>,
        }

        #[derive(Deserialize)]
        struct ClaudeMsgHead<'a> {
            #[serde(borrow, default)]
            id: Option<Cow<'a, str>>,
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
            #[serde(borrow, default)]
            id: Option<Cow<'a, str>>,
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
        // A uuid is defined by its first row in the file. A later row with the
        // same uuid is a re-appended copy: it adds no record and does not
        // change the original row's parent. Only the first new row after the
        // copies, when it links to the last of them, continues the current
        // branch instead of jumping back over the turns between the original
        // and the copy. Every other link to a copied uuid means the original.
        if let Some(&original) = self.by_id.get(uuid.as_ref()) {
            self.last_copied = Some(original);
            return;
        }
        let Ok(len) = u32::try_from(body.len()) else {
            self.malformed += 1;
            return;
        };
        let index = self.records.len() as u32;
        let last_copied = self.last_copied.take();
        let kind_name = head.kind.as_deref().unwrap_or_default();
        let kind = if head.is_meta == Some(true) || head.is_compact_summary == Some(true) {
            ExtKind::Hidden
        } else {
            match kind_name {
                "user" => match head.message.as_ref().and_then(|m| m.content.as_ref()) {
                    Some(ClaudeContentHead::Text(text)) => {
                        if is_claude_interrupt_marker(text) {
                            ExtKind::TurnEnd
                        } else if clean_claude_user_text(text).is_empty() {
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
                                        } else if !clean_claude_user_text(text).is_empty() {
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
                "assistant" => {
                    if let Some(msg) = head.message.as_ref() {
                        if let Some(mid) = msg.id.as_deref().filter(|m| !m.is_empty()) {
                            let mid_box: Box<str> = mid.into();
                            self.by_message_id
                                .entry(mid_box.clone())
                                .or_default()
                                .push(index);
                            self.message_ids.insert(index, mid_box);
                        }
                        if let Some(ClaudeContentHead::Blocks(blocks)) = msg.content.as_ref() {
                            let calls: Vec<Box<str>> = blocks
                                .iter()
                                .filter(|b| b.kind.as_deref() == Some("tool_use"))
                                .filter_map(|b| b.id.as_deref().filter(|id| !id.is_empty()))
                                .map(Into::into)
                                .collect();
                            if !calls.is_empty() {
                                self.tool_calls.insert(index, calls);
                            }
                        }
                    }
                    ExtKind::Assistant
                }
                "system" => match head.subtype.as_deref() {
                    Some("compact_boundary") => ExtKind::Compaction,
                    Some("api_error") => {
                        let has_retries_left = match (head.retry_attempt, head.max_retries) {
                            (Some(attempt), Some(max)) => attempt < max,
                            _ => false,
                        };
                        if has_retries_left {
                            ExtKind::Hidden
                        } else {
                            ExtKind::Error
                        }
                    }
                    _ => ExtKind::Hidden,
                },
                _ => ExtKind::Hidden,
            }
        };

        let raw_parent = head.parent_uuid.as_deref().filter(|p| !p.is_empty());
        let raw_logical = head
            .logical_parent_uuid
            .as_deref()
            .filter(|p| !p.is_empty());
        let parent_key = raw_parent
            .filter(|p| *p != uuid.as_ref())
            .or_else(|| raw_logical.filter(|p| *p != uuid.as_ref()))
            .or(raw_parent)
            .or(raw_logical);
        let parent = match parent_key {
            Some(p) if p == uuid.as_ref() => {
                // Self-loop: keep as an explicit cycle (`parent = index`) so
                // `rebuild_branch` bridges past it instead of treating it as a root.
                self.needs_branch_rebuild = true;
                index
            }
            Some(p) => match self.by_id.get(p).copied() {
                Some(original) => {
                    let parent_idx = if last_copied == Some(original) {
                        self.tip_from(index - 1)
                    } else {
                        original
                    };
                    self.children.entry(parent_idx).or_default().push(index);
                    parent_idx
                }
                None => {
                    self.waiting_children
                        .entry(p.into())
                        .or_default()
                        .push(index);
                    self.unresolved_parents.insert(index);
                    self.needs_branch_rebuild = true;
                    NO_PARENT
                }
            },
            None => NO_PARENT,
        };
        let id: Box<str> = uuid.as_ref().into();
        self.by_id.insert(id.clone(), index);
        self.last_record_prefix.clear();
        self.last_record_prefix
            .extend_from_slice(&body[..body.len().min(64)]);
        self.records.push(ExtRecord {
            offset,
            len,
            parent,
            kind,
            id,
        });
        if let Some(waiting) = self
            .waiting_children
            .remove(&self.records[index as usize].id)
        {
            for child_idx in waiting {
                self.records[child_idx as usize].parent = index;
                self.unresolved_parents.remove(&child_idx);
                self.children.entry(index).or_default().push(child_idx);
            }
            self.needs_branch_rebuild = true;
        }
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
            #[serde(default)]
            num_turns: Option<usize>,
            #[serde(borrow, default)]
            output: Option<CodexOutputHead<'a>>,
            #[serde(borrow, default)]
            item: Option<CodexItemHead<'a>>,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum CodexOutputHead<'a> {
            Text(#[serde(borrow)] Cow<'a, str>),
            Object {
                #[serde(default)]
                metadata: Option<CodexOutputMeta>,
            },
            Other(serde::de::IgnoredAny),
        }

        #[derive(Deserialize)]
        struct CodexOutputMeta {
            #[serde(default)]
            exit_code: Option<i64>,
        }

        #[derive(Deserialize)]
        struct CodexOutputJsonMeta {
            #[serde(default)]
            metadata: Option<CodexOutputMeta>,
        }

        fn codex_output_indicates_error(output: Option<&CodexOutputHead<'_>>) -> bool {
            match output {
                Some(CodexOutputHead::Object { metadata: Some(m) }) => {
                    m.exit_code.is_some_and(|code| code != 0)
                }
                Some(CodexOutputHead::Text(text)) => {
                    if text.trim_start().starts_with('{') {
                        if let Ok(parsed) = serde_json::from_str::<CodexOutputJsonMeta>(text) {
                            if let Some(code) = parsed.metadata.and_then(|m| m.exit_code) {
                                return code != 0;
                            }
                        }
                    }
                    // Only inspect the structured output header before `Output:`.
                    for line in text.lines().take(12) {
                        if line == "Output:" {
                            break;
                        }
                        if let Some(rest) = line
                            .strip_prefix("Process exited with code ")
                            .or_else(|| line.strip_prefix("Exit code: "))
                        {
                            if let Some(code) = rest
                                .split_whitespace()
                                .next()
                                .and_then(|n| n.parse::<i64>().ok())
                            {
                                return code != 0;
                            }
                        }
                    }
                    false
                }
                _ => false,
            }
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
                if self.session_id.is_none() {
                    if let Some(sid) =
                        p.id.as_deref()
                            .or(p.session_id.as_deref())
                            .filter(|s| !s.is_empty())
                    {
                        self.session_id = Some(sid.to_owned());
                    }
                }
                if self.model_provider.is_none() {
                    if let Some(provider) = p.model_provider.as_deref().filter(|s| !s.is_empty()) {
                        self.model_provider = Some(provider.to_owned());
                    }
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
                Some("thread_rolled_back") => {
                    let num_turns = payload.and_then(|p| p.num_turns).unwrap_or(0);
                    self.codex_rollbacks.insert(index, num_turns);
                    ExtKind::Hidden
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
                            || codex_output_indicates_error(
                                payload.and_then(|p| p.output.as_ref()),
                            );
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
        self.last_record_prefix.clear();
        self.last_record_prefix
            .extend_from_slice(&body[..body.len().min(64)]);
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
            .find(|r| !matches!(r.kind, ExtKind::Hidden | ExtKind::ModelChange))
            .is_some_and(|r| r.kind == ExtKind::Compaction)
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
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
            _ => self.branch.last().map_or(0, |&last| last + 1),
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
        if self.index.format == ExternalFormat::Claude {
            self.claude_continued_end(seen, turn_floor, start, entries)?;
        }
        Ok(())
    }

    /// Take back a failed `TurnEnd` sent before `seen` when Claude went on with
    /// the same turn afterwards (matching omp's retry recovery).
    fn claude_continued_end(
        &self,
        seen: u32,
        turn_floor: usize,
        start: usize,
        entries: &mut Vec<TranscriptEntry>,
    ) -> Result<(), TranscriptError> {
        let Some(position) = (turn_floor..start)
            .rev()
            .find(|&p| matches!(self.kind(p), ExtKind::Assistant | ExtKind::Error))
        else {
            return Ok(());
        };
        let next_relevant = (position + 1..self.branch.len()).find(|&p| {
            matches!(
                self.kind(p),
                ExtKind::User | ExtKind::Assistant | ExtKind::Error | ExtKind::TurnEnd
            )
        });
        let Some(next_pos) = next_relevant else {
            return Ok(());
        };
        if !matches!(self.kind(next_pos), ExtKind::Assistant | ExtKind::Error)
            || self.branch[next_pos] < seen
        {
            return Ok(());
        }
        let record = self.branch[position];
        let ts_ms = match self.kind(position) {
            ExtKind::Error => self
                .parse::<ClaudeErrorLine>(record)?
                .map(|l| normalize::ts_ms(None, l.timestamp.as_deref()))
                .unwrap_or(0),
            ExtKind::Assistant => {
                let Some(line) = self.parse::<ClaudeAssistantLine>(record)? else {
                    return Ok(());
                };
                if !line.is_api_error() {
                    return Ok(());
                }
                normalize::ts_ms(None, line.timestamp.as_deref())
            }
            _ => return Ok(()),
        };
        entries.push(TranscriptEntry::TurnEnd {
            id: format!("{}:end", self.index.record(record).id),
            ts_ms,
            status: TranscriptTurnStatus::Done,
            error: None,
        });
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

    fn assistant_replies(
        &self,
        fallback_session_id: &str,
    ) -> Result<(String, Vec<(u64, String)>), TranscriptError> {
        let session_id = self
            .index
            .session_id
            .as_deref()
            .unwrap_or(fallback_session_id)
            .to_owned();
        let mut out = Vec::new();
        for &record in self.branch {
            if self.index.record(record).kind != ExtKind::Assistant {
                continue;
            }
            let Some((ts_ms, reply)) = self.assistant_reply_with_timestamp(record)? else {
                continue;
            };
            out.push((ts_ms, reply));
        }
        Ok((session_id, out))
    }

    fn assistant_reply_with_timestamp(
        &self,
        record: u32,
    ) -> Result<Option<(u64, String)>, TranscriptError> {
        match self.index.format {
            ExternalFormat::Claude => {
                let Some(line) = self.parse::<ClaudeAssistantLine>(record)? else {
                    return Ok(None);
                };
                if line.is_api_error_message == Some(true) {
                    return Ok(None);
                }
                let Some(reply) = claude_reply_text(&line.message.content) else {
                    return Ok(None);
                };
                Ok(Some((
                    normalize::ts_ms(None, line.timestamp.as_deref()),
                    reply,
                )))
            }
            ExternalFormat::Codex => {
                let Some(line) = self.parse::<CodexResponseItemLine>(record)? else {
                    return Ok(None);
                };
                let Some(reply) = codex_message_reply_text(&line.payload.content) else {
                    return Ok(None);
                };
                Ok(Some((
                    normalize::ts_ms(None, line.timestamp.as_deref()),
                    reply,
                )))
            }
        }
    }

    fn contains_reply_image(&self, image: &ReplyImage) -> Result<bool, TranscriptError> {
        for &record in self.branch.iter().rev() {
            if self.index.record(record).kind != ExtKind::Assistant {
                continue;
            }
            let Some(reply) = self.assistant_reply_text(record)? else {
                continue;
            };
            if image.is_shown_in(&reply) {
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
                if line.is_api_error() {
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
        let cleaned = clean_claude_user_text(&raw);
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
                let is_api_error = line.is_api_error();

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
                        messages_sent: Vec::new(),
                    });
                }

                if resend_only {
                    return Ok(());
                }
                if is_api_error {
                    if !self.claude_continues_after(position) {
                        let error_text = line
                            .error
                            .as_ref()
                            .and_then(extract_error_message)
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
            ExtKind::Error if changed_since.is_none() && !self.claude_continues_after(position) => {
                let line = self.parse::<ClaudeErrorLine>(record)?;
                let ts_ms = line
                    .as_ref()
                    .map(|l| normalize::ts_ms(None, l.timestamp.as_deref()))
                    .unwrap_or(0);
                let error = line.and_then(|l| {
                    l.error
                        .as_ref()
                        .and_then(extract_error_message)
                        .or_else(|| l.content.filter(|s| !s.trim().is_empty()))
                });
                entries.push(TranscriptEntry::TurnEnd {
                    id: format!("{id}:end"),
                    ts_ms,
                    status: TranscriptTurnStatus::Error,
                    error,
                });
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

    fn is_codex_turn_boundary(&self, position: usize) -> bool {
        self.kind(position) == ExtKind::TurnEnd
            || self
                .index
                .codex_rollbacks
                .contains_key(&self.branch[position])
    }

    fn codex_turn_settled_after(&self, position: usize) -> bool {
        (position + 1..self.branch.len())
            .any(|p| self.kind(p) == ExtKind::User || self.is_codex_turn_boundary(p))
    }

    fn codex_more_output_before_turn_end(&self, position: usize) -> bool {
        (position + 1..self.branch.len())
            .take_while(|&p| self.kind(p) != ExtKind::User && !self.is_codex_turn_boundary(p))
            .any(|p| {
                matches!(
                    self.kind(p),
                    ExtKind::Assistant | ExtKind::ToolCall | ExtKind::Error
                )
            })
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
                    messages_sent: Vec::new(),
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
                        let is_error = match line.payload.error.as_ref() {
                            None | Some(Value::Null) => false,
                            Some(Value::String(s)) => !s.trim().is_empty(),
                            Some(_) => true,
                        };
                        if is_error {
                            let err = line.payload.error.as_ref().and_then(extract_error_message);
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
            ExtKind::Error
                if changed_since.is_none() && !self.codex_more_output_before_turn_end(position) =>
            {
                let Some(line) = self.parse::<CodexEventLine>(record)? else {
                    return Ok(());
                };
                let err = line
                    .payload
                    .message
                    .filter(|e| !e.trim().is_empty())
                    .or_else(|| line.payload.error.as_ref().and_then(extract_error_message));
                entries.push(TranscriptEntry::TurnEnd {
                    id: format!("{id}:end"),
                    ts_ms: normalize::ts_ms(None, line.timestamp.as_deref()),
                    status: TranscriptTurnStatus::Error,
                    error: err,
                });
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
            .find(|&p| self.is_codex_turn_boundary(p));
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
    error: Option<Value>,
    #[serde(default)]
    effort: Option<String>,
    message: ClaudeAssistantMessage,
}

impl ClaudeAssistantLine {
    fn is_api_error(&self) -> bool {
        self.is_api_error_message == Some(true)
            || self
                .error
                .as_ref()
                .and_then(extract_error_message)
                .is_some()
    }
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
    error: Option<Value>,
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
    error: Option<Value>,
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

fn extract_error_message(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Value::Object(map) => map
            .get("message")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| map.get("error").and_then(extract_error_message)),
        _ => None,
    }
}

fn extract_xml_tag<'a>(text: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&close)?;
    Some(text[start..start + end].trim())
}

fn is_claude_local_command_output(raw: &str) -> bool {
    raw.contains("<local-command-stdout>") || raw.contains("<local-command-stderr>")
}

/// Prompt slash commands in Claude Code serialize `<command-message>` before
/// `<command-name>`, whereas local built-in commands serialize `<command-name>`
/// first (or without `<command-message>`).
fn is_prompt_claude_command(raw: &str) -> bool {
    let Some(msg_pos) = raw.find("<command-message>") else {
        return false;
    };
    let Some(name_pos) = raw.find("<command-name>") else {
        return false;
    };
    msg_pos < name_pos
}

/// Clean a Claude Code user prompt: strip injected XML wrappers, while keeping
/// prompt slash commands (e.g. `/review PR 12`) as visible user turns.
fn clean_claude_user_text(raw: &str) -> String {
    let stripped = strip_injected_wrappers(raw);
    if !stripped.is_empty() {
        return stripped;
    }
    if raw.contains("<local-command-caveat>") || is_claude_local_command_output(raw) {
        return String::new();
    }
    if is_prompt_claude_command(raw) {
        if let Some(cmd_name) = extract_xml_tag(raw, "command-name").filter(|s| !s.is_empty()) {
            let args = extract_xml_tag(raw, "command-args").unwrap_or_default();
            return if args.is_empty() {
                cmd_name.to_owned()
            } else {
                format!("{cmd_name} {args}")
            };
        }
    }
    String::new()
}

/// Remove injected reminder, hook-output, and command-wrapper blocks from user
/// text while preserving any real user text outside them.
fn strip_injected_wrappers(text: &str) -> String {
    let mut out = text.to_owned();
    for tag in HIDDEN_XML_TAGS {
        let open = format!("<{tag}");
        let close = format!("</{tag}>");
        while let Some(start) = out.find(&open) {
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
        Value::Object(map) => normalize::DETAIL_KEYS
            .iter()
            .chain(EXT_EXTRA_DETAIL_KEYS.iter())
            .find_map(|key| map.get(*key).and_then(Value::as_str))
            .map(str::to_owned)
            .or_else(|| (!map.is_empty()).then(|| args.to_string()))?,
        _ => return None,
    };
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| normalize::truncate_chars(trimmed, DETAIL_MAX_CHARS))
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
        let detail =
            (!trimmed.is_empty()).then(|| normalize::truncate_chars(trimmed, DETAIL_MAX_CHARS));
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
                    return Some(normalize::truncate_chars(path, DETAIL_MAX_CHARS));
                }
            }
        }
    }
    input
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| normalize::truncate_chars(line, DETAIL_MAX_CHARS))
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
            resolve_session_path(
                ExternalFormat::Claude,
                None,
                None,
                std::slice::from_ref(&cfg1)
            ),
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
                std::slice::from_ref(&codex_home)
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
            &ReplyImage::Local("/tmp/plot-5.png".into()),
        )
        .unwrap());
        assert!(!contains_reply_image(
            ExternalFormat::Codex,
            &rollout,
            &ImageScope::default(),
            &ReplyImage::Local("/tmp/not-referenced.png".into()),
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

    #[test]
    fn findings_0_to_8_table() {
        struct Case {
            finding: u8,
            name: &'static str,
            run: fn() -> Result<(), String>,
        }

        let cases = [
            Case {
                finding: 0,
                name: "claude_out_of_order_parent_preserves_prior_history",
                run: || {
                    let dir = temp_dir("f0-ooo-parent");
                    let sid = "claude-f0";
                    let path = dir.join(format!("{sid}.jsonl"));
                    write_lines(
                        &path,
                        &[
                            json!({
                                "type": "user", "uuid": "u1", "parentUuid": null, "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:00.000Z",
                                "message": {"role": "user", "content": "Initial question"}
                            }),
                            json!({
                                "type": "assistant", "uuid": "a1", "parentUuid": "u1", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:01.000Z",
                                "message": {"id": "m1", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                                    "content": [{"type": "text", "text": "First answer"}]}
                            }),
                            // Child written BEFORE its parent!
                            json!({
                                "type": "attachment", "uuid": "att-child", "parentUuid": "att-parent", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:02.000Z"
                            }),
                            json!({
                                "type": "attachment", "uuid": "att-parent", "parentUuid": "a1", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:02.100Z"
                            }),
                            json!({
                                "type": "user", "uuid": "u2", "parentUuid": "att-child", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:03.000Z",
                                "message": {"role": "user", "content": "Follow-up question"}
                            }),
                            json!({
                                "type": "assistant", "uuid": "a2", "parentUuid": "u2", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:04.000Z",
                                "message": {"id": "m2", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                                    "content": [{"type": "text", "text": "Second answer"}]}
                            }),
                        ],
                    );
                    let page = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req())
                        .map_err(|e| format!("{e:?}"))?;
                    let _ = fs::remove_dir_all(dir);
                    let users: Vec<&str> = page
                        .entries
                        .iter()
                        .filter_map(|e| match e {
                            TranscriptEntry::User { text, .. } => Some(text.as_str()),
                            _ => None,
                        })
                        .collect();
                    if users != ["Initial question", "Follow-up question"] {
                        return Err(format!("expected both user turns, got {users:?}"));
                    }
                    Ok(())
                },
            },
            Case {
                finding: 1,
                name: "claude_parallel_tool_calls_across_lines_stay_in_branch",
                run: || {
                    let dir = temp_dir("f1-parallel");
                    let sid = "claude-f1";
                    let path = dir.join(format!("{sid}.jsonl"));
                    write_lines(
                        &path,
                        &[
                            json!({
                                "type": "user", "uuid": "u1", "parentUuid": null, "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:00.000Z",
                                "message": {"role": "user", "content": "Check three files"}
                            }),
                            json!({
                                "type": "assistant", "uuid": "a1", "parentUuid": "u1", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:01.000Z",
                                "message": {"id": "msg-par", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "tool_use",
                                    "content": [{"type": "tool_use", "id": "c1", "name": "Read", "input": {"file_path": "/tmp/a.rs"}}]}
                            }),
                            json!({
                                "type": "assistant", "uuid": "a2", "parentUuid": "a1", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:01.100Z",
                                "message": {"id": "msg-par", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "tool_use",
                                    "content": [{"type": "tool_use", "id": "c2", "name": "Read", "input": {"file_path": "/tmp/b.rs"}}]}
                            }),
                            json!({
                                "type": "assistant", "uuid": "a3", "parentUuid": "a2", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:01.200Z",
                                "message": {"id": "msg-par", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "tool_use",
                                    "content": [{"type": "tool_use", "id": "c3", "name": "Read", "input": {"file_path": "/tmp/c.rs"}}]}
                            }),
                            json!({
                                "type": "user", "uuid": "r3", "parentUuid": "a3", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:02.000Z",
                                "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c3", "content": "ok3", "is_error": false}]}
                            }),
                            json!({
                                "type": "user", "uuid": "r1", "parentUuid": "a1", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:02.100Z",
                                "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "content": "ok1", "is_error": false}]}
                            }),
                            json!({
                                "type": "user", "uuid": "r2", "parentUuid": "a2", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:02.200Z",
                                "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c2", "content": "ok2", "is_error": false}]}
                            }),
                            json!({
                                "type": "assistant", "uuid": "a4", "parentUuid": "r2", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:03.000Z",
                                "message": {"id": "msg-done", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                                    "content": [{"type": "text", "text": "All three checked."}]}
                            }),
                        ],
                    );
                    let page = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req())
                        .map_err(|e| format!("{e:?}"))?;
                    let _ = fs::remove_dir_all(dir);
                    let steps: Vec<(&str, TranscriptStepStatus)> = page
                        .entries
                        .iter()
                        .filter_map(|e| match e {
                            TranscriptEntry::Step { id, status, .. } => {
                                Some((id.as_str(), *status))
                            }
                            _ => None,
                        })
                        .collect();
                    let expected = [
                        ("a1:c1", TranscriptStepStatus::Ok),
                        ("a2:c2", TranscriptStepStatus::Ok),
                        ("a3:c3", TranscriptStepStatus::Ok),
                    ];
                    if steps != expected {
                        return Err(format!("expected {expected:?}, got {steps:?}"));
                    }
                    Ok(())
                },
            },
            Case {
                finding: 2,
                name: "codex_task_complete_error_object_and_unparsable_still_end_turn",
                run: || {
                    let dir = temp_dir("f2-codex-err");
                    let tid = "codex-f2";
                    let path = dir.join(format!("rollout-2026-12-27-{tid}.jsonl"));
                    write_lines(
                        &path,
                        &[
                            json!({"type": "session_meta", "timestamp": "2026-12-27T10:00:00.000Z", "payload": {"id": tid}}),
                            json!({"type": "event_msg", "timestamp": "2026-12-27T10:00:01.000Z", "payload": {"type": "user_message", "message": "First"}}),
                            json!({
                                "type": "event_msg", "timestamp": "2026-12-27T10:00:02.000Z",
                                "payload": {
                                    "type": "task_complete",
                                    "error": {"message": "Rate limit reached", "codex_error_info": "usage_limit_exceeded"}
                                }
                            }),
                            json!({"type": "event_msg", "timestamp": "2026-12-27T10:00:03.000Z", "payload": {"type": "user_message", "message": "Second"}}),
                            json!({
                                "type": "event_msg", "timestamp": "2026-12-27T10:00:04.000Z",
                                "payload": {"type": "task_complete", "error": {"unexpected_shape": 42}}
                            }),
                        ],
                    );
                    let page = read_page(ExternalFormat::Codex, &path, Some(tid), &default_req())
                        .map_err(|e| format!("{e:?}"))?;
                    let _ = fs::remove_dir_all(dir);
                    let ends: Vec<(TranscriptTurnStatus, Option<&str>)> = page
                        .entries
                        .iter()
                        .filter_map(|e| match e {
                            TranscriptEntry::TurnEnd { status, error, .. } => {
                                Some((*status, error.as_deref()))
                            }
                            _ => None,
                        })
                        .collect();
                    let expected = [
                        (TranscriptTurnStatus::Error, Some("Rate limit reached")),
                        (TranscriptTurnStatus::Error, None),
                    ];
                    if ends != expected {
                        return Err(format!("expected {expected:?}, got {ends:?}"));
                    }
                    Ok(())
                },
            },
            Case {
                finding: 3,
                name: "claude_api_error_retry_hidden_and_final_error_shows_message",
                run: || {
                    let dir = temp_dir("f3-claude-retry");
                    let sid = "claude-f3";
                    let path = dir.join(format!("{sid}.jsonl"));
                    write_lines(
                        &path,
                        &[
                            json!({
                                "type": "user", "uuid": "u1", "parentUuid": null, "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:00.000Z",
                                "message": {"role": "user", "content": "Explain this"}
                            }),
                            json!({
                                "type": "system", "subtype": "api_error", "uuid": "e1", "parentUuid": "u1", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:01.000Z",
                                "error": {"message": "Request timed out."},
                                "retryInMs": 500.0, "retryAttempt": 1, "maxRetries": 5
                            }),
                        ],
                    );
                    let p1 = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req())
                        .map_err(|e| format!("{e:?}"))?;
                    if p1
                        .entries
                        .iter()
                        .any(|e| matches!(e, TranscriptEntry::TurnEnd { .. }))
                    {
                        let _ = fs::remove_dir_all(dir);
                        return Err(format!(
                            "retry with attempts left must not emit TurnEnd, got {:?}",
                            p1.entries
                        ));
                    }
                    append_raw(
                        &path,
                        &format!(
                            "{}\n{}\n{}\n",
                            json!({
                                "type": "assistant", "uuid": "a1", "parentUuid": "e1", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:02.000Z",
                                "message": {"id": "m1", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                                    "content": [{"type": "text", "text": "Recovered."}]}
                            }),
                            json!({
                                "type": "user", "uuid": "u2", "parentUuid": "a1", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:03.000Z",
                                "message": {"role": "user", "content": "Try again"}
                            }),
                            json!({
                                "type": "system", "subtype": "api_error", "uuid": "e2", "parentUuid": "u2", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:04.000Z",
                                "error": {"message": "Overloaded."},
                                "retryInMs": 0.0, "retryAttempt": 5, "maxRetries": 5
                            }),
                        ),
                    );
                    let p2 = read_page(
                        ExternalFormat::Claude,
                        &path,
                        Some(sid),
                        &PageRequest {
                            after: Some(p1.after.clone()),
                            ..default_req()
                        },
                    )
                    .map_err(|e| format!("{e:?}"))?;
                    let _ = fs::remove_dir_all(dir);
                    let final_end = p2.entries.last();
                    match final_end {
                        Some(TranscriptEntry::TurnEnd {
                            status: TranscriptTurnStatus::Error,
                            error: Some(msg),
                            ts_ms,
                            ..
                        }) if msg == "Overloaded." && *ts_ms > 0 => Ok(()),
                        other => Err(format!(
                            "expected final error TurnEnd with message and ts_ms > 0, got {other:?}"
                        )),
                    }
                },
            },
            Case {
                finding: 4,
                name: "codex_thread_rolled_back_drops_turns",
                run: || {
                    let dir = temp_dir("f4-rollback");
                    let tid = "codex-f4";
                    let path = dir.join(format!("rollout-2026-12-27-{tid}.jsonl"));
                    write_lines(
                        &path,
                        &[
                            json!({"type": "session_meta", "timestamp": "2026-12-27T10:00:00.000Z", "payload": {"id": tid}}),
                            json!({"type": "event_msg", "timestamp": "2026-12-27T10:00:01.000Z", "payload": {"type": "user_message", "message": "Keep this"}}),
                            json!({"type": "response_item", "timestamp": "2026-12-27T10:00:02.000Z", "payload": {"type": "message", "id": "a1", "role": "assistant", "phase": "final_answer", "content": [{"type": "output_text", "text": "Kept answer"}]}}),
                            json!({"type": "event_msg", "timestamp": "2026-12-27T10:00:03.000Z", "payload": {"type": "task_complete"}}),
                            json!({"type": "event_msg", "timestamp": "2026-12-27T10:00:04.000Z", "payload": {"type": "user_message", "message": "Abandoned prompt"}}),
                            json!({"type": "response_item", "timestamp": "2026-12-27T10:00:05.000Z", "payload": {"type": "message", "id": "a2", "role": "assistant", "phase": "final_answer", "content": [{"type": "output_text", "text": "Abandoned answer"}]}}),
                            json!({"type": "event_msg", "timestamp": "2026-12-27T10:00:06.000Z", "payload": {"type": "task_complete"}}),
                            json!({"type": "event_msg", "timestamp": "2026-12-27T10:00:07.000Z", "payload": {"type": "thread_rolled_back", "num_turns": 1}}),
                            json!({"type": "event_msg", "timestamp": "2026-12-27T10:00:08.000Z", "payload": {"type": "user_message", "message": "Edited prompt"}}),
                            json!({"type": "response_item", "timestamp": "2026-12-27T10:00:09.000Z", "payload": {"type": "message", "id": "a3", "role": "assistant", "phase": "final_answer", "content": [{"type": "output_text", "text": "Edited answer"}]}}),
                            json!({"type": "event_msg", "timestamp": "2026-12-27T10:00:10.000Z", "payload": {"type": "task_complete"}}),
                        ],
                    );
                    let page = read_page(ExternalFormat::Codex, &path, Some(tid), &default_req())
                        .map_err(|e| format!("{e:?}"))?;
                    let _ = fs::remove_dir_all(dir);
                    let texts: Vec<&str> = page
                        .entries
                        .iter()
                        .filter_map(|e| match e {
                            TranscriptEntry::User { text, .. }
                            | TranscriptEntry::Reply { text, .. } => Some(text.as_str()),
                            _ => None,
                        })
                        .collect();
                    let expected = ["Keep this", "Kept answer", "Edited prompt", "Edited answer"];
                    if texts != expected {
                        return Err(format!("expected {expected:?}, got {texts:?}"));
                    }
                    Ok(())
                },
            },
            Case {
                finding: 5,
                name: "codex_command_exiting_zero_with_exit_code_in_stdout_is_ok",
                run: || {
                    let dir = temp_dir("f5-exit-code");
                    let tid = "codex-f5";
                    let path = dir.join(format!("rollout-2026-12-27-{tid}.jsonl"));
                    write_lines(
                        &path,
                        &[
                            json!({"type": "session_meta", "timestamp": "2026-12-27T10:00:00.000Z", "payload": {"id": tid}}),
                            json!({"type": "event_msg", "timestamp": "2026-12-27T10:00:01.000Z", "payload": {"type": "user_message", "message": "Inspect report"}}),
                            json!({"type": "response_item", "timestamp": "2026-12-27T10:00:02.000Z", "payload": {"type": "function_call", "call_id": "c1", "name": "exec_command", "arguments": "{\"cmd\":\"cat ci-report.json\"}"}}),
                            json!({"type": "response_item", "timestamp": "2026-12-27T10:00:03.000Z", "payload": {"type": "function_call_output", "call_id": "c1", "output": "Chunk ID: 1\nWall time: 0.01 seconds\nProcess exited with code 0\nOutput:\n{\"job\":\"lint\",\"exit_code\": 1}\n"}}),
                            json!({"type": "event_msg", "timestamp": "2026-12-27T10:00:04.000Z", "payload": {"type": "task_complete"}}),
                        ],
                    );
                    let page = read_page(ExternalFormat::Codex, &path, Some(tid), &default_req())
                        .map_err(|e| format!("{e:?}"))?;
                    let _ = fs::remove_dir_all(dir);
                    let status = page.entries.iter().find_map(|e| match e {
                        TranscriptEntry::Step { status, .. } => Some(*status),
                        _ => None,
                    });
                    if status != Some(TranscriptStepStatus::Ok) {
                        return Err(format!("expected Step Ok, got {status:?}"));
                    }
                    Ok(())
                },
            },
            Case {
                finding: 6,
                name: "codex_forked_session_keeps_first_session_meta_id",
                run: || {
                    let dir = temp_dir("f6-fork-id");
                    let child_id = "child-session-id";
                    let path = dir.join(format!("rollout-2026-12-27-{child_id}.jsonl"));
                    write_lines(
                        &path,
                        &[
                            json!({"type": "session_meta", "timestamp": "2026-12-27T10:00:00.000Z", "payload": {"id": child_id, "model_provider": "openai"}}),
                            json!({"type": "session_meta", "timestamp": "2026-12-27T09:00:00.000Z", "payload": {"id": "parent-session-id", "model_provider": "openai"}}),
                            json!({"type": "event_msg", "timestamp": "2026-12-27T10:00:01.000Z", "payload": {"type": "user_message", "message": "Continue"}}),
                        ],
                    );
                    let page =
                        read_page(ExternalFormat::Codex, &path, Some(child_id), &default_req())
                            .map_err(|e| format!("{e:?}"))?;
                    let _ = fs::remove_dir_all(dir);
                    if page.session_id != child_id {
                        return Err(format!(
                            "expected session_id={child_id}, got {}",
                            page.session_id
                        ));
                    }
                    Ok(())
                },
            },
            Case {
                finding: 7,
                name: "claude_custom_slash_command_is_shown_and_local_clear_stays_hidden",
                run: || {
                    let dir = temp_dir("f7-slash-cmd");
                    let sid = "claude-f7";
                    let path = dir.join(format!("{sid}.jsonl"));
                    write_lines(
                        &path,
                        &[
                            json!({
                                "type": "user", "uuid": "u1", "parentUuid": null, "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:00.000Z",
                                "message": {"role": "user", "content": "First prompt"}
                            }),
                            json!({
                                "type": "assistant", "uuid": "a1", "parentUuid": "u1", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:01.000Z",
                                "message": {"id": "m1", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                                    "content": [{"type": "text", "text": "First reply"}]}
                            }),
                            json!({
                                "type": "user", "uuid": "u-clear", "parentUuid": "a1", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:02.000Z",
                                "message": {"role": "user", "content": "<command-name>/clear</command-name><command-message>clear</command-message><command-args></command-args>"}
                            }),
                            json!({
                                "type": "user", "uuid": "u-cmd", "parentUuid": "u-clear", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:03.000Z",
                                "message": {"role": "user", "content": "<command-message>review</command-message><command-name>/review</command-name><command-args>PR 12, focus on locking</command-args>"}
                            }),
                            json!({
                                "type": "assistant", "uuid": "a2", "parentUuid": "u-cmd", "sessionId": sid,
                                "timestamp": "2026-12-27T10:00:04.000Z",
                                "message": {"id": "m2", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                                    "content": [{"type": "text", "text": "Reviewing PR 12."}]}
                            }),
                        ],
                    );
                    let page = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req())
                        .map_err(|e| format!("{e:?}"))?;
                    let _ = fs::remove_dir_all(dir);
                    let users: Vec<&str> = page
                        .entries
                        .iter()
                        .filter_map(|e| match e {
                            TranscriptEntry::User { text, .. } => Some(text.as_str()),
                            _ => None,
                        })
                        .collect();
                    if users != ["First prompt", "/review PR 12, focus on locking"] {
                        return Err(format!("expected slash command user turn, got {users:?}"));
                    }
                    let has_a1_end = page.entries.iter().any(
                        |e| matches!(e, TranscriptEntry::TurnEnd { id, .. } if id == "a1:end"),
                    );
                    if !has_a1_end {
                        return Err("previous turn end a1:end was dropped".into());
                    }
                    Ok(())
                },
            },
            Case {
                finding: 8,
                name: "codex_compaction_dedups_across_turn_context",
                run: || {
                    let dir = temp_dir("f8-compact");
                    let tid = "codex-f8";
                    let path = dir.join(format!("rollout-2026-12-27-{tid}.jsonl"));
                    write_lines(
                        &path,
                        &[
                            json!({"type": "session_meta", "timestamp": "2026-12-27T10:00:00.000Z", "payload": {"id": tid}}),
                            json!({"type": "event_msg", "timestamp": "2026-12-27T10:00:01.000Z", "payload": {"type": "user_message", "message": "Long task"}}),
                            json!({"type": "compacted", "timestamp": "2026-12-27T10:00:02.000Z", "payload": {"message": "summary"}}),
                            json!({"type": "turn_context", "timestamp": "2026-12-27T10:00:02.100Z", "payload": {"model": "gpt-5.3-codex"}}),
                            json!({"type": "event_msg", "timestamp": "2026-12-27T10:00:02.200Z", "payload": {"type": "context_compacted"}}),
                            json!({"type": "response_item", "timestamp": "2026-12-27T10:00:03.000Z", "payload": {"type": "message", "id": "a1", "role": "assistant", "phase": "final_answer", "content": [{"type": "output_text", "text": "Continuing"}]}}),
                        ],
                    );
                    let page = read_page(ExternalFormat::Codex, &path, Some(tid), &default_req())
                        .map_err(|e| format!("{e:?}"))?;
                    let _ = fs::remove_dir_all(dir);
                    let summaries = page
                        .entries
                        .iter()
                        .filter(|e| matches!(e, TranscriptEntry::Summary { .. }))
                        .count();
                    if summaries != 1 {
                        return Err(format!("expected 1 Summary entry, got {summaries}"));
                    }
                    Ok(())
                },
            },
        ];

        let mut failures = Vec::new();
        for case in cases {
            if let Err(err) = (case.run)() {
                failures.push(format!("finding {} ({}): {err}", case.finding, case.name));
            }
        }
        assert!(
            failures.is_empty(),
            "findings table failures ({}/9):\n{}",
            failures.len(),
            failures.join("\n")
        );
    }

    #[test]
    fn claude_line_by_line_replay_parallel_calls_and_swapped_lines_matches_fresh_page() {
        let dir = temp_dir("claude-replay");
        let sid = "claude-replay-1";
        let path = dir.join(format!("{sid}.jsonl"));

        let lines = [
            json!({
                "type": "user", "uuid": "u1", "parentUuid": null, "sessionId": sid,
                "timestamp": "2026-12-27T10:00:00.000Z",
                "message": {"role": "user", "content": "Run parallel checks"}
            }),
            json!({
                "type": "assistant", "uuid": "a1", "parentUuid": "u1", "sessionId": sid,
                "timestamp": "2026-12-27T10:00:01.000Z",
                "message": {"id": "msg-par", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "tool_use",
                    "content": [{"type": "tool_use", "id": "c1", "name": "Read", "input": {"file_path": "/tmp/one.rs"}}]}
            }),
            json!({
                "type": "assistant", "uuid": "a2", "parentUuid": "a1", "sessionId": sid,
                "timestamp": "2026-12-27T10:00:01.100Z",
                "message": {"id": "msg-par", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "tool_use",
                    "content": [{"type": "tool_use", "id": "c2", "name": "Read", "input": {"file_path": "/tmp/two.rs"}}]}
            }),
            json!({
                "type": "assistant", "uuid": "a3", "parentUuid": "a2", "sessionId": sid,
                "timestamp": "2026-12-27T10:00:01.200Z",
                "message": {"id": "msg-par", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "tool_use",
                    "content": [{"type": "tool_use", "id": "c3", "name": "Read", "input": {"file_path": "/tmp/three.rs"}}]}
            }),
            // Results arrive out of order, with a hook attachment on r3.
            json!({
                "type": "user", "uuid": "r3", "parentUuid": "a3", "sessionId": sid,
                "timestamp": "2026-12-27T10:00:02.000Z",
                "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c3", "content": "ok3", "is_error": false}]}
            }),
            json!({
                "type": "attachment", "uuid": "att-h3", "parentUuid": "r3", "sessionId": sid,
                "timestamp": "2026-12-27T10:00:02.100Z"
            }),
            json!({
                "type": "user", "uuid": "r1", "parentUuid": "a1", "sessionId": sid,
                "timestamp": "2026-12-27T10:00:02.200Z",
                "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "content": "ok1", "is_error": false}]}
            }),
            json!({
                "type": "user", "uuid": "r2", "parentUuid": "a2", "sessionId": sid,
                "timestamp": "2026-12-27T10:00:02.300Z",
                "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c2", "content": "err2", "is_error": true}]}
            }),
            // Swapped attachment pair: child written before parent.
            json!({
                "type": "attachment", "uuid": "att-child", "parentUuid": "att-parent", "sessionId": sid,
                "timestamp": "2026-12-27T10:00:02.400Z"
            }),
            json!({
                "type": "attachment", "uuid": "att-parent", "parentUuid": "r2", "sessionId": sid,
                "timestamp": "2026-12-27T10:00:02.500Z"
            }),
            // Retried API error must not leave a stale TurnEnd in the client copy.
            json!({
                "type": "system", "subtype": "api_error", "uuid": "e-retry", "parentUuid": "att-child", "sessionId": sid,
                "timestamp": "2026-12-27T10:00:02.600Z",
                "error": {"message": "Request timed out."},
                "retryInMs": 400.0, "retryAttempt": 1, "maxRetries": 5
            }),
            json!({
                "type": "assistant", "uuid": "a4", "parentUuid": "e-retry", "sessionId": sid,
                "timestamp": "2026-12-27T10:00:03.000Z",
                "message": {"id": "msg-final", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                    "content": [{"type": "text", "text": "Finished all checks."}]}
            }),
        ];

        write_lines(&path, &lines[..1]);
        let initial = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        let mut client_entries = initial.entries;
        let mut cursor = initial.after;

        for (step, line) in lines.iter().enumerate().skip(1) {
            append_raw(
                &path,
                &format!("{}\n", serde_json::to_string(line).unwrap()),
            );
            let page = read_page(
                ExternalFormat::Claude,
                &path,
                Some(sid),
                &PageRequest {
                    after: Some(cursor.clone()),
                    ..default_req()
                },
            )
            .unwrap_or_else(|err| panic!("line {step} poll failed: {err:?}"));
            let resent_ids: HashSet<&str> = page
                .resent
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(String::as_str)
                .collect();
            for entry in page.entries {
                if resent_ids.contains(entry.id()) {
                    let slot = client_entries
                        .iter_mut()
                        .find(|existing| existing.id() == entry.id())
                        .unwrap_or_else(|| {
                            panic!("resent id {} missing in client at line {step}", entry.id())
                        });
                    *slot = entry;
                } else {
                    client_entries.push(entry);
                }
            }
            cursor = page.after;
        }

        let fresh = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        assert_eq!(client_entries, fresh.entries);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn codex_rollback_real_order_multiple_all_and_incremental_matches_full() {
        // Real Codex order: task_started -> turn_context -> user_message -> assistant -> task_complete.
        let dir = temp_dir("codex-rollback-full");
        let tid = "codex-rb-1";
        let path = dir.join(format!("rollout-2026-12-27-{tid}.jsonl"));

        let turn = |n: usize, model: &str, prompt: &str, reply: &str| -> Vec<Value> {
            vec![
                json!({"type": "event_msg", "timestamp": format!("2026-12-27T10:0{n}:00.000Z"), "payload": {"type": "task_started"}}),
                json!({"type": "turn_context", "timestamp": format!("2026-12-27T10:0{n}:00.100Z"), "payload": {"model": model}}),
                json!({"type": "event_msg", "timestamp": format!("2026-12-27T10:0{n}:01.000Z"), "payload": {"type": "user_message", "message": prompt}}),
                json!({"type": "response_item", "timestamp": format!("2026-12-27T10:0{n}:02.000Z"), "payload": {"type": "message", "id": format!("a{n}"), "role": "assistant", "phase": "final_answer", "content": [{"type": "output_text", "text": reply}]}}),
                json!({"type": "event_msg", "timestamp": format!("2026-12-27T10:0{n}:03.000Z"), "payload": {"type": "task_complete"}}),
            ]
        };

        let mut lines = vec![
            json!({"type": "session_meta", "timestamp": "2026-12-27T10:00:00.000Z", "payload": {"id": tid, "model_provider": "openai"}}),
        ];
        lines.extend(turn(1, "gpt-5.3-codex", "First prompt", "First reply"));
        lines.extend(turn(2, "gpt-5.4", "Second prompt", "Second reply"));
        lines.push(json!({"type": "event_msg", "timestamp": "2026-12-27T10:02:04.000Z", "payload": {"type": "thread_rolled_back", "num_turns": 1}}));

        // 1. Single rollback leaves agent idle (working == None) and restores turn 1's model.
        write_lines(&path, &lines);
        let page = read_page(ExternalFormat::Codex, &path, Some(tid), &default_req()).unwrap();
        assert!(
            page.working.is_none(),
            "idle Codex session after rollback must not report working, got {:?}",
            page.working
        );
        assert_eq!(
            page.model.as_ref().map(|m| m.id.as_str()),
            Some("gpt-5.3-codex")
        );
        let texts: Vec<&str> = page
            .entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::User { text, .. } | TranscriptEntry::Reply { text, .. } => {
                    Some(text.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(texts, ["First prompt", "First reply"]);

        // 2. Rollback of multiple turns (2 of 3 turns).
        let tid_multi = "codex-rb-multi";
        let path_multi = dir.join(format!("rollout-2026-12-27-{tid_multi}.jsonl"));
        let mut multi_lines = vec![
            json!({"type": "session_meta", "timestamp": "2026-12-27T10:00:00.000Z", "payload": {"id": tid_multi, "model_provider": "openai"}}),
        ];
        multi_lines.extend(turn(1, "gpt-5.3-codex", "Keep", "Kept"));
        multi_lines.extend(turn(2, "gpt-5.4", "Drop A", "Dropped A"));
        multi_lines.extend(turn(3, "gpt-5.4", "Drop B", "Dropped B"));
        multi_lines.push(json!({"type": "event_msg", "timestamp": "2026-12-27T10:03:04.000Z", "payload": {"type": "thread_rolled_back", "num_turns": 2}}));
        write_lines(&path_multi, &multi_lines);
        let multi_page = read_page(
            ExternalFormat::Codex,
            &path_multi,
            Some(tid_multi),
            &default_req(),
        )
        .unwrap();
        assert!(
            multi_page.working.is_none(),
            "expected idle after rolling back 2 turns, got {:?}",
            multi_page.working
        );
        let multi_texts: Vec<&str> = multi_page
            .entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::User { text, .. } | TranscriptEntry::Reply { text, .. } => {
                    Some(text.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(multi_texts, ["Keep", "Kept"]);

        // 3. Rollback of all turns leaves empty conversation and working == None.
        let tid_all = "codex-rb-all";
        let path_all = dir.join(format!("rollout-2026-12-27-{tid_all}.jsonl"));
        let mut all_lines = vec![
            json!({"type": "session_meta", "timestamp": "2026-12-27T10:00:00.000Z", "payload": {"id": tid_all, "model_provider": "openai"}}),
        ];
        all_lines.extend(turn(1, "gpt-5.3-codex", "Only prompt", "Only reply"));
        all_lines.push(json!({"type": "event_msg", "timestamp": "2026-12-27T10:01:04.000Z", "payload": {"type": "thread_rolled_back", "num_turns": 1}}));
        write_lines(&path_all, &all_lines);
        let all_page = read_page(
            ExternalFormat::Codex,
            &path_all,
            Some(tid_all),
            &default_req(),
        )
        .unwrap();
        assert!(
            all_page.entries.is_empty(),
            "expected no entries after rolling back all turns, got {:?}",
            all_page.entries
        );
        assert!(
            all_page.working.is_none(),
            "expected idle after rolling back all turns, got {:?}",
            all_page.working
        );

        // 4. Incremental read in pieces produces the exact same result as a fresh full read.
        let tid_inc = "codex-rb-inc";
        let inc_path = dir.join(format!("rollout-2026-12-27-{tid_inc}-inc.jsonl"));
        let full_path = dir.join(format!("rollout-2026-12-27-{tid_inc}-full.jsonl"));
        let mut full_seq = vec![
            json!({"type": "session_meta", "timestamp": "2026-12-27T10:00:00.000Z", "payload": {"id": tid_inc, "model_provider": "openai"}}),
        ];
        let t1 = turn(1, "gpt-5.3-codex", "Turn 1", "Reply 1");
        let t2 = turn(2, "gpt-5.4", "Turn 2", "Reply 2");
        let rb = vec![
            json!({"type": "event_msg", "timestamp": "2026-12-27T10:02:04.000Z", "payload": {"type": "thread_rolled_back", "num_turns": 1}}),
        ];
        let t3 = turn(3, "gpt-5.3-codex", "Turn 3", "Reply 3");

        write_lines(&inc_path, &full_seq);
        let _ = read_page(
            ExternalFormat::Codex,
            &inc_path,
            Some(tid_inc),
            &default_req(),
        )
        .unwrap();
        for chunk in [&t1, &t2, &rb, &t3] {
            for line in chunk {
                full_seq.push(line.clone());
                append_raw(
                    &inc_path,
                    &format!("{}\n", serde_json::to_string(line).unwrap()),
                );
            }
            let _ = read_page(
                ExternalFormat::Codex,
                &inc_path,
                Some(tid_inc),
                &default_req(),
            )
            .unwrap();
        }
        write_lines(&full_path, &full_seq);
        let inc_final = read_page(
            ExternalFormat::Codex,
            &inc_path,
            Some(tid_inc),
            &default_req(),
        )
        .unwrap();
        let full_final = read_page(
            ExternalFormat::Codex,
            &full_path,
            Some(tid_inc),
            &default_req(),
        )
        .unwrap();
        assert_eq!(inc_final.entries, full_final.entries);
        assert_eq!(inc_final.working, full_final.working);
        assert_eq!(inc_final.model, full_final.model);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn claude_local_commands_hidden_without_fixed_list() {
        let dir = temp_dir("claude-local-cmds");
        let sid = "claude-local-1";
        let path = dir.join(format!("{sid}.jsonl"));
        write_lines(
            &path,
            &[
                json!({
                    "type": "user", "uuid": "u1", "parentUuid": null, "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:00.000Z",
                    "message": {"role": "user", "content": "Real prompt"}
                }),
                json!({
                    "type": "user", "uuid": "cmd-effort", "parentUuid": "u1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:01.000Z",
                    "message": {"role": "user", "content": "<command-name>/effort</command-name>\n<command-message>effort</command-message>\n<command-args>auto</command-args>"}
                }),
                json!({
                    "type": "user", "uuid": "cmd-effort-out", "parentUuid": "cmd-effort", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:01.100Z",
                    "message": {"role": "user", "content": "<local-command-stdout>Effort set to auto</local-command-stdout>"}
                }),
                json!({
                    "type": "user", "uuid": "cmd-slashless", "parentUuid": "cmd-effort-out", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:02.000Z",
                    "message": {"role": "user", "content": "<command-name>clear</command-name>"}
                }),
                json!({
                    "type": "user", "uuid": "cmd-fast", "parentUuid": "cmd-slashless", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:03.000Z",
                    "message": {"role": "user", "content": "<command-name>/fast</command-name><command-message>fast</command-message><command-args></command-args>"}
                }),
                json!({
                    "type": "user", "uuid": "cmd-plugin", "parentUuid": "cmd-fast", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:04.000Z",
                    "message": {"role": "user", "content": "<command-name>/plugin</command-name><command-message>plugin</command-message><command-args>list</command-args>"}
                }),
                json!({
                    "type": "user", "uuid": "cmd-prompt", "parentUuid": "cmd-plugin", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:05.000Z",
                    "message": {"role": "user", "content": "<command-message>review</command-message><command-name>/review</command-name><command-args>PR 99</command-args>"}
                }),
                json!({
                    "type": "assistant", "uuid": "a1", "parentUuid": "cmd-prompt", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:06.000Z",
                    "message": {"id": "m1", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                        "content": [{"type": "text", "text": "Done."}]}
                }),
            ],
        );
        let page = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        let _ = fs::remove_dir_all(dir);
        let users: Vec<&str> = page
            .entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::User { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(users, ["Real prompt", "/review PR 99"]);
    }

    #[test]
    fn claude_after_poll_survives_hidden_child_on_tool_call_line() {
        let dir = temp_dir("claude-hidden-on-call");
        let sid = "claude-hidden-call-1";
        let path = dir.join(format!("{sid}.jsonl"));
        write_lines(
            &path,
            &[
                json!({
                    "type": "user", "uuid": "u1", "parentUuid": null, "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:00.000Z",
                    "message": {"role": "user", "content": "Check file"}
                }),
                json!({
                    "type": "assistant", "uuid": "a1", "parentUuid": "u1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:01.000Z",
                    "message": {"id": "m1", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "tool_use",
                        "content": [{"type": "tool_use", "id": "c1", "name": "Read", "input": {"file_path": "/tmp/a.rs"}}]}
                }),
                json!({
                    "type": "progress", "uuid": "p1", "parentUuid": "a1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:01.500Z"
                }),
            ],
        );
        let p1 = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        append_raw(
            &path,
            &format!(
                "{}\n",
                json!({
                    "type": "user", "uuid": "r1", "parentUuid": "a1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:02.000Z",
                    "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "content": "ok", "is_error": false}]}
                })
            ),
        );
        let p2 = read_page(
            ExternalFormat::Claude,
            &path,
            Some(sid),
            &PageRequest {
                after: Some(p1.after),
                ..default_req()
            },
        )
        .expect("after poll must not expire when hidden progress child hangs off tool call line");
        let _ = fs::remove_dir_all(dir);
        assert!(p2.entries.iter().any(|e| matches!(
            e,
            TranscriptEntry::Step {
                id,
                status: TranscriptStepStatus::Ok,
                ..
            } if id == "a1:c1"
        )));
    }

    #[test]
    fn claude_waiting_child_with_own_child_preserves_earlier_history() {
        let dir = temp_dir("claude-waiting-grandchild");
        let sid = "claude-wait-gc-1";
        let path = dir.join(format!("{sid}.jsonl"));
        write_lines(
            &path,
            &[
                json!({
                    "type": "user", "uuid": "u1", "parentUuid": null, "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:00.000Z",
                    "message": {"role": "user", "content": "Earlier prompt"}
                }),
                json!({
                    "type": "assistant", "uuid": "a1", "parentUuid": "u1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:01.000Z",
                    "message": {"id": "m1", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                        "content": [{"type": "text", "text": "Earlier reply"}]}
                }),
            ],
        );
        let p1 = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();

        // Append h2 (waiting for missing h1) AND a3 (child of h2).
        append_raw(
            &path,
            &format!(
                "{}\n{}\n",
                json!({
                    "type": "attachment", "uuid": "h2", "parentUuid": "h1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:02.000Z"
                }),
                json!({
                    "type": "assistant", "uuid": "a3", "parentUuid": "h2", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:03.000Z",
                    "message": {"id": "m3", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                        "content": [{"type": "text", "text": "Later reply"}]}
                }),
            ),
        );
        let p2 = read_page(
            ExternalFormat::Claude,
            &path,
            Some(sid),
            &PageRequest {
                after: Some(p1.after),
                ..default_req()
            },
        )
        .expect("after poll must not expire while ancestor h1 is still missing");
        assert!(
            p2.entries
                .iter()
                .any(|e| matches!(e, TranscriptEntry::Reply { text, .. } if text == "Later reply")),
            "later reply a3 must be delivered immediately even while h1 is missing, got {:?}",
            p2.entries
        );
        let mid_fresh =
            read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        assert!(
            mid_fresh.entries.iter().any(
                |e| matches!(e, TranscriptEntry::User { text, .. } if text == "Earlier prompt")
            ),
            "earlier history must stay visible while h1 is missing, got {:?}",
            mid_fresh.entries
        );

        // Now h1 arrives under a1, connecting the whole chain without duplicating a3.
        append_raw(
            &path,
            &format!(
                "{}\n",
                json!({
                    "type": "attachment", "uuid": "h1", "parentUuid": "a1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:01.500Z"
                })
            ),
        );
        let p3 = read_page(
            ExternalFormat::Claude,
            &path,
            Some(sid),
            &PageRequest {
                after: Some(p2.after),
                ..default_req()
            },
        )
        .expect("after poll must succeed once h1 arrives");
        assert!(
            p3.entries.is_empty(),
            "arriving hidden parent h1 must not re-deliver a3, got {:?}",
            p3.entries
        );

        let final_fresh =
            read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        let _ = fs::remove_dir_all(dir);
        let texts: Vec<&str> = final_fresh
            .entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::User { text, .. } | TranscriptEntry::Reply { text, .. } => {
                    Some(text.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(texts, ["Earlier prompt", "Earlier reply", "Later reply"]);
    }

    #[test]
    fn claude_self_parent_does_not_panic() {
        let dir = temp_dir("claude-self-parent");
        let sid = "claude-self-1";
        let path = dir.join(format!("{sid}.jsonl"));
        write_lines(
            &path,
            &[
                json!({
                    "type": "user", "uuid": "u1", "parentUuid": "u1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:00.000Z",
                    "message": {"role": "user", "content": "Self-parented prompt"}
                }),
                json!({
                    "type": "assistant", "uuid": "a1", "parentUuid": "u1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:01.000Z",
                    "message": {"id": "m1", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                        "content": [{"type": "text", "text": "Reply after self-parent"}]}
                }),
            ],
        );
        let page = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        let _ = fs::remove_dir_all(dir);
        let texts: Vec<&str> = page
            .entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::User { text, .. } | TranscriptEntry::Reply { text, .. } => {
                    Some(text.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(texts, ["Self-parented prompt", "Reply after self-parent"]);
    }

    #[test]
    fn claude_duplicate_assistant_uuid_not_shown_twice() {
        let dir = temp_dir("claude-dup-uuid");
        let sid = "claude-dup-1";
        let path = dir.join(format!("{sid}.jsonl"));
        let dup_assistant = json!({
            "type": "assistant", "uuid": "a1", "parentUuid": "u1", "sessionId": sid,
            "timestamp": "2026-12-27T10:00:01.000Z",
            "message": {"id": "m1", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                "content": [{"type": "text", "text": "Hello once"}]}
        });
        write_lines(
            &path,
            &[
                json!({
                    "type": "user", "uuid": "u1", "parentUuid": null, "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:00.000Z",
                    "message": {"role": "user", "content": "Hi"}
                }),
                dup_assistant.clone(),
                dup_assistant,
            ],
        );
        let page = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        let _ = fs::remove_dir_all(dir);
        let replies: Vec<&str> = page
            .entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::Reply { id, .. } => Some(id.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(replies, ["a1:reply"]);
    }

    #[test]
    fn claude_missing_parent_never_arriving_does_not_stall_updates() {
        let dir = temp_dir("claude-missing-parent");
        let sid = "claude-missing-1";
        let path = dir.join(format!("{sid}.jsonl"));
        write_lines(
            &path,
            &[
                json!({
                    "type": "user", "uuid": "u1", "parentUuid": null, "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:00.000Z",
                    "message": {"role": "user", "content": "test 1"}
                }),
                json!({
                    "type": "assistant", "uuid": "a1", "parentUuid": "u1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:01.000Z",
                    "message": {"id": "m1", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                        "content": [{"type": "text", "text": "reply 1"}]}
                }),
            ],
        );
        let p1 = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();

        // Turn 2 references a parentUuid that is never written to the file.
        append_raw(
            &path,
            &format!(
                "{}\n{}\n",
                json!({
                    "type": "user", "uuid": "u2", "parentUuid": "never-written-parent", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:02.000Z",
                    "message": {"role": "user", "content": "test 2"}
                }),
                json!({
                    "type": "assistant", "uuid": "a2", "parentUuid": "u2", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:03.000Z",
                    "message": {"id": "m2", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                        "content": [{"type": "text", "text": "reply 2"}]}
                }),
            ),
        );
        let p2 = read_page(
            ExternalFormat::Claude,
            &path,
            Some(sid),
            &PageRequest {
                after: Some(p1.after),
                ..default_req()
            },
        )
        .expect("after poll must succeed when a newer record has a missing parent");
        let p2_texts: Vec<&str> = p2
            .entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::User { text, .. } | TranscriptEntry::Reply { text, .. } => {
                    Some(text.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(p2_texts, ["test 2", "reply 2"]);

        // Turn 3 continues from Turn 2 while the earlier parent is still missing.
        append_raw(
            &path,
            &format!(
                "{}\n{}\n",
                json!({
                    "type": "user", "uuid": "u3", "parentUuid": "a2", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:04.000Z",
                    "message": {"role": "user", "content": "test 3"}
                }),
                json!({
                    "type": "assistant", "uuid": "a3", "parentUuid": "u3", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:05.000Z",
                    "message": {"id": "m3", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                        "content": [{"type": "text", "text": "reply 3"}]}
                }),
            ),
        );
        let p3 = read_page(
            ExternalFormat::Claude,
            &path,
            Some(sid),
            &PageRequest {
                after: Some(p2.after),
                ..default_req()
            },
        )
        .expect("subsequent after poll must continue delivering turns");
        let p3_texts: Vec<&str> = p3
            .entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::User { text, .. } | TranscriptEntry::Reply { text, .. } => {
                    Some(text.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(p3_texts, ["test 3", "reply 3"]);

        let fresh = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        let _ = fs::remove_dir_all(dir);
        let fresh_texts: Vec<&str> = fresh
            .entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::User { text, .. } | TranscriptEntry::Reply { text, .. } => {
                    Some(text.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            fresh_texts,
            ["test 1", "reply 1", "test 2", "reply 2", "test 3", "reply 3"]
        );
    }

    #[test]
    fn claude_dangling_compact_boundary_preserves_history_and_later_turns() {
        let dir = temp_dir("claude-dangling-compact");
        let sid = "claude-compact-gap-1";
        let path = dir.join(format!("{sid}.jsonl"));
        write_lines(
            &path,
            &[
                json!({
                    "type": "user", "uuid": "u1", "parentUuid": null, "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:00.000Z",
                    "message": {"role": "user", "content": "before compact"}
                }),
                json!({
                    "type": "assistant", "uuid": "a1", "parentUuid": "u1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:01.000Z",
                    "message": {"id": "m1", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                        "content": [{"type": "text", "text": "reply before"}]}
                }),
            ],
        );
        let p1 = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();

        append_raw(
            &path,
            &format!(
                "{}\n{}\n{}\n",
                json!({
                    "type": "system", "subtype": "compact_boundary", "uuid": "cb1",
                    "parentUuid": null, "logicalParentUuid": "missing-pre-compact", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:02.000Z"
                }),
                json!({
                    "type": "user", "uuid": "u2", "parentUuid": "cb1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:03.000Z",
                    "message": {"role": "user", "content": "after compact"}
                }),
                json!({
                    "type": "assistant", "uuid": "a2", "parentUuid": "u2", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:04.000Z",
                    "message": {"id": "m2", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                        "content": [{"type": "text", "text": "reply after"}]}
                }),
            ),
        );
        let p2 = read_page(
            ExternalFormat::Claude,
            &path,
            Some(sid),
            &PageRequest {
                after: Some(p1.after),
                ..default_req()
            },
        )
        .expect("after poll must deliver turns after a dangling compact_boundary");
        assert!(p2
            .entries
            .iter()
            .any(|e| matches!(e, TranscriptEntry::Summary { .. })));
        assert!(p2
            .entries
            .iter()
            .any(|e| matches!(e, TranscriptEntry::Reply { text, .. } if text == "reply after")));

        let fresh = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        let _ = fs::remove_dir_all(dir);
        let texts: Vec<&str> = fresh
            .entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::User { text, .. } | TranscriptEntry::Reply { text, .. } => {
                    Some(text.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            texts,
            [
                "before compact",
                "reply before",
                "after compact",
                "reply after"
            ]
        );
    }

    #[test]
    fn claude_chained_waiting_children_and_out_of_order_parent_arrival_no_duplicates() {
        let dir = temp_dir("claude-chained-waiting");
        let sid = "claude-chain-1";
        let path = dir.join(format!("{sid}.jsonl"));
        write_lines(
            &path,
            &[
                json!({
                    "type": "user", "uuid": "u1", "parentUuid": null, "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:00.000Z",
                    "message": {"role": "user", "content": "Turn 1"}
                }),
                json!({
                    "type": "assistant", "uuid": "a1", "parentUuid": "u1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:01.000Z",
                    "message": {"id": "m1", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                        "content": [{"type": "text", "text": "Reply 1"}]}
                }),
            ],
        );
        let p1 = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();

        // Out-of-order chain: child `a2` arrives BEFORE its parent `u2`, whose own
        // parent `h-mid` has not arrived yet. Bridging must skip past `a2` (already
        // on branch) to keep `u1`/`a1` visible.
        append_raw(
            &path,
            &format!(
                "{}\n{}\n",
                json!({
                    "type": "assistant", "uuid": "a2", "parentUuid": "u2", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:03.000Z",
                    "message": {"id": "m2", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                        "content": [{"type": "text", "text": "Reply 2"}]}
                }),
                json!({
                    "type": "user", "uuid": "u2", "parentUuid": "h-mid", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:02.000Z",
                    "message": {"role": "user", "content": "Turn 2"}
                }),
            ),
        );
        let p2 = read_page(
            ExternalFormat::Claude,
            &path,
            Some(sid),
            &PageRequest {
                after: Some(p1.after),
                ..default_req()
            },
        )
        .expect("after poll must succeed for out-of-order waiting chain");
        let p2_texts: Vec<&str> = p2
            .entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::User { text, .. } | TranscriptEntry::Reply { text, .. } => {
                    Some(text.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            p2_texts.len(),
            2,
            "expected Turn 2 and Reply 2 once, got {p2_texts:?}"
        );
        assert!(p2_texts.contains(&"Turn 2") && p2_texts.contains(&"Reply 2"));

        let mid_fresh =
            read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        let mid_texts: Vec<&str> = mid_fresh
            .entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::User { text, .. } | TranscriptEntry::Reply { text, .. } => {
                    Some(text.as_str())
                }
                _ => None,
            })
            .collect();
        assert!(
            mid_texts.contains(&"Turn 1")
                && mid_texts.contains(&"Reply 1")
                && mid_texts.contains(&"Turn 2")
                && mid_texts.contains(&"Reply 2"),
            "earlier history and out-of-order waiting chain must all stay visible, got {mid_texts:?}"
        );

        // Now `h-mid` arrives later; already-delivered records must NOT be sent again.
        append_raw(
            &path,
            &format!(
                "{}\n",
                json!({
                    "type": "attachment", "uuid": "h-mid", "parentUuid": "a1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:01.500Z"
                })
            ),
        );
        let p3 = read_page(
            ExternalFormat::Claude,
            &path,
            Some(sid),
            &PageRequest {
                after: Some(p2.after),
                ..default_req()
            },
        )
        .expect("after poll must succeed when missing parent arrives later");
        assert!(
            p3.entries.is_empty(),
            "arriving hidden parent must not duplicate already-sent turns, got {:?}",
            p3.entries
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn codex_rollback_inside_steered_or_compacted_turn_reports_idle() {
        let dir = temp_dir("codex-rollback-steered-compacted");

        // 1. Steered turn: two user messages inside one task_started..task_complete,
        // rolled back by num_turns=1 (cuts at the steer prompt, leaving task_started open).
        let tid_steer = "codex-rb-steer";
        let path_steer = dir.join(format!("rollout-2026-12-27-{tid_steer}.jsonl"));
        write_lines(
            &path_steer,
            &[
                json!({"type": "session_meta", "timestamp": "2026-12-27T10:00:00.000Z", "payload": {"id": tid_steer, "model_provider": "openai"}}),
                json!({"type": "event_msg", "timestamp": "2026-12-27T10:01:00.000Z", "payload": {"type": "task_started"}}),
                json!({"type": "turn_context", "timestamp": "2026-12-27T10:01:00.100Z", "payload": {"model": "gpt-5.4"}}),
                json!({"type": "event_msg", "timestamp": "2026-12-27T10:01:01.000Z", "payload": {"type": "user_message", "message": "two"}}),
                json!({"type": "response_item", "timestamp": "2026-12-27T10:01:02.000Z", "payload": {"type": "message", "id": "a1", "role": "assistant", "phase": "commentary", "content": [{"type": "output_text", "text": "reply two"}]}}),
                json!({"type": "event_msg", "timestamp": "2026-12-27T10:01:03.000Z", "payload": {"type": "user_message", "message": "steer"}}),
                json!({"type": "response_item", "timestamp": "2026-12-27T10:01:04.000Z", "payload": {"type": "message", "id": "a2", "role": "assistant", "phase": "final_answer", "content": [{"type": "output_text", "text": "reply steer"}]}}),
                json!({"type": "event_msg", "timestamp": "2026-12-27T10:01:05.000Z", "payload": {"type": "task_complete"}}),
                json!({"type": "event_msg", "timestamp": "2026-12-27T10:01:06.000Z", "payload": {"type": "thread_rolled_back", "num_turns": 1}}),
            ],
        );
        let page_steer = read_page(
            ExternalFormat::Codex,
            &path_steer,
            Some(tid_steer),
            &default_req(),
        )
        .unwrap();
        assert!(
            page_steer.working.is_none(),
            "steered rollback must report idle, got {:?}",
            page_steer.working
        );

        // New turn after rollback must still report Thinking.
        append_raw(
            &path_steer,
            &format!(
                "{}\n{}\n",
                json!({"type": "event_msg", "timestamp": "2026-12-27T10:02:00.000Z", "payload": {"type": "task_started"}}),
                json!({"type": "event_msg", "timestamp": "2026-12-27T10:02:01.000Z", "payload": {"type": "user_message", "message": "three"}}),
            ),
        );
        let page_after = read_page(
            ExternalFormat::Codex,
            &path_steer,
            Some(tid_steer),
            &default_req(),
        )
        .unwrap();
        assert_eq!(
            page_after.working.as_ref().map(|w| w.intent.as_str()),
            Some("Thinking")
        );

        // 2. Turn whose prelude includes an automatic compaction before the user prompt.
        let tid_cmp = "codex-rb-compact";
        let path_cmp = dir.join(format!("rollout-2026-12-27-{tid_cmp}.jsonl"));
        write_lines(
            &path_cmp,
            &[
                json!({"type": "session_meta", "timestamp": "2026-12-27T10:00:00.000Z", "payload": {"id": tid_cmp, "model_provider": "openai"}}),
                json!({"type": "event_msg", "timestamp": "2026-12-27T10:01:00.000Z", "payload": {"type": "task_started"}}),
                json!({"type": "turn_context", "timestamp": "2026-12-27T10:01:00.100Z", "payload": {"model": "gpt-5.4"}}),
                json!({"type": "compacted", "timestamp": "2026-12-27T10:01:00.500Z", "payload": {}}),
                json!({"type": "turn_context", "timestamp": "2026-12-27T10:01:00.600Z", "payload": {"model": "gpt-5.4"}}),
                json!({"type": "event_msg", "timestamp": "2026-12-27T10:01:01.000Z", "payload": {"type": "user_message", "message": "two"}}),
                json!({"type": "response_item", "timestamp": "2026-12-27T10:01:02.000Z", "payload": {"type": "message", "id": "a1", "role": "assistant", "phase": "final_answer", "content": [{"type": "output_text", "text": "reply two"}]}}),
                json!({"type": "event_msg", "timestamp": "2026-12-27T10:01:03.000Z", "payload": {"type": "task_complete"}}),
                json!({"type": "event_msg", "timestamp": "2026-12-27T10:01:04.000Z", "payload": {"type": "thread_rolled_back", "num_turns": 1}}),
            ],
        );
        let page_cmp = read_page(
            ExternalFormat::Codex,
            &path_cmp,
            Some(tid_cmp),
            &default_req(),
        )
        .unwrap();
        assert!(
            page_cmp.working.is_none(),
            "compacted-turn rollback must report idle, got {:?}",
            page_cmp.working
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn claude_command_tag_order_is_consistent_between_after_poll_and_fresh_page() {
        let dir = temp_dir("claude-cmd-order-consistent");
        let sid = "claude-cmd-order-1";
        let path = dir.join(format!("{sid}.jsonl"));
        write_lines(
            &path,
            &[
                json!({
                    "type": "user", "uuid": "u1", "parentUuid": null, "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:00.000Z",
                    "message": {"role": "user", "content": "Start"}
                }),
                json!({
                    "type": "user", "uuid": "cmd-msg-first", "parentUuid": "u1", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:01.000Z",
                    "message": {"role": "user", "content": "<command-message>review</command-message><command-name>/review</command-name><command-args>PR 1</command-args>"}
                }),
            ],
        );
        let p1 = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        append_raw(
            &path,
            &format!(
                "{}\n",
                json!({
                    "type": "user", "uuid": "cmd-out", "parentUuid": "cmd-msg-first", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:01.500Z",
                    "message": {"role": "user", "content": "<local-command-stdout>ok</local-command-stdout>"}
                })
            ),
        );
        let p2 = read_page(
            ExternalFormat::Claude,
            &path,
            Some(sid),
            &PageRequest {
                after: Some(p1.after),
                ..default_req()
            },
        )
        .unwrap();
        let fresh = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        let _ = fs::remove_dir_all(dir);

        let mut streamed = p1.entries;
        streamed.extend(p2.entries);
        assert_eq!(streamed, fresh.entries);
    }

    fn collect_all_before_pages(
        format: ExternalFormat,
        path: &Path,
        sid: Option<&str>,
        limit: u32,
    ) -> Vec<TranscriptEntry> {
        let mut chunks: Vec<Vec<TranscriptEntry>> = Vec::new();
        let mut before: Option<String> = None;
        for _ in 0..10_000 {
            let page = read_page(
                format,
                path,
                sid,
                &PageRequest {
                    before: before.clone(),
                    limit: Some(limit),
                    ..default_req()
                },
            )
            .expect("before page must succeed");
            chunks.push(page.entries);
            match page.before {
                Some(tok) => before = Some(tok),
                None => break,
            }
        }
        chunks.reverse();
        chunks.into_iter().flatten().collect()
    }

    fn entry_texts(entries: &[TranscriptEntry]) -> Vec<&str> {
        entries
            .iter()
            .filter_map(|e| match e {
                TranscriptEntry::User { text, .. } | TranscriptEntry::Reply { text, .. } => {
                    Some(text.as_str())
                }
                _ => None,
            })
            .collect()
    }

    fn duplicate_entry_ids(entries: &[TranscriptEntry]) -> usize {
        let mut seen = HashSet::new();
        let mut dups = 0usize;
        for entry in entries {
            if !seen.insert(entry.id()) {
                dups += 1;
            }
        }
        dups
    }

    fn claude_user(uuid: &str, parent: Option<&str>, sid: &str, text: &str) -> Value {
        json!({
            "type": "user", "uuid": uuid, "parentUuid": parent, "sessionId": sid,
            "timestamp": "2026-12-27T10:00:00.000Z",
            "message": {"role": "user", "content": text}
        })
    }

    fn claude_assistant(
        uuid: &str,
        parent: Option<&str>,
        sid: &str,
        mid: &str,
        text: &str,
    ) -> Value {
        json!({
            "type": "assistant", "uuid": uuid, "parentUuid": parent, "sessionId": sid,
            "timestamp": "2026-12-27T10:00:01.000Z",
            "message": {"id": mid, "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                "content": [{"type": "text", "text": text}]}
        })
    }

    fn claude_boundary(uuid: &str, logical_parent: Option<&str>, sid: &str) -> Value {
        json!({
            "type": "system", "subtype": "compact_boundary", "uuid": uuid,
            "parentUuid": null, "logicalParentUuid": logical_parent, "sessionId": sid,
            "timestamp": "2026-12-27T10:00:02.000Z"
        })
    }

    fn claude_compact_summary(uuid: &str, parent: &str, sid: &str) -> Value {
        json!({
            "type": "user", "uuid": uuid, "parentUuid": parent, "sessionId": sid,
            "isCompactSummary": true,
            "timestamp": "2026-12-27T10:00:02.500Z",
            "message": {"role": "user", "content": "compacted summary text"}
        })
    }

    #[test]
    fn claude_walk_logical_parent_written_after_boundary_keeps_pre_compact_history() {
        let dir = temp_dir("claude-walk-logical-parent-after-boundary");
        let sid = "claude-walk-lpab-1";
        let path = dir.join(format!("{sid}.jsonl"));
        // Real case (Claude Code 2.1.173): compact_boundary names a tail row
        // written three rows later whose parent chain leads back to the boundary:
        // boundary -> tail -> kept -> summary -> boundary (loop).
        write_lines(
            &path,
            &[
                claude_user("u1", None, sid, "earlier one"),
                claude_assistant("a1", Some("u1"), sid, "m1", "reply one"),
                claude_user("u2", Some("a1"), sid, "earlier two"),
                claude_assistant("a2", Some("u2"), sid, "m2", "reply two"),
                claude_boundary("cb1", Some("tail1"), sid),
                claude_compact_summary("sum1", "cb1", sid),
                claude_user("kept1", Some("sum1"), sid, "kept message"),
                claude_assistant("tail1", Some("kept1"), sid, "m3", "tail reply"),
            ],
        );
        let full = collect_all_before_pages(ExternalFormat::Claude, &path, Some(sid), MAX_TURNS);
        let paged = collect_all_before_pages(ExternalFormat::Claude, &path, Some(sid), 2);
        let _ = fs::remove_dir_all(dir);

        assert_eq!(duplicate_entry_ids(&full), 0);
        assert_eq!(
            entry_texts(&full),
            [
                "earlier one",
                "reply one",
                "earlier two",
                "reply two",
                "kept message",
                "tail reply"
            ]
        );
        assert!(full
            .iter()
            .any(|e| matches!(e, TranscriptEntry::Summary { .. })));
        assert_eq!(paged, full);
    }

    #[test]
    fn claude_walk_bridge_hits_descendant_keeps_earlier_history() {
        let dir = temp_dir("claude-walk-bridge-descendant");
        let sid = "claude-walk-bd-1";
        let path = dir.join(format!("{sid}.jsonl"));
        // Late parent whose own parent is missing: bridge lands on a side record
        // hanging off the current branch, which must not stop the walk.
        write_lines(
            &path,
            &[
                claude_user("u1", None, sid, "one"),
                claude_assistant("a1", Some("u1"), sid, "m1", "A1"),
                claude_user("u2", Some("late-p"), sid, "two"),
                claude_assistant("a2", Some("u2"), sid, "m2", "A2"),
                json!({
                    "type": "attachment", "uuid": "side1", "parentUuid": "u2", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:02.000Z"
                }),
                json!({
                    "type": "attachment", "uuid": "late-p", "parentUuid": "never-written", "sessionId": sid,
                    "timestamp": "2026-12-27T10:00:03.000Z"
                }),
                claude_user("u3", Some("a2"), sid, "three"),
            ],
        );
        let full = collect_all_before_pages(ExternalFormat::Claude, &path, Some(sid), MAX_TURNS);
        let _ = fs::remove_dir_all(dir);

        assert_eq!(duplicate_entry_ids(&full), 0);
        assert_eq!(entry_texts(&full), ["one", "A1", "two", "A2", "three"]);
    }

    #[test]
    fn claude_walk_parent_never_written_and_late_arrival() {
        let dir = temp_dir("claude-walk-missing-and-late");
        let sid = "claude-walk-ml-1";
        let path = dir.join(format!("{sid}.jsonl"));
        write_lines(
            &path,
            &[
                claude_user("u1", None, sid, "first"),
                claude_assistant("a1", Some("u1"), sid, "m1", "reply 1"),
                claude_user("u2", Some("never-written"), sid, "second"),
                claude_assistant("a2", Some("u2"), sid, "m2", "reply 2"),
            ],
        );
        let p1 = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        assert_eq!(
            entry_texts(&p1.entries),
            ["first", "reply 1", "second", "reply 2"]
        );

        // Child arrives before its parent.
        append_raw(
            &path,
            &format!(
                "{}\n",
                claude_assistant("a3", Some("u3"), sid, "m3", "reply 3")
            ),
        );
        let p2 = read_page(
            ExternalFormat::Claude,
            &path,
            Some(sid),
            &PageRequest {
                after: Some(p1.after),
                ..default_req()
            },
        )
        .unwrap();
        assert_eq!(entry_texts(&p2.entries), ["reply 3"]);

        // Now parent `u3` arrives late.
        append_raw(
            &path,
            &format!("{}\n", claude_user("u3", Some("a2"), sid, "third")),
        );
        let p3 = read_page(
            ExternalFormat::Claude,
            &path,
            Some(sid),
            &PageRequest {
                after: Some(p2.after),
                ..default_req()
            },
        )
        .unwrap();
        assert_eq!(entry_texts(&p3.entries), ["third"]);

        let fresh = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        let _ = fs::remove_dir_all(dir);
        assert_eq!(duplicate_entry_ids(&fresh.entries), 0);
        assert_eq!(
            entry_texts(&fresh.entries),
            ["first", "reply 1", "second", "reply 2", "reply 3", "third"]
        );
    }

    #[test]
    fn claude_walk_loop_of_one_and_many_rows_preserves_history() {
        let dir = temp_dir("claude-walk-loops");
        let sid1 = "claude-walk-loop-one";
        let path1 = dir.join(format!("{sid1}.jsonl"));
        write_lines(
            &path1,
            &[
                claude_user("u1", None, sid1, "before self-loop"),
                claude_assistant("a1", Some("u1"), sid1, "m1", "reply 1"),
                claude_user("self1", Some("self1"), sid1, "self looping"),
                claude_assistant("a2", Some("self1"), sid1, "m2", "reply 2"),
            ],
        );
        let page1 = read_page(ExternalFormat::Claude, &path1, Some(sid1), &default_req()).unwrap();
        assert_eq!(duplicate_entry_ids(&page1.entries), 0);
        assert_eq!(
            entry_texts(&page1.entries),
            ["before self-loop", "reply 1", "self looping", "reply 2"]
        );

        let sid2 = "claude-walk-loop-many";
        let path2 = dir.join(format!("{sid2}.jsonl"));
        write_lines(
            &path2,
            &[
                claude_user("u1", None, sid2, "before cycle"),
                claude_assistant("a1", Some("u1"), sid2, "m1", "reply 1"),
                claude_user("c1", Some("c3"), sid2, "cycle 1"),
                claude_assistant("c2", Some("c1"), sid2, "m2", "cycle 2"),
                claude_user("c3", Some("c2"), sid2, "cycle 3"),
                claude_assistant("a4", Some("c3"), sid2, "m4", "after cycle"),
            ],
        );
        let page2 = read_page(ExternalFormat::Claude, &path2, Some(sid2), &default_req()).unwrap();
        let _ = fs::remove_dir_all(dir);
        assert_eq!(duplicate_entry_ids(&page2.entries), 0);
        assert_eq!(
            entry_texts(&page2.entries),
            [
                "before cycle",
                "reply 1",
                "cycle 1",
                "cycle 2",
                "cycle 3",
                "after cycle"
            ]
        );
    }

    #[test]
    fn claude_walk_reappended_rows_same_uuid_no_duplicates_full_or_after() {
        let dir = temp_dir("claude-walk-reappend-dup");
        let sid = "claude-walk-reappend-1";
        let path = dir.join(format!("{sid}.jsonl"));
        let cb = claude_boundary("cb1", Some("missing-parent"), sid);
        let sum = claude_compact_summary("sum1", "cb1", sid);
        let beta = claude_user("u2", Some("sum1"), sid, "beta");
        let a2 = claude_assistant("a2", Some("u2"), sid, "m2", "A2");
        write_lines(
            &path,
            &[
                claude_user("u1", None, sid, "alpha"),
                claude_assistant("a1", Some("u1"), sid, "m1", "A1"),
                cb.clone(),
                sum.clone(),
                beta.clone(),
                a2.clone(),
            ],
        );
        let p1 = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        assert_eq!(duplicate_entry_ids(&p1.entries), 0);
        assert_eq!(entry_texts(&p1.entries), ["alpha", "A1", "beta", "A2"]);

        // Re-append boundary + summary + beta + A2 with identical uuids, then new turn gamma.
        append_raw(
            &path,
            &format!(
                "{}\n{}\n{}\n{}\n{}\n",
                cb,
                sum,
                beta,
                a2,
                claude_user("u3", Some("a2"), sid, "gamma")
            ),
        );

        // `after` poll must never deliver duplicate copies (either CursorExpired or only new entries).
        match read_page(
            ExternalFormat::Claude,
            &path,
            Some(sid),
            &PageRequest {
                after: Some(p1.after),
                ..default_req()
            },
        ) {
            Err(TranscriptError::CursorExpired) => {}
            Ok(p2) => {
                let mut combined = p1.entries.clone();
                combined.extend(p2.entries);
                assert_eq!(
                    duplicate_entry_ids(&combined),
                    0,
                    "after poll must not duplicate re-appended entries"
                );
            }
            Err(other) => panic!("unexpected error: {other:?}"),
        }

        let fresh = collect_all_before_pages(ExternalFormat::Claude, &path, Some(sid), MAX_TURNS);
        assert_eq!(
            duplicate_entry_ids(&fresh),
            0,
            "fresh page must not show re-appended rows twice"
        );
        assert_eq!(entry_texts(&fresh), ["alpha", "A1", "beta", "A2", "gamma"]);

        // Single orphan row written twice must also show once.
        let sid2 = "claude-walk-orphan-dup";
        let path2 = dir.join(format!("{sid2}.jsonl"));
        let orphan = claude_user("orp1", Some("never-exists"), sid2, "lonely");
        write_lines(&path2, &[orphan.clone(), orphan]);
        let fresh2 = read_page(ExternalFormat::Claude, &path2, Some(sid2), &default_req()).unwrap();
        let _ = fs::remove_dir_all(dir);
        assert_eq!(duplicate_entry_ids(&fresh2.entries), 0);
        assert_eq!(entry_texts(&fresh2.entries), ["lonely"]);
    }

    #[test]
    fn claude_walk_rewind_stays_hidden_and_sidechain_stays_out() {
        let dir = temp_dir("claude-walk-rewind-sidechain");
        let sid = "claude-walk-rs-1";
        let path = dir.join(format!("{sid}.jsonl"));
        write_lines(
            &path,
            &[
                claude_user("u1", None, sid, "keep 1"),
                claude_assistant("a1", Some("u1"), sid, "m1", "reply 1"),
                claude_user("u2", Some("a1"), sid, "rewound prompt"),
                claude_assistant("a2", Some("u2"), sid, "m2", "rewound reply"),
                json!({
                    "type": "user", "uuid": "sc1", "parentUuid": "a1", "sessionId": sid,
                    "isSidechain": true,
                    "timestamp": "2026-12-27T10:00:02.000Z",
                    "message": {"role": "user", "content": "subagent prompt"}
                }),
                json!({
                    "type": "assistant", "uuid": "sc2", "parentUuid": "sc1", "sessionId": sid,
                    "isSidechain": true,
                    "timestamp": "2026-12-27T10:00:02.500Z",
                    "message": {"id": "msc", "role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                        "content": [{"type": "text", "text": "subagent reply"}]}
                }),
                // Rewind back to `a1`: hides u2 and a2.
                claude_user("u3", Some("a1"), sid, "new branch"),
                claude_assistant("a3", Some("u3"), sid, "m3", "new reply"),
            ],
        );
        let full = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        assert_eq!(duplicate_entry_ids(&full.entries), 0);
        assert_eq!(
            entry_texts(&full.entries),
            ["keep 1", "reply 1", "new branch", "new reply"]
        );

        // Rewind to root (parentUuid: null, no logicalParentUuid) hides earlier branch.
        let sid2 = "claude-walk-rewind-root";
        let path2 = dir.join(format!("{sid2}.jsonl"));
        write_lines(
            &path2,
            &[
                claude_user("u1", None, sid2, "abandoned"),
                claude_assistant("a1", Some("u1"), sid2, "m1", "abandoned reply"),
                claude_user("u2", None, sid2, "fresh root"),
                claude_assistant("a2", Some("u2"), sid2, "m2", "fresh reply"),
            ],
        );
        let full2 = read_page(ExternalFormat::Claude, &path2, Some(sid2), &default_req()).unwrap();
        let _ = fs::remove_dir_all(dir);
        assert_eq!(entry_texts(&full2.entries), ["fresh root", "fresh reply"]);
    }

    #[test]
    fn claude_walk_two_compactions_and_before_after_paging_match_full_read() {
        let dir = temp_dir("claude-walk-two-compactions");
        let sid = "claude-walk-2c-1";
        let path = dir.join(format!("{sid}.jsonl"));
        let rows = vec![
            claude_user("u1", None, sid, "era 1"),
            claude_assistant("a1", Some("u1"), sid, "m1", "r1"),
            // Compaction 1: logical parent written after boundary (cycle).
            claude_boundary("cb1", Some("t1"), sid),
            claude_compact_summary("s1", "cb1", sid),
            claude_user("u2", Some("s1"), sid, "era 2"),
            claude_assistant("t1", Some("u2"), sid, "m2", "r2"),
            claude_user("u3", Some("t1"), sid, "era 2b"),
            claude_assistant("a3", Some("u3"), sid, "m3", "r3"),
            // Compaction 2: missing logical parent.
            claude_boundary("cb2", Some("missing-2"), sid),
            claude_compact_summary("s2", "cb2", sid),
            claude_user("u4", Some("s2"), sid, "era 3"),
            claude_assistant("a4", Some("u4"), sid, "m4", "r4"),
            claude_user("u5", Some("a4"), sid, "era 3b"),
            claude_assistant("a5", Some("u5"), sid, "m5", "r5"),
        ];

        // Stream with `after` polls while appending two rows at a time.
        write_lines(&path, &rows[..2]);
        let mut cur = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        let mut streamed = cur.entries.clone();
        for chunk in rows[2..].chunks(2) {
            let mut buf = String::new();
            for row in chunk {
                buf.push_str(&row.to_string());
                buf.push('\n');
            }
            append_raw(&path, &buf);
            match read_page(
                ExternalFormat::Claude,
                &path,
                Some(sid),
                &PageRequest {
                    after: Some(cur.after.clone()),
                    ..default_req()
                },
            ) {
                Ok(next) => {
                    streamed.extend(next.entries.clone());
                    cur = next;
                }
                Err(TranscriptError::CursorExpired) => {
                    cur = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req())
                        .unwrap();
                    streamed = cur.entries.clone();
                }
                Err(e) => panic!("unexpected after error: {e:?}"),
            }
        }

        let full = collect_all_before_pages(ExternalFormat::Claude, &path, Some(sid), MAX_TURNS);
        let paged = collect_all_before_pages(ExternalFormat::Claude, &path, Some(sid), 2);
        let _ = fs::remove_dir_all(dir);

        assert_eq!(duplicate_entry_ids(&full), 0);
        assert_eq!(
            entry_texts(&full),
            ["era 1", "r1", "era 2", "r2", "era 2b", "r3", "era 3", "r4", "era 3b", "r5"]
        );
        assert_eq!(
            full.iter()
                .filter(|e| matches!(e, TranscriptEntry::Summary { .. }))
                .count(),
            2
        );
        assert_eq!(paged, full);
        assert_eq!(streamed, full);
    }

    #[test]
    fn claude_walk_randomized_fixed_seed_invariants() {
        let dir = temp_dir("claude-walk-random");
        let mut seed: u64 = 0x5eed_cafe_1234_5678;
        let mut next_u64 = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed
        };

        for case in 0..24u32 {
            let sid = format!("claude-walk-rand-{case}");
            let path = dir.join(format!("{sid}.jsonl"));
            let mut rows: Vec<Value> = Vec::new();
            let mut pre_compact_texts: Vec<String> = Vec::new();
            let mut uuids: Vec<String> = Vec::new();

            // Pre-compaction linear chain (always kept: no rewinds here).
            let pre_turns = 2 + (next_u64() % 3) as usize;
            let mut prev: Option<String> = None;
            for t in 0..pre_turns {
                let u = format!("pre-u-{t}");
                let a = format!("pre-a-{t}");
                let ut = format!("pre prompt {case}-{t}");
                let at = format!("pre reply {case}-{t}");
                rows.push(claude_user(&u, prev.as_deref(), &sid, &ut));
                rows.push(claude_assistant(
                    &a,
                    Some(&u),
                    &sid,
                    &format!("pm-{t}"),
                    &at,
                ));
                pre_compact_texts.push(ut);
                pre_compact_texts.push(at);
                uuids.push(u);
                uuids.push(a.clone());
                prev = Some(a);
            }

            // Compaction boundary with missing, self-loop, or forward-loop logicalParentUuid.
            let cb_uuid = format!("cb-{case}");
            let cb_mode = next_u64() % 3;
            let cb_lp = match cb_mode {
                0 => format!("missing-lp-{case}"),
                1 => cb_uuid.clone(),
                _ => "post-a-0".to_string(),
            };
            rows.push(claude_boundary(&cb_uuid, Some(&cb_lp), &sid));
            uuids.push(cb_uuid.clone());
            prev = Some(cb_uuid);

            // Post-compaction rows with random missing parents, loops, and re-appended copies.
            let post_turns = 3 + (next_u64() % 4) as usize;
            for t in 0..post_turns {
                let u = format!("post-u-{t}");
                let a = format!("post-a-{t}");
                let p_mode = next_u64() % 5;
                let parent_u: Option<String> = match p_mode {
                    0 => Some(format!("missing-u-{t}")),
                    1 => Some(u.clone()), // 1-row loop
                    2 => Some(a.clone()), // 2-row loop with assistant below
                    _ => prev.clone(),
                };
                rows.push(claude_user(
                    &u,
                    parent_u.as_deref(),
                    &sid,
                    &format!("post prompt {case}-{t}"),
                ));
                rows.push(claude_assistant(
                    &a,
                    Some(&u),
                    &sid,
                    &format!("qm-{t}"),
                    &format!("post reply {case}-{t}"),
                ));
                uuids.push(u.clone());
                uuids.push(a.clone());
                // Occasionally re-append the last pair with the same uuids.
                if next_u64() % 3 == 0 {
                    rows.push(claude_user(
                        &u,
                        parent_u.as_deref(),
                        &sid,
                        &format!("post prompt {case}-{t}"),
                    ));
                    rows.push(claude_assistant(
                        &a,
                        Some(&u),
                        &sid,
                        &format!("qm-{t}"),
                        &format!("post reply {case}-{t}"),
                    ));
                }
                prev = Some(a);
            }

            write_lines(&path, &rows);
            let full =
                collect_all_before_pages(ExternalFormat::Claude, &path, Some(&sid), MAX_TURNS);
            let paged = collect_all_before_pages(ExternalFormat::Claude, &path, Some(&sid), 2);

            assert_eq!(
                duplicate_entry_ids(&full),
                0,
                "case {case}: duplicate entry ids in full read"
            );
            assert_eq!(paged, full, "case {case}: paged read must equal full read");
            let texts = entry_texts(&full);
            for expected in &pre_compact_texts {
                assert!(
                    texts.contains(&expected.as_str()),
                    "case {case}: lost pre-compaction text {expected:?}"
                );
            }
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn claude_walk_reappended_old_rows_and_second_compact_keeps_middle_turns() {
        let dir = temp_dir("claude-walk-reappend-second-compact");
        let sid = "claude-walk-92089";
        let path = dir.join(format!("{sid}.jsonl"));

        let u1 = claude_user("u1", None, sid, "alpha");
        let a1 = claude_assistant("a1", Some("u1"), sid, "m1", "alpha!");
        let u2 = claude_user("u2", Some("a1"), sid, "beta?");
        let a2 = claude_assistant("a2", Some("u2"), sid, "m2", "beta!");
        let u3 = claude_user("u3", Some("a2"), sid, "gamma?");
        let a3 = claude_assistant("a3", Some("u3"), sid, "m3", "gamma!");
        let cb1 = claude_boundary("cb1", Some("a3"), sid);
        let sum1 = claude_compact_summary("sum1", "cb1", sid);
        let u4 = claude_user("u4", Some("sum1"), sid, "delta?");
        let a4 = claude_assistant("a4", Some("u4"), sid, "m4", "delta!");
        let stop_hook = json!({
            "type": "system", "subtype": "stop_hook_summary",
            "uuid": "sh1", "parentUuid": "u2", "sessionId": sid,
            "timestamp": "2026-12-27T10:00:05.000Z"
        });
        let cb2 = claude_boundary("cb2", Some("sh1"), sid);
        let sum2 = claude_compact_summary("sum2", "cb2", sid);
        let u5 = claude_user("u5", Some("sum2"), sid, "epsilon");

        // Layout from anthropics/claude-code#92089: second /compact re-appends
        // old rows u1, a1, u2 (same uuids), then links stop_hook_summary to u2
        // (the last copy) and cb2 to stop_hook_summary.
        let rows = vec![
            u1.clone(),
            a1.clone(),
            u2.clone(),
            a2,
            u3,
            a3,
            cb1,
            sum1,
            u4,
            a4,
            u1,
            a1,
            u2,
            stop_hook,
            cb2,
            sum2,
            u5,
        ];

        write_lines(&path, &rows[..1]);
        let mut cur = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        let mut streamed = cur.entries.clone();
        for (i, row) in rows.iter().enumerate().skip(1) {
            append_raw(&path, &format!("{row}\n"));
            let next = read_page(
                ExternalFormat::Claude,
                &path,
                Some(sid),
                &PageRequest {
                    after: Some(cur.after.clone()),
                    ..default_req()
                },
            )
            .unwrap_or_else(|e| panic!("row {i}: unexpected after error {e:?}"));
            for entry in &next.entries {
                assert!(
                    !streamed.iter().any(|old| old.id() == entry.id()),
                    "row {i}: after poll resent entry {}",
                    entry.id()
                );
            }
            streamed.extend(next.entries.clone());
            cur = next;
        }

        let full = collect_all_before_pages(ExternalFormat::Claude, &path, Some(sid), MAX_TURNS);
        let paged = collect_all_before_pages(ExternalFormat::Claude, &path, Some(sid), 2);
        let _ = fs::remove_dir_all(dir);

        assert_eq!(duplicate_entry_ids(&full), 0);
        assert_eq!(
            entry_texts(&full),
            [
                "alpha", "alpha!", "beta?", "beta!", "gamma?", "gamma!", "delta?", "delta!",
                "epsilon"
            ]
        );
        assert_eq!(
            full.iter()
                .filter(|e| matches!(e, TranscriptEntry::Summary { .. }))
                .count(),
            2
        );
        assert_eq!(paged, full);
        assert_eq!(streamed, full);
    }

    #[test]
    fn claude_walk_new_user_message_hanging_off_last_copy_keeps_middle_turns() {
        let dir = temp_dir("claude-walk-user-off-copy");
        let sid = "claude-walk-copy-user";
        let path = dir.join(format!("{sid}.jsonl"));

        let u1 = claude_user("u1", None, sid, "alpha");
        let a1 = claude_assistant("a1", Some("u1"), sid, "m1", "alpha!");
        let u2 = claude_user("u2", Some("a1"), sid, "beta?");
        let a2 = claude_assistant("a2", Some("u2"), sid, "m2", "beta!");
        let u3 = claude_user("u3", Some("a2"), sid, "gamma?");
        let a3 = claude_assistant("a3", Some("u3"), sid, "m3", "gamma!");
        let u4 = claude_user("u4", Some("u2"), sid, "delta");

        let rows = vec![
            u1.clone(),
            a1.clone(),
            u2.clone(),
            a2,
            u3,
            a3,
            u1,
            a1,
            u2,
            u4,
        ];
        write_lines(&path, &rows[..6]);
        let p1 = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        let mut streamed = p1.entries.clone();
        let mut after = p1.after.clone();
        for (i, row) in rows[6..].iter().enumerate() {
            append_raw(&path, &format!("{row}\n"));
            let next = read_page(
                ExternalFormat::Claude,
                &path,
                Some(sid),
                &PageRequest {
                    after: Some(after),
                    ..default_req()
                },
            )
            .unwrap_or_else(|e| panic!("append {i}: unexpected after error {e:?}"));
            streamed.extend(next.entries);
            after = next.after;
        }

        let full = collect_all_before_pages(ExternalFormat::Claude, &path, Some(sid), MAX_TURNS);
        let paged = collect_all_before_pages(ExternalFormat::Claude, &path, Some(sid), 2);

        assert_eq!(duplicate_entry_ids(&full), 0);
        assert_eq!(
            entry_texts(&full),
            ["alpha", "alpha!", "beta?", "beta!", "gamma?", "gamma!", "delta"]
        );
        assert_eq!(paged, full);
        assert_eq!(streamed, full);

        // A link to a copied row that does not continue the copies is a rewind
        // to that row: after the continuation (u4), or to a row before the last copy.
        for (kept_rows, target, expected) in [
            (10, "u2", vec!["alpha", "alpha!", "beta?", "rewound"]),
            (9, "a1", vec!["alpha", "alpha!", "rewound"]),
        ] {
            write_lines(&path, &rows[..kept_rows]);
            let before =
                read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
            let rewind = claude_user("r1", Some(target), sid, "rewound");
            append_raw(&path, &format!("{rewind}\n"));
            for cursor in [&p1.after, &before.after] {
                let polled = read_page(
                    ExternalFormat::Claude,
                    &path,
                    Some(sid),
                    &PageRequest {
                        after: Some(cursor.clone()),
                        ..default_req()
                    },
                );
                assert!(
                    matches!(polled, Err(TranscriptError::CursorExpired)),
                    "rewind to {target}: a client that holds removed turns must reload"
                );
            }
            let full =
                collect_all_before_pages(ExternalFormat::Claude, &path, Some(sid), MAX_TURNS);
            assert_eq!(entry_texts(&full), expected, "rewind to {target}");
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn claude_walk_rewind_then_compact_reparented_copies_stays_hidden_and_no_resend() {
        let dir = temp_dir("claude-walk-rewind-reparent-copies");
        let sid = "claude-walk-probe03";
        let path = dir.join(format!("{sid}.jsonl"));

        // Rewind abandons ab_u/ab_a, then kept rows k1/k2, then compact boundary
        // + summary, then k1/k2 re-appended with same uuids and k1 re-parented
        // onto summary, then u3/a3 hanging off k2.
        let rows = vec![
            claude_user("u1", None, sid, "root prompt"),
            claude_assistant("a1", Some("u1"), sid, "m1", "root reply"),
            claude_user("ab_u", Some("a1"), sid, "ABANDONED prompt"),
            claude_assistant("ab_a", Some("ab_u"), sid, "m_ab", "ABANDONED reply"),
            claude_user("k1", Some("a1"), sid, "kept prompt"),
            claude_assistant("k2", Some("k1"), sid, "m_k", "kept reply"),
            claude_boundary("cb1", Some("k2"), sid),
            claude_compact_summary("sum1", "cb1", sid),
            claude_user("k1", Some("sum1"), sid, "kept prompt"),
            claude_assistant("k2", Some("k1"), sid, "m_k", "kept reply"),
            claude_user("u3", Some("k2"), sid, "after compact"),
            claude_assistant("a3", Some("u3"), sid, "m3", "after reply"),
        ];

        // Start streaming after the rewind is settled (row 5) so only non-removing
        // rows (compaction, copies, new turn) are appended.
        write_lines(&path, &rows[..6]);
        let mut cur = read_page(ExternalFormat::Claude, &path, Some(sid), &default_req()).unwrap();
        let mut streamed = cur.entries.clone();
        for (i, row) in rows.iter().enumerate().skip(6) {
            append_raw(&path, &format!("{row}\n"));
            let next = read_page(
                ExternalFormat::Claude,
                &path,
                Some(sid),
                &PageRequest {
                    after: Some(cur.after.clone()),
                    ..default_req()
                },
            )
            .unwrap_or_else(|e| panic!("row {i}: unexpected after error {e:?}"));
            for entry in &next.entries {
                assert!(
                    !streamed.iter().any(|old| old.id() == entry.id()),
                    "row {i}: after poll resent entry {}",
                    entry.id()
                );
            }
            streamed.extend(next.entries.clone());
            cur = next;
        }

        let full = collect_all_before_pages(ExternalFormat::Claude, &path, Some(sid), MAX_TURNS);
        let paged = collect_all_before_pages(ExternalFormat::Claude, &path, Some(sid), 2);
        let _ = fs::remove_dir_all(dir);

        assert_eq!(duplicate_entry_ids(&full), 0);
        let texts = entry_texts(&full);
        assert!(
            !texts.contains(&"ABANDONED prompt") && !texts.contains(&"ABANDONED reply"),
            "rewound turns must stay hidden: {texts:?}"
        );
        assert_eq!(
            texts,
            [
                "root prompt",
                "root reply",
                "kept prompt",
                "kept reply",
                "after compact",
                "after reply"
            ]
        );
        assert_eq!(
            full.iter()
                .filter(|e| matches!(e, TranscriptEntry::Summary { .. }))
                .count(),
            1,
            "compaction summary must stay on the branch"
        );
        assert_eq!(paged, full);
        assert_eq!(streamed, full);
    }

    #[test]
    fn claude_walk_copy_without_original_and_rewind_after_compact() {
        let dir = temp_dir("claude-walk-copy-first-rewind-after");
        let sid = "claude-walk-cfra";
        let path = dir.join(format!("{sid}.jsonl"));

        // First row is a "copy" whose original is not in the file (parent missing):
        // it defines the uuid. A second identical row is ignored as a copy.
        let orphan_copy = claude_user("c0", Some("not-in-file"), sid, "first seen");
        let rows = vec![
            orphan_copy.clone(),
            claude_assistant("a0", Some("c0"), sid, "m0", "reply 0"),
            orphan_copy,
            claude_boundary("cb1", Some("a0"), sid),
            claude_compact_summary("sum1", "cb1", sid),
            claude_user("u1", Some("sum1"), sid, "post 1"),
            claude_assistant("a1", Some("u1"), sid, "m1", "post reply 1"),
            // Abandoned turn after compaction, then rewind back to sum1.
            claude_user("ab1", Some("a1"), sid, "rewound after compact"),
            claude_assistant("aba1", Some("ab1"), sid, "mab1", "rewound reply"),
            claude_user("u2", Some("a1"), sid, "kept after rewind"),
            claude_assistant("a2", Some("u2"), sid, "m2", "kept reply 2"),
        ];
        write_lines(&path, &rows);
        let full = collect_all_before_pages(ExternalFormat::Claude, &path, Some(sid), MAX_TURNS);
        let paged = collect_all_before_pages(ExternalFormat::Claude, &path, Some(sid), 2);
        let _ = fs::remove_dir_all(dir);

        assert_eq!(duplicate_entry_ids(&full), 0);
        assert_eq!(
            entry_texts(&full),
            [
                "first seen",
                "reply 0",
                "post 1",
                "post reply 1",
                "kept after rewind",
                "kept reply 2"
            ]
        );
        assert_eq!(paged, full);
    }

    #[test]
    fn claude_walk_randomized_row_by_row_matches_full_read() {
        let dir = temp_dir("claude-walk-rand-row-by-row");
        let mut seed: u64 = 0x1234_5678_9abc_def0;
        let mut next_u64 = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed
        };

        for case in 0..20u32 {
            let sid = format!("claude-rbr-{case}");
            let live_path = dir.join(format!("{sid}-live.jsonl"));
            let mut rows: Vec<(Value, bool)> = Vec::new(); // (row, may_remove_from_branch)
            let mut written_uuids: Vec<String> = Vec::new();
            let mut written_rows: Vec<Value> = Vec::new();
            let mut prev: Option<String> = None;

            let steps = 12 + (next_u64() % 10) as usize;
            for step in 0..steps {
                let kind = next_u64() % 10;
                if step > 2 && kind == 0 {
                    // Re-append 1..=3 old rows as copies, optionally re-parenting the first onto prev.
                    let reparent = next_u64() % 2 == 0;
                    let start = (next_u64() as usize) % written_rows.len();
                    let count = (1 + (next_u64() as usize) % 3).min(written_rows.len() - start);
                    let mut last_copy_uuid = None;
                    for offset in 0..count {
                        let mut copy = written_rows[start + offset].clone();
                        if reparent && offset == 0 {
                            copy["parentUuid"] = json!(prev.as_deref());
                        }
                        last_copy_uuid = copy["uuid"].as_str().map(str::to_owned);
                        rows.push((copy, false));
                    }
                    // Next turn hangs off the last copy.
                    if let Some(copy_u) = last_copy_uuid {
                        let u = format!("u-{step}");
                        let a = format!("a-{step}");
                        let ur =
                            claude_user(&u, Some(&copy_u), &sid, &format!("after copy {step}"));
                        let ar = claude_assistant(
                            &a,
                            Some(&u),
                            &sid,
                            &format!("m-{step}"),
                            &format!("reply copy {step}"),
                        );
                        written_uuids.push(u.clone());
                        written_uuids.push(a.clone());
                        written_rows.push(ur.clone());
                        written_rows.push(ar.clone());
                        rows.push((ur, false));
                        rows.push((ar, false));
                        prev = Some(a);
                    }
                } else if step > 1 && kind == 1 {
                    // Compaction boundary (before, after, or missing logicalParentUuid).
                    let cb = format!("cb-{step}");
                    let sum = format!("sum-{step}");
                    let u = format!("u-{step}");
                    let a = format!("a-{step}");
                    let lp = match next_u64() % 3 {
                        0 => prev.clone(),
                        1 => Some(format!("missing-lp-{step}")),
                        _ => Some(a.clone()),
                    };
                    let cbr = claude_boundary(&cb, lp.as_deref(), &sid);
                    let sumr = claude_compact_summary(&sum, &cb, &sid);
                    let ur = claude_user(&u, Some(&sum), &sid, &format!("post compact {step}"));
                    let ar = claude_assistant(
                        &a,
                        Some(&u),
                        &sid,
                        &format!("m-{step}"),
                        &format!("post reply {step}"),
                    );
                    for (r, id) in [(cbr, cb), (sumr, sum), (ur, u), (ar, a.clone())] {
                        written_uuids.push(id);
                        written_rows.push(r.clone());
                        rows.push((r, false));
                    }
                    prev = Some(a);
                } else if step > 2 && kind == 2 {
                    // Rewind to an earlier non-copied uuid.
                    let target = written_uuids[(next_u64() as usize) % written_uuids.len()].clone();
                    let u = format!("u-{step}");
                    let a = format!("a-{step}");
                    let ur = claude_user(&u, Some(&target), &sid, &format!("rewind {step}"));
                    let ar = claude_assistant(
                        &a,
                        Some(&u),
                        &sid,
                        &format!("m-{step}"),
                        &format!("rewind reply {step}"),
                    );
                    written_uuids.push(u);
                    written_uuids.push(a.clone());
                    written_rows.push(ur.clone());
                    written_rows.push(ar.clone());
                    rows.push((ur, true));
                    rows.push((ar, false));
                    prev = Some(a);
                } else if kind == 3 {
                    // Sidechain row (must be ignored).
                    let sc = json!({
                        "type": "user", "uuid": format!("sc-{step}"), "parentUuid": prev.as_deref(),
                        "sessionId": sid, "isSidechain": true,
                        "timestamp": "2026-12-27T10:00:00.000Z",
                        "message": {"role": "user", "content": "sidechain"}
                    });
                    rows.push((sc, false));
                } else {
                    // Normal turn (occasionally with missing parent or self-loop).
                    let u = format!("u-{step}");
                    let a = format!("a-{step}");
                    let p = match next_u64() % 6 {
                        0 => Some(format!("missing-{step}")),
                        1 => Some(u.clone()),
                        _ => prev.clone(),
                    };
                    let ur = claude_user(&u, p.as_deref(), &sid, &format!("msg {step}"));
                    let ar = claude_assistant(
                        &a,
                        Some(&u),
                        &sid,
                        &format!("m-{step}"),
                        &format!("ans {step}"),
                    );
                    written_uuids.push(u);
                    written_uuids.push(a.clone());
                    written_rows.push(ur.clone());
                    written_rows.push(ar.clone());
                    rows.push((ur, false));
                    rows.push((ar, false));
                    prev = Some(a);
                }
            }

            // Stream row by row and compare with a fresh full read at every step.
            write_lines(&live_path, &[rows[0].0.clone()]);
            let mut cur = read_page(
                ExternalFormat::Claude,
                &live_path,
                Some(&sid),
                &default_req(),
            )
            .unwrap();
            let mut streamed = cur.entries.clone();
            for i in 1..rows.len() {
                append_raw(&live_path, &format!("{}\n", rows[i].0));
                let fresh_path = dir.join(format!("{sid}-fresh-{i}.jsonl"));
                let prefix: Vec<Value> = rows[..=i].iter().map(|(v, _)| v.clone()).collect();
                write_lines(&fresh_path, &prefix);
                let full = collect_all_before_pages(
                    ExternalFormat::Claude,
                    &fresh_path,
                    Some(&sid),
                    MAX_TURNS,
                );
                let _ = fs::remove_file(&fresh_path);

                match read_page(
                    ExternalFormat::Claude,
                    &live_path,
                    Some(&sid),
                    &PageRequest {
                        after: Some(cur.after.clone()),
                        ..default_req()
                    },
                ) {
                    Ok(next) => {
                        for entry in &next.entries {
                            assert!(
                                !streamed.iter().any(|old| old.id() == entry.id()),
                                "case {case} row {i}: after poll duplicated entry {}",
                                entry.id()
                            );
                        }
                        streamed.extend(next.entries.clone());
                        cur = next;
                    }
                    Err(TranscriptError::CursorExpired) => {
                        assert!(
                            rows[i].1,
                            "case {case} row {i}: unexpected CursorExpired when nothing was removed"
                        );
                        cur = read_page(
                            ExternalFormat::Claude,
                            &live_path,
                            Some(&sid),
                            &default_req(),
                        )
                        .unwrap();
                        streamed = cur.entries.clone();
                    }
                    Err(other) => panic!("case {case} row {i}: unexpected error {other:?}"),
                }

                assert_eq!(
                    duplicate_entry_ids(&full),
                    0,
                    "case {case} row {i}: duplicate ids in full read"
                );
                assert_eq!(
                    streamed, full,
                    "case {case} row {i}: incremental read diverged from full read"
                );
            }
            let paged = collect_all_before_pages(ExternalFormat::Claude, &live_path, Some(&sid), 2);
            assert_eq!(paged, streamed, "case {case}: before pages diverged");
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn claude_walk_repeated_long_bridges_keep_all_rows() {
        let dir = temp_dir("claude-walk-long-bridges");
        let sid = "claude-long-bridges";
        let path = dir.join(format!("{sid}.jsonl"));
        // Build a graph that exercises repeated bridges skipping over a large
        // already-visited block:
        // - 0..half: each row i has parent pointing forward to (half + block + i)
        // - half..half+block: contiguous chain visited first from tip
        // - half+block..total: rows with missing parents that must bridge past
        //   the already-visited middle block onto the next row in 0..half.
        let half = 300usize;
        let block = 600usize;
        let total = half + block + half;
        {
            let mut file = File::create(&path).unwrap();
            for i in 0..half {
                let p = if i == 0 {
                    "null".to_string()
                } else {
                    format!("\"u{}\"", half + block + i - 1)
                };
                writeln!(
                    file,
                    "{{\"type\":\"user\",\"uuid\":\"u{i}\",\"parentUuid\":{p},\"sessionId\":\"{sid}\",\"timestamp\":\"2026-12-27T10:00:00.000Z\",\"message\":{{\"role\":\"user\",\"content\":\"msg {i}\"}}}}"
                )
                .unwrap();
            }
            for i in half..(half + block) {
                let p = if i == half {
                    format!("\"u{}\"", half + block + half - 1)
                } else {
                    format!("\"u{}\"", i - 1)
                };
                writeln!(
                    file,
                    "{{\"type\":\"user\",\"uuid\":\"u{i}\",\"parentUuid\":{p},\"sessionId\":\"{sid}\",\"timestamp\":\"2026-12-27T10:00:00.000Z\",\"message\":{{\"role\":\"user\",\"content\":\"msg {i}\"}}}}"
                )
                .unwrap();
            }
            for i in (half + block)..total {
                writeln!(
                    file,
                    "{{\"type\":\"user\",\"uuid\":\"u{i}\",\"parentUuid\":\"missing-{i}\",\"sessionId\":\"{sid}\",\"timestamp\":\"2026-12-27T10:00:00.000Z\",\"message\":{{\"role\":\"user\",\"content\":\"msg {i}\"}}}}"
                )
                .unwrap();
            }
        }
        let mut idx = ExternalIndex::new(ExternalFormat::Claude, &path);
        idx.refresh().unwrap();
        let _ = fs::remove_dir_all(dir);
        assert_eq!(idx.branch.len(), total);
    }

    #[test]
    #[ignore]
    fn external_corpus_counts() {
        let Some(root) = std::env::var_os("HERDR_TRANSCRIPT_CORPUS") else {
            return;
        };
        let mut files = Vec::new();
        let mut stack = vec![PathBuf::from(root)];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    stack.push(path);
                } else if meta.is_file()
                    && path.extension().and_then(|e| e.to_str()) == Some("jsonl")
                {
                    files.push(path);
                }
            }
        }
        files.sort();

        let mut total_files = 0usize;
        let mut error_files = 0usize;
        let mut total_tree_tool_calls = 0usize;
        let mut total_steps_served = 0usize;
        let mut diffs: Vec<(usize, usize, usize)> = Vec::new();

        for (file_idx, path) in files.iter().enumerate() {
            total_files += 1;
            let Some(format) = detect_corpus_format(path) else {
                error_files += 1;
                continue;
            };
            let tree_calls = count_tree_tool_calls(format, path);
            total_tree_tool_calls += tree_calls;
            let rows = fs::read_to_string(path)
                .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
                .unwrap_or(0);

            let mut steps_served = 0usize;
            let mut all_entries: Vec<TranscriptEntry> = Vec::new();
            let mut before: Option<String> = None;
            let mut failed = false;
            loop {
                let req = PageRequest {
                    before: before.clone(),
                    limit: Some(MAX_TURNS),
                    ..default_req()
                };
                match read_page(format, path, None, &req) {
                    Ok(page) => {
                        steps_served += page
                            .entries
                            .iter()
                            .filter(|e| matches!(e, TranscriptEntry::Step { .. }))
                            .count();
                        all_entries.extend(page.entries);
                        if page.before.is_none() {
                            break;
                        }
                        before = page.before;
                    }
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
            if failed {
                error_files += 1;
                continue;
            }
            let user_turns = all_entries
                .iter()
                .filter(|e| matches!(e, TranscriptEntry::User { .. }))
                .count();
            let duplicates = duplicate_entry_ids(&all_entries);
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unknown");
            println!(
                "corpus_file name={name} rows={rows} entries={} user_turns={user_turns} duplicates={duplicates}",
                all_entries.len()
            );
            total_steps_served += steps_served;
            if tree_calls != steps_served {
                diffs.push((file_idx, tree_calls, steps_served));
            }
        }

        println!(
            "files={total_files} errors={error_files} tree_tool_calls={total_tree_tool_calls} steps_served={total_steps_served} diffs={}",
            diffs.len()
        );
        for (idx, tree_calls, served) in diffs {
            println!("diff file_index={idx} tree_tool_calls={tree_calls} steps_served={served}");
        }
    }

    fn detect_corpus_format(path: &Path) -> Option<ExternalFormat> {
        let file = File::open(path).ok()?;
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        for _ in 0..16 {
            line.clear();
            let n = reader.read_line(&mut line).ok()?;
            if n == 0 {
                break;
            }
            let Ok(v) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            match v.get("type").and_then(Value::as_str) {
                Some(
                    "session_meta" | "response_item" | "event_msg" | "turn_context" | "compacted",
                ) => {
                    return Some(ExternalFormat::Codex);
                }
                Some("user" | "assistant" | "system" | "attachment" | "file-history-snapshot") => {
                    return Some(ExternalFormat::Claude);
                }
                _ => {}
            }
        }
        None
    }

    fn count_tree_tool_calls(format: ExternalFormat, path: &Path) -> usize {
        let Ok(file) = File::open(path) else {
            return 0;
        };
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        let mut count = 0usize;
        loop {
            line.clear();
            let Ok(n) = reader.read_line(&mut line) else {
                break;
            };
            if n == 0 {
                break;
            }
            let Ok(v) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            match format {
                ExternalFormat::Claude => {
                    if v.get("isSidechain").and_then(Value::as_bool) == Some(true) {
                        continue;
                    }
                    if v.get("type").and_then(Value::as_str) != Some("assistant") {
                        continue;
                    }
                    if v.get("uuid")
                        .and_then(Value::as_str)
                        .is_none_or(str::is_empty)
                    {
                        continue;
                    }
                    if let Some(blocks) = v
                        .get("message")
                        .and_then(|m| m.get("content"))
                        .and_then(Value::as_array)
                    {
                        count += blocks
                            .iter()
                            .filter(|b| {
                                b.get("type").and_then(Value::as_str) == Some("tool_use")
                                    && b.get("id").and_then(Value::as_str).is_some()
                                    && b.get("name").and_then(Value::as_str).is_some()
                            })
                            .count();
                    }
                }
                ExternalFormat::Codex => {
                    if v.get("type").and_then(Value::as_str) != Some("response_item") {
                        continue;
                    }
                    if matches!(
                        v.get("payload")
                            .and_then(|p| p.get("type"))
                            .and_then(Value::as_str),
                        Some(
                            "function_call"
                                | "custom_tool_call"
                                | "local_shell_call"
                                | "mcp_tool_call"
                                | "web_search_call"
                        )
                    ) {
                        count += 1;
                    }
                }
            }
        }
        count
    }
}
