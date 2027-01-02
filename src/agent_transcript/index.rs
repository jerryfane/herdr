//! A per-session index of an omp session file: one small record per JSONL
//! entry (byte range, parent, kind), built by one streaming scan and extended
//! by tailing the appended bytes. Pages read only the lines they render.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

use serde::Deserialize;

use crate::api::schema::{TranscriptSubagent, TranscriptSubagentStatus};

pub(super) const NO_PARENT: u32 = u32::MAX;
/// How much of a file is read at a time while it is indexed.
pub(super) const READ_BUFFER: usize = 1 << 20;

/// omp's `custom` entry naming an archive part it moved older entries to.
const SEGMENT_TYPE: &str = "session-archive-segment";
/// omp's `custom_message` for a topic the agent suggests (`topic_suggest`).
const SUGGESTION_TYPE: &str = "topic-suggestion";
/// omp's hidden `custom` entry recording a suggestion's new state; the
/// newest one per suggestion wins.
const SUGGESTION_STATE_TYPE: &str = "topic-suggestion-state";

/// Reminders and mode context omp injects for the model, not for the user.
const HIDDEN_NOTE_TYPES: &[&str] = &[
    "mid-run-todo-nudge",
    "resolve-reminder",
    "todo-error-reminder",
    "plan-mode-context",
    "plan-mode-reference",
    "vibe-mode-context",
    "tool-call-loop-redirect",
    "thinking-loop-redirect",
    "interrupted-thinking",
    "tool-roster-notice",
    "eval-prelude-notice",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    User,
    Assistant,
    ToolResult,
    /// A `todo` tool result: carries the full todo state.
    TodoResult,
    /// A `task` tool result: the subagents a call spawned.
    TaskResult,
    /// A `wait` tool result whose `details.jobs` settles at least one `task`
    /// subagent. Polling-only `wait` results stay `ToolResult` so paging never
    /// re-parses them.
    WaitResult,
    /// A shell tool result that may carry a `gitmoot review request` run id
    /// (`run: <id>`, `watch: gitmoot run watch <id>`, or `--json` `"run_id"`).
    ReviewResult,
    /// A `custom_message` shown to the user.
    Note,
    /// An `async-result` note: shown like any note, and it settles the
    /// background job (a subagent among them) it reports.
    AsyncResult,
    /// A `topic-suggestion` message: a topic the agent suggests.
    Suggestion,
    /// A `topic-suggestion-state` entry: a suggestion was accepted or
    /// dismissed. Renders nothing itself; its suggestion shows the newest one.
    SuggestionState,
    ModelChange,
    /// omp's effort (`/thinking`) selection.
    ThinkingLevelChange,
    Recap,
    Compaction,
    /// omp `/clear`: the conversation restarts after it.
    ResetBoundary,
    /// The omp process exited; nothing still pending can complete.
    SessionExit,
    /// An omp `provider_refusal` record: the provider refused the request, so
    /// the turn ends in an error without an assistant message.
    Refusal,
    Hidden,
}

impl Kind {
    /// Entries a page reads and pays for. Tool results render nothing of
    /// their own (their status is in the record) and bookkeeping is skipped.
    pub(super) fn is_rendered(self) -> bool {
        !matches!(
            self,
            Kind::ToolResult
                | Kind::TaskResult
                | Kind::WaitResult
                | Kind::ReviewResult
                | Kind::Hidden
                | Kind::ResetBoundary
                | Kind::SessionExit
                | Kind::ModelChange
                | Kind::ThinkingLevelChange
                | Kind::Recap
                | Kind::SuggestionState
        )
    }
}

#[derive(Debug)]
pub(super) struct Record {
    pub(super) offset: u64,
    pub(super) len: u32,
    pub(super) parent: u32,
    /// The second of the entry's `timestamp`, 0 without one. omp keeps ids
    /// unique within one file only: this tells entries with one id apart.
    pub(super) stamp: u32,
    pub(super) kind: Kind,
    /// A tool result that reported an error.
    pub(super) failed: bool,
    /// Fast pre-filter: line may contain a shell CI command or GitHub PR/run URL.
    pub(super) has_ci_hint: bool,
    pub(super) id: Box<str>,
}

impl Record {
    /// Whether this and `other`, an entry with the same id in another file,
    /// are one entry omp copied. Two without a time count as one.
    pub(super) fn is_copy_of(&self, other: &Record) -> bool {
        // A part's index does not look for these two kinds.
        let kind = |record: &Record| match record.kind {
            Kind::WaitResult | Kind::ReviewResult => Kind::ToolResult,
            kind => kind,
        };
        self.stamp == other.stamp && kind(self) == kind(other)
    }
}

/// Identifies a previously scanned prefix of the visible active branch.
///
/// Because every record's `parent` is fixed at scan time and `branch` is the
/// ancestor chain from `branch[0]` (after any `/clear`) up to its tip, matching
/// `(scanned_len, first_record, tip_record)` proves `branch[..scanned_len]` is
/// identical to the prefix already folded into an incremental cache.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct BranchPrefix {
    pub(super) scanned_len: usize,
    pub(super) first_record: u32,
    pub(super) tip_record: u32,
}

impl BranchPrefix {
    pub(super) fn matches(self, branch: &[u32]) -> bool {
        self.scanned_len <= branch.len()
            && (self.scanned_len == 0
                || (branch[0] == self.first_record
                    && branch[self.scanned_len - 1] == self.tip_record))
    }

    pub(super) fn of(branch: &[u32]) -> Self {
        match (branch.first(), branch.last()) {
            (Some(&first_record), Some(&tip_record)) => Self {
                scanned_len: branch.len(),
                first_record,
                tip_record,
            },
            _ => Self::default(),
        }
    }
}

/// Per-record parsed user turn metadata for `marked_user_turns`.
#[derive(Debug, Clone)]
pub(super) enum CachedUserTurn {
    Unparseable,
    Parsed { ts_ms: u64, sha256: Option<String> },
}

/// Per-record extracted CI mentions (immutable until `SessionIndex` resets).
#[derive(Debug, Clone)]
pub(super) struct RecordCiMentions {
    pub(super) ts_ms: u64,
    pub(super) seeds: Vec<super::ci_checks::MentionSeed>,
}

/// Incremental CI mentions cache stored inside `SessionIndex`.
#[derive(Debug, Default)]
pub(super) struct CiIndexCache {
    pub(super) by_record: HashMap<u32, RecordCiMentions>,
    pub(super) prefix: BranchPrefix,
    pub(super) newest_prompt: Option<usize>,
    pub(super) max_mention_ms: u64,
    pub(super) deduped: HashMap<super::ci_checks::CheckKey, super::ci_checks::Mention>,
    pub(super) latest_branch_ts: Option<u64>,
}

/// Immutable per-`ReviewResult` extracted `toolCallId`, run ids, and optional
/// background bash job id (when the shell call was backgrounded by `omp`).
#[derive(Debug, Clone)]
pub(super) struct CachedReviewResult {
    pub(super) tool_call_id: Option<String>,
    pub(super) runs: super::gitmoot_reviews::ExtractedRuns,
    pub(super) async_job_id: Option<String>,
}

/// Immutable per-`AsyncResult` extracted bash job outputs (job id + parsed runs).
#[derive(Debug, Clone)]
pub(super) struct CachedAsyncReviewOutput {
    pub(super) job_id: String,
    pub(super) runs: super::gitmoot_reviews::ExtractedRuns,
}

/// A backgrounded `gitmoot review request` bash job awaiting its `AsyncResult`.
#[derive(Debug, Clone)]
pub(super) struct PendingAsyncReview {
    pub(super) command: super::gitmoot_reviews::RequestCommand,
    pub(super) requested_ms: u64,
}

/// Immutable per-assistant extracted `gitmoot review request` bash calls.
#[derive(Debug, Clone)]
pub(super) struct CachedAssistantReviewCalls {
    pub(super) requested_ms: u64,
    /// `(tool_call_id, parsed_command)` pairs in content order.
    pub(super) calls: Vec<(String, super::gitmoot_reviews::RequestCommand)>,
}

/// Incremental gitmoot review requests cache stored inside `SessionIndex`.
#[derive(Debug, Default)]
pub(super) struct ReviewIndexCache {
    /// Immutable per-`ReviewResult` extracted tool call id, run ids, and async job id.
    pub(super) by_result: HashMap<u32, CachedReviewResult>,
    /// Immutable per-`AsyncResult` extracted bash job outputs.
    pub(super) by_async_result: HashMap<u32, Vec<CachedAsyncReviewOutput>>,
    /// Immutable per-`Assistant` extracted review-request bash calls.
    pub(super) by_assistant: HashMap<u32, CachedAssistantReviewCalls>,
    pub(super) prefix: BranchPrefix,
    pub(super) last_assistant: Option<u32>,
    /// Active-branch backgrounded `gitmoot review request` jobs keyed by omp bash `jobId`.
    pub(super) pending_async_jobs: HashMap<String, PendingAsyncReview>,
    pub(super) requests: Vec<super::gitmoot_reviews::Request>,
    pub(super) last_stamp: Option<(u32, u64)>,
}

/// Per-record extracted `async-result` task settlement entry.
#[derive(Debug, Clone)]
pub(super) struct CachedAsyncJob {
    pub(super) job_id: String,
    pub(super) status: TranscriptSubagentStatus,
    pub(super) at_ms: u64,
    pub(super) duration_ms: Option<u64>,
}

/// Incremental subagent tracking cache stored inside `SessionIndex`.
#[derive(Debug, Default)]
pub(super) struct SubagentIndexCache {
    pub(super) task_results: HashMap<u32, Vec<TranscriptSubagent>>,
    pub(super) async_results: HashMap<u32, Vec<CachedAsyncJob>>,
    pub(super) wait_results: HashMap<u32, Option<(u64, Vec<super::subagents::SettledWaitJob>)>>,
    pub(super) session_exits: HashMap<u32, Option<u64>>,
    pub(super) reset_stamps: HashMap<u32, Option<u64>>,
    pub(super) spawned_ids_scanned: usize,
    pub(super) spawned_ids: HashSet<String>,
    pub(super) prefix: BranchPrefix,
    pub(super) cached_newest_prompt: Option<usize>,
    pub(super) saw_session_exit: bool,
    pub(super) spawns: Vec<super::subagents::Spawn>,
    pub(super) by_id: HashMap<String, usize>,
}

/// Cached `history.db` recap backed by the shared SQLite change detector.
#[derive(Debug)]
pub(super) struct CachedHistoryRecap {
    pub(super) db: super::sqlite_cache::SqliteReadCache,
    pub(super) session_id: String,
    /// `None` when uncached or after a transient read error; `Some(opt)` when
    /// a query succeeded and confirmed either `Some(recap)` or `None`.
    pub(super) recap: Option<Option<super::history::HistoryRecap>>,
}

/// Shared append-only JSONL file scanner that owns file identity, rewrite
/// detection, and scanned byte offset. Used by both omp's `SessionIndex` and
/// `external::ExternalIndex`.
#[derive(Debug, Default)]
pub(super) struct AppendScanner {
    has_refreshed: bool,
    identity: Option<super::file_identity::FileIdentity>,
    last_meta_len: u64,
    last_modified: Option<SystemTime>,
    last_ctime: Option<super::file_identity::UnixTimestamp>,
    /// Set whenever a scan cannot verify clean pre/post metadata stability;
    /// forces the next `refresh()` to perform a full reset & rebuild regardless
    /// of whether the file grew in the meantime.
    needs_reset: bool,
    /// Bytes consumed; always just past a newline.
    scanned: u64,
}

pub(super) trait AppendScanTarget {
    fn last_record_intact(&self, file: &mut File) -> std::io::Result<bool>;
    fn reset(&mut self);
    fn index_line(&mut self, offset: u64, body: &[u8]);
    fn finish_scan(&mut self, before_records: usize);
    fn record_count(&self) -> usize;
}

impl AppendScanner {
    pub(super) fn refresh<T: AppendScanTarget>(
        &mut self,
        path: &Path,
        target: &mut T,
        after_scan: impl FnOnce(),
    ) -> std::io::Result<File> {
        let mut file = File::open(path)?;
        let pre_meta = file.metadata()?;
        let pre_len = pre_meta.len();
        let pre_modified = pre_meta.modified().ok();
        let pre_ctime = super::file_identity::ctime_of_metadata(&pre_meta);
        let identity = super::file_identity::FileIdentity::from_metadata_or_file(&pre_meta, &file);
        let rewritten = if self.has_refreshed {
            let identity_changed = match (self.identity, identity) {
                (Some(known), Some(curr)) => known != curr,
                (None, None) => false,
                _ => true,
            };
            let shrunk = pre_len < self.scanned || pre_len < self.last_meta_len;
            // Same-length in-place rewrite (mtime/ctime changed without the file
            // growing, or prior scan saw a concurrent modification so timestamps
            // were intentionally left unpinned) must reset all cached records
            // even if the last record's id still matches.
            let ctime_changed = pre_ctime.is_some() && self.last_ctime != pre_ctime;
            let same_len_modified = pre_len == self.last_meta_len
                && (pre_modified.is_none() || self.last_modified != pre_modified || ctime_changed);
            self.needs_reset
                || identity_changed
                || shrunk
                || same_len_modified
                || !target.last_record_intact(&mut file)?
        } else {
            false
        };
        if rewritten {
            *self = Self::default();
            target.reset();
        }
        self.has_refreshed = true;
        self.identity = identity;
        if pre_len > self.scanned {
            // Fail closed until post-scan metadata confirms the scanned prefix
            // did not race a concurrent rewrite or I/O failure.
            self.needs_reset = true;
            let before = target.record_count();
            file.seek(SeekFrom::Start(self.scanned))?;
            let reader = BufReader::with_capacity(READ_BUFFER, &mut file);
            self.scan(reader, target, u64::MAX)?;
            target.finish_scan(before);
            after_scan();
            let post_meta = file.metadata()?;
            let post_len = post_meta.len();
            let post_modified = post_meta.modified().ok();
            let post_ctime = super::file_identity::ctime_of_metadata(&post_meta);
            // Only pin pre-scan timestamps and clear `needs_reset` when the
            // post-scan stat matches the exact pre-scan stat and did not
            // overrun `pre_len`. If a concurrent rewrite or growth raced the
            // scan, keep `needs_reset = true` so the next refresh performs a
            // full rebuild even if another append arrives before then.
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

    /// Indexes the lines of `reader`, which goes on where the last scan ended.
    /// One longer than `max_line` is an error.
    fn scan<T: AppendScanTarget>(
        &mut self,
        mut reader: impl BufRead,
        target: &mut T,
        max_line: u64,
    ) -> std::io::Result<()> {
        let mut line = Vec::new();
        loop {
            line.clear();
            let read = reader
                .by_ref()
                .take(max_line)
                .read_until(b'\n', &mut line)?;
            if read == 0 || line.last() != Some(&b'\n') {
                if read as u64 == max_line {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "line too long",
                    ));
                }
                // A line still being written is picked up by the next refresh.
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
            target.index_line(offset, body);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(super) struct ScannedIndex<T> {
    path: PathBuf,
    scanner: AppendScanner,
    inner: T,
}

impl<T> ScannedIndex<T> {
    pub(super) fn with_target(path: PathBuf, inner: T) -> Self {
        Self {
            path,
            scanner: AppendScanner::default(),
            inner,
        }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl<T: AppendScanTarget> ScannedIndex<T> {
    /// Catch up with the file: tail what was appended, or rebuild from scratch
    /// when the file was replaced, truncated or rewritten under the index.
    pub(super) fn refresh(&mut self) -> std::io::Result<File> {
        self.scanner.refresh(&self.path, &mut self.inner, || {})
    }

    #[cfg(test)]
    pub(super) fn refresh_with_after_scan_hook(
        &mut self,
        after_scan: impl FnOnce(),
    ) -> std::io::Result<File> {
        self.scanner
            .refresh(&self.path, &mut self.inner, after_scan)
    }
}

impl<T> std::ops::Deref for ScannedIndex<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.inner
    }
}

impl<T> std::ops::DerefMut for ScannedIndex<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

pub(super) type SessionIndex = ScannedIndex<SessionRecords>;

#[derive(Debug)]
pub(super) struct SessionRecords {
    pub(super) generation: u64,
    pub(super) session_id: Option<String>,
    pub(super) records: Vec<Record>,
    by_id: HashMap<Box<str>, u32>,
    /// `toolCallId` → its tool result record.
    results: HashMap<Box<str>, u32>,
    /// Suggestion id → its `topic-suggestion` record.
    suggestions: HashMap<Box<str>, u32>,
    /// Suggestion id → its `topic-suggestion-state` records, in file order.
    suggestion_states: HashMap<Box<str>, Vec<u32>>,
    /// What omp moved out of this file, from its `session-archive-segment`
    /// entries, in file order.
    pub(super) segments: Vec<Segment>,
    /// Set for an archive part (see `archive`), which is only ever paged:
    /// the hints of live state are not looked for.
    is_part: bool,
    /// Parent ids an archive part does not hold itself, by record.
    pub(super) orphans: HashMap<u32, Box<str>>,
    /// An archive part's assistant records that may show a local image.
    pub(super) image_replies: Vec<u32>,
    /// Lines that were not valid JSON entries; skipped.
    pub(super) malformed: u64,
    /// Record indices of the active branch (root first), all of it.
    branch: Vec<u32>,
    /// Where the visible conversation starts in `branch` (after a `/clear`).
    branch_start: usize,
    /// Per-record parsed user turn cache for `marked_user_turns`.
    pub(super) user_turn_cache: RefCell<HashMap<u32, CachedUserTurn>>,
    /// Incremental CI mentions cache.
    pub(super) ci_cache: RefCell<CiIndexCache>,
    /// Incremental gitmoot review requests cache.
    pub(super) review_cache: RefCell<ReviewIndexCache>,
    /// Incremental subagent tracking cache.
    pub(super) subagent_cache: RefCell<SubagentIndexCache>,
    /// Cached `history.db` recap lookup.
    pub(super) history_recap_cache: RefCell<Option<CachedHistoryRecap>>,
}

/// One archiving: the part the older entries went to, and the entries kept
/// whose parent went with them, each with that original parent.
#[derive(Debug)]
pub(super) struct Segment {
    record: u32,
    pub(super) part: u32,
    pub(super) links: Vec<(Box<str>, Option<Box<str>>)>,
}

#[derive(Deserialize)]
struct SegmentLine<'a> {
    #[serde(borrow)]
    data: SegmentData<'a>,
}

#[derive(Deserialize)]
struct SegmentData<'a> {
    part: u32,
    #[serde(rename = "reparentedLinks", borrow, default)]
    links: Vec<SegmentLink<'a>>,
}

#[derive(Deserialize)]
struct SegmentLink<'a> {
    #[serde(rename = "entryId", borrow)]
    entry_id: Cow<'a, str>,
    #[serde(rename = "originalParentId", borrow, default)]
    original_parent_id: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct Head<'a> {
    #[serde(rename = "type", borrow, default)]
    kind: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    id: Option<Cow<'a, str>>,
    #[serde(rename = "parentId", borrow, default)]
    parent_id: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    timestamp: Option<Cow<'a, str>>,
    #[serde(rename = "customType", borrow, default)]
    custom_type: Option<Cow<'a, str>>,
    #[serde(default)]
    display: Option<bool>,
    #[serde(borrow, default)]
    role: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    message: Option<MessageHead<'a>>,
}

#[derive(Deserialize)]
struct MessageHead<'a> {
    #[serde(borrow, default)]
    role: Option<Cow<'a, str>>,
    #[serde(rename = "toolCallId", borrow, default)]
    tool_call_id: Option<Cow<'a, str>>,
    #[serde(rename = "toolName", borrow, default)]
    tool_name: Option<Cow<'a, str>>,
    #[serde(rename = "isError", default)]
    is_error: Option<bool>,
}

/// The suggestion id of a `topic-suggestion` (`details.id`) or
/// `topic-suggestion-state` (`data.id`) entry.
#[derive(Deserialize)]
struct SuggestionHead<'a> {
    #[serde(borrow, default)]
    details: Option<IdHead<'a>>,
    #[serde(borrow, default)]
    data: Option<IdHead<'a>>,
}

#[derive(Deserialize)]
struct IdHead<'a> {
    #[serde(borrow, default)]
    id: Option<Cow<'a, str>>,
}

fn suggestion_id(body: &[u8]) -> Option<Box<str>> {
    let head = serde_json::from_slice::<SuggestionHead>(body).ok()?;
    let id = head.details.or(head.data)?.id?;
    (!id.is_empty()).then(|| id.as_ref().into())
}

/// True when a `wait` tool result's `details.jobs` reports at least one
/// settled (`status` other than `pending`/`running`) `task` subagent with a
/// valid target id. Shares the streaming decoder with `subagents`.
fn wait_settles_task(body: &[u8]) -> bool {
    super::subagents::has_terminal_wait_job(body)
}

impl SessionIndex {
    pub(super) fn new(path: &Path) -> Self {
        ScannedIndex::with_target(path.to_path_buf(), SessionRecords::new(false))
    }

    /// The index of one archive part of `session`, a file that is complete.
    /// A line longer than `max_line` is an error.
    pub(super) fn of_part(
        session: &Path,
        reader: impl BufRead,
        max_line: u64,
    ) -> std::io::Result<Self> {
        let mut index = ScannedIndex::with_target(session.to_path_buf(), SessionRecords::new(true));
        index.scanner.scan(reader, &mut index.inner, max_line)?;
        index.inner.records.shrink_to_fit();
        Ok(index)
    }
}

impl SessionRecords {
    fn new(is_part: bool) -> Self {
        Self {
            generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            session_id: None,
            records: Vec::new(),
            by_id: HashMap::new(),
            results: HashMap::new(),
            suggestions: HashMap::new(),
            suggestion_states: HashMap::new(),
            segments: Vec::new(),
            is_part,
            orphans: HashMap::new(),
            image_replies: Vec::new(),
            malformed: 0,
            branch: Vec::new(),
            branch_start: 0,
            user_turn_cache: RefCell::new(HashMap::new()),
            ci_cache: RefCell::new(CiIndexCache::default()),
            review_cache: RefCell::new(ReviewIndexCache::default()),
            subagent_cache: RefCell::new(SubagentIndexCache::default()),
            history_recap_cache: RefCell::new(None),
        }
    }

    /// The newest record of entry `id`.
    pub(super) fn find(&self, id: &str) -> Option<u32> {
        self.by_id.get(id).copied()
    }

    /// Whether `record` can be the entry that had its id in the session file
    /// right after `part` was archived. An entry gets the id of another only
    /// once that one went to a later part, so after the next archiving.
    pub(super) fn kept_at(&self, part: u32, record: &Record) -> bool {
        self.segments
            .iter()
            .filter(|segment| segment.part > part)
            .min_by_key(|segment| segment.part)
            .map(|next| self.record(next.record).stamp)
            .is_none_or(|next| next == 0 || record.stamp <= next)
    }

    /// The record of the entry that had `id` when `part` was archived, if it
    /// is still in this file.
    pub(super) fn find_kept(&self, part: u32, id: &str) -> Option<u32> {
        self.find(id)
            .filter(|&record| self.kept_at(part, self.record(record)))
    }

    /// The records in this file whose parent was archived, with its part.
    pub(super) fn reparented(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.segments.iter().flat_map(move |segment| {
            let part = segment.part;
            segment
                .links
                .iter()
                .filter_map(move |(id, _)| Some((self.find_kept(part, id)?, part)))
        })
    }

    /// Whether `record` is one of the [`Segment`] entries.
    pub(super) fn is_segment(&self, record: u32) -> bool {
        self.segments.iter().any(|segment| segment.record == record)
    }

    /// The visible active branch: record indices in file order.
    pub(super) fn branch(&self) -> &[u32] {
        &self.branch[self.branch_start..]
    }

    /// The newest `/clear` on the active branch, when there is one.
    pub(super) fn reset(&self) -> Option<u32> {
        self.branch_start
            .checked_sub(1)
            .and_then(|position| self.branch.get(position).copied())
    }

    /// Model selection survives `/clear`, but not a switch to a different branch.
    pub(super) fn model_records(&self) -> impl Iterator<Item = u32> + '_ {
        self.branch.iter().rev().copied().filter(|&record| {
            matches!(
                self.record(record).kind,
                Kind::ModelChange | Kind::Assistant
            )
        })
    }

    /// The newest effort selection, by the same rules as the model.
    pub(super) fn thinking_record(&self) -> Option<u32> {
        self.branch
            .iter()
            .rev()
            .copied()
            .find(|&record| self.record(record).kind == Kind::ThinkingLevelChange)
    }

    pub(super) fn record(&self, index: u32) -> &Record {
        &self.records[index as usize]
    }

    pub(super) fn result_for(&self, tool_call_id: &str) -> Option<u32> {
        self.results.get(tool_call_id).copied()
    }

    /// The `topic-suggestion` record of suggestion `id`.
    pub(super) fn suggestion(&self, id: &str) -> Option<u32> {
        self.suggestions.get(id).copied()
    }

    /// The `topic-suggestion-state` records of suggestion `id`, oldest first.
    pub(super) fn suggestion_states(&self, id: &str) -> &[u32] {
        self.suggestion_states.get(id).map_or(&[], Vec::as_slice)
    }
}

impl AppendScanTarget for SessionRecords {
    /// Whether the newest indexed line still holds the entry indexed there.
    fn last_record_intact(&self, file: &mut File) -> std::io::Result<bool> {
        let Some(last) = self.records.last() else {
            return Ok(true);
        };
        // Entries start `{"type":…,"id":"…"`; a short prefix settles it
        // without reading a multi-megabyte tool result. The line end before it
        // tells an entry that a rewrite moved by a few bytes.
        let before = last.offset.min(1);
        let prefix_len = u64::from(last.len).min(256) + before;
        let mut prefix = vec![0; prefix_len as usize];
        file.seek(SeekFrom::Start(last.offset - before))?;
        if file.read_exact(&mut prefix).is_err() || (before == 1 && prefix[0] != b'\n') {
            return Ok(false);
        }
        let needle = format!("\"id\":\"{}\"", last.id);
        if contains(&prefix, needle.as_bytes()) {
            return Ok(true);
        }
        let line = read_line(file, last)?;
        Ok(serde_json::from_slice::<Head>(&line)
            .ok()
            .and_then(|head| head.id.map(|id| *id == *last.id))
            .unwrap_or(false))
    }

    fn reset(&mut self) {
        *self = Self::new(self.is_part);
    }

    fn index_line(&mut self, offset: u64, body: &[u8]) {
        let Ok(head) = serde_json::from_slice::<Head>(body) else {
            self.malformed += 1;
            return;
        };
        let kind_name = head.kind.as_deref().unwrap_or_default();
        if kind_name == "session" {
            self.session_id = head.id.map(Cow::into_owned);
            return;
        }
        let Some(id) = head.id.filter(|id| !id.is_empty()) else {
            // The title slot and other header lines carry no entry id.
            if kind_name != "title" {
                self.malformed += 1;
            }
            return;
        };
        let Ok(len) = u32::try_from(body.len()) else {
            self.malformed += 1;
            return;
        };
        let index = self.records.len() as u32;
        let kind = match kind_name {
            "message" => {
                let message = head.message.as_ref();
                match message.and_then(|message| message.role.as_deref()) {
                    Some("user") => Kind::User,
                    Some("assistant") => Kind::Assistant,
                    Some("toolResult") => {
                        if let Some(call_id) = message.and_then(|m| m.tool_call_id.as_deref()) {
                            self.results.insert(call_id.into(), index);
                        }
                        match message.and_then(|m| m.tool_name.as_deref()) {
                            Some("todo") => Kind::TodoResult,
                            Some("task") => Kind::TaskResult,
                            _ if self.is_part => Kind::ToolResult,
                            Some("wait") if wait_settles_task(body) => Kind::WaitResult,
                            Some(tool)
                                if super::ci_checks::is_shell_tool(tool)
                                    && (has_review_result_hint(body)
                                        || has_async_shell_launch_hint(body)) =>
                            {
                                Kind::ReviewResult
                            }
                            _ => Kind::ToolResult,
                        }
                    }
                    _ => Kind::Hidden,
                }
            }
            "custom_message" => {
                let custom = head.custom_type.as_deref().unwrap_or_default();
                if head.display == Some(false) || HIDDEN_NOTE_TYPES.contains(&custom) {
                    Kind::Hidden
                } else if custom == "async-result" {
                    Kind::AsyncResult
                } else if custom == SUGGESTION_TYPE {
                    match suggestion_id(body) {
                        Some(suggestion) => {
                            self.suggestions.insert(suggestion, index);
                            Kind::Suggestion
                        }
                        None => Kind::Note,
                    }
                } else {
                    Kind::Note
                }
            }
            "compaction" => Kind::Compaction,
            "reset_boundary" => Kind::ResetBoundary,
            // `temporary` is a switch for this session only, as `/model` makes.
            "model_change"
                if matches!(head.role.as_deref(), None | Some("default" | "temporary")) =>
            {
                Kind::ModelChange
            }
            "thinking_level_change" => Kind::ThinkingLevelChange,
            "custom" if head.custom_type.as_deref() == Some("session_exit") => Kind::SessionExit,
            "custom" if head.custom_type.as_deref() == Some("completion-recap") => Kind::Recap,
            "custom" if head.custom_type.as_deref() == Some("provider_refusal") => Kind::Refusal,
            "custom" if head.custom_type.as_deref() == Some(SUGGESTION_STATE_TYPE) => {
                match suggestion_id(body) {
                    Some(suggestion) => {
                        self.suggestion_states
                            .entry(suggestion)
                            .or_default()
                            .push(index);
                        Kind::SuggestionState
                    }
                    None => Kind::Hidden,
                }
            }
            "custom" if head.custom_type.as_deref() == Some(SEGMENT_TYPE) => {
                if let Ok(line) = serde_json::from_slice::<SegmentLine>(body) {
                    let own = |id: Cow<'_, str>| Box::<str>::from(id.as_ref());
                    self.segments.push(Segment {
                        record: index,
                        part: line.data.part,
                        links: line
                            .data
                            .links
                            .into_iter()
                            .map(|link| (own(link.entry_id), link.original_parent_id.map(own)))
                            .collect(),
                    });
                }
                Kind::Hidden
            }
            _ => Kind::Hidden,
        };
        if self.is_part
            && kind == Kind::Assistant
            && super::inline_images::line_may_contain_image(body)
        {
            self.image_replies.push(index);
        }
        let failed = matches!(
            kind,
            Kind::ToolResult | Kind::TaskResult | Kind::WaitResult | Kind::ReviewResult
        ) && head
            .message
            .as_ref()
            .and_then(|message| message.is_error)
            .unwrap_or(false);
        let is_shell_result = kind_name == "message"
            && head.message.as_ref().is_some_and(|message| {
                message.role.as_deref() == Some("toolResult")
                    && message
                        .tool_name
                        .as_deref()
                        .is_some_and(super::ci_checks::is_shell_tool)
            });
        let has_ci_hint = match kind {
            _ if self.is_part => false,
            Kind::Assistant => {
                contains(body, b"\"toolCall\"")
                    && (contains(body, b"gh ")
                        || contains(body, b"gitmoot ")
                        || contains(body, b"github.com/")
                        || contains(body, b"github.com\\/"))
            }
            Kind::ToolResult | Kind::ReviewResult if is_shell_result => {
                contains(body, b"github.com/")
                    || contains(body, b"github.com\\/")
                    || memchr::memmem::find(body, b"Reopened pull request ").is_some()
                    || memchr::memmem::find(body, b" is marked as \\\"ready for review").is_some()
            }
            _ => false,
        };
        let parent = head
            .parent_id
            .as_deref()
            .and_then(|parent| self.by_id.get(parent).copied())
            .unwrap_or(NO_PARENT);
        if self.is_part && parent == NO_PARENT {
            if let Some(parent) = head.parent_id.as_deref() {
                self.orphans.insert(index, parent.into());
            }
        }
        let stamp = head
            .timestamp
            .as_deref()
            .and_then(super::normalize::parse_iso8601_ms)
            .map_or(0, |ms| (ms / 1000) as u32);
        let id: Box<str> = id.as_ref().into();
        self.by_id.insert(id.clone(), index);
        self.records.push(Record {
            offset,
            len,
            parent,
            stamp,
            kind,
            failed,
            has_ci_hint,
            id,
        });
    }

    fn finish_scan(&mut self, before_records: usize) {
        self.extend_branch(before_records);
    }

    fn record_count(&self) -> usize {
        self.records.len()
    }
}

impl SessionRecords {
    /// The active branch is the parent chain of the newest entry. Appends
    /// usually continue it; a rewind or `/tree` jump starts a new chain.
    fn extend_branch(&mut self, first_new: usize) {
        let Some(leaf) = self.records.len().checked_sub(1) else {
            return;
        };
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
        let before = self.branch.len();
        self.branch.extend(tail);
        if let Some(reset) = self.branch[before..]
            .iter()
            .rposition(|&rec| self.records[rec as usize].kind == Kind::ResetBoundary)
        {
            self.branch_start = before + reset + 1;
        }
    }

    fn rebuild_branch(&mut self, leaf: u32) {
        self.branch.clear();
        let mut cursor = leaf;
        // Parents always precede children, so the walk strictly descends and
        // cannot loop.
        while cursor != NO_PARENT {
            self.branch.push(cursor);
            let parent = self.records[cursor as usize].parent;
            if parent != NO_PARENT && parent >= cursor {
                break;
            }
            cursor = parent;
        }
        self.branch.reverse();
        self.branch_start = self
            .branch
            .iter()
            .rposition(|&rec| self.records[rec as usize].kind == Kind::ResetBoundary)
            .map_or(0, |reset| reset + 1);
    }
}

pub(super) fn read_line(file: &mut File, record: &Record) -> std::io::Result<Vec<u8>> {
    let mut line = vec![0; record.len as usize];
    file.seek(SeekFrom::Start(record.offset))?;
    file.read_exact(&mut line)?;
    Ok(line)
}

fn has_review_result_hint(body: &[u8]) -> bool {
    contains(body, b"run:")
        || (contains(body, b"gitmoot") && contains(body, b"watch"))
        || contains(body, b"run_id")
        || contains(body, b"watch_command")
        || ((body.contains(&0x1b) || contains(body, b"\\u"))
            && contains_ansi_stripped_review_marker(body))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes one byte from raw JSONL bytes, resolving JSON escapes (`\uHHHH`,
/// `\\`, `\"`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`) without allocating.
/// Returns `(decoded_byte, next_index, is_raw_quote)` where `is_raw_quote`
/// is true only for an unescaped `"` JSON string delimiter.
fn next_decoded_byte(body: &[u8], i: usize) -> Option<(u8, usize, bool)> {
    let b = *body.get(i)?;
    if b == b'\\' && i + 1 < body.len() {
        match body[i + 1] {
            b'\\' => return Some((b'\\', i + 2, false)),
            b'"' => return Some((b'"', i + 2, false)),
            b'/' => return Some((b'/', i + 2, false)),
            b'b' => return Some((0x08, i + 2, false)),
            b'f' => return Some((0x0c, i + 2, false)),
            b'n' => return Some((b'\n', i + 2, false)),
            b'r' => return Some((b'\r', i + 2, false)),
            b't' => return Some((b'\t', i + 2, false)),
            b'u' if i + 6 <= body.len() => {
                if let (Some(h0), Some(h1), Some(h2), Some(h3)) = (
                    hex_nibble(body[i + 2]),
                    hex_nibble(body[i + 3]),
                    hex_nibble(body[i + 4]),
                    hex_nibble(body[i + 5]),
                ) {
                    let code = (u16::from(h0) << 12)
                        | (u16::from(h1) << 8)
                        | (u16::from(h2) << 4)
                        | u16::from(h3);
                    let byte = if code <= 0x7f { code as u8 } else { 0x80 };
                    return Some((byte, i + 6, false));
                }
            }
            _ => {}
        }
    }
    Some((b, i + 1, b == b'"'))
}

/// Streaming zero-allocation JSON-unescaping + ANSI-stripping prefilter over
/// raw JSONL bytes. Guarantees any ANSI-styled or JSON-unicode-escaped `run: `,
/// `watch: `, `next: `, `run_id`, or `watch_command` marker accepted by
/// `gitmoot_reviews::extract_requested_runs` (even when styled one character
/// at a time or encoded with `\u003a` / `\u0020` / `\u0072`) is indexed as
/// `Kind::ReviewResult`, without forcing unrelated colored bash output through
/// JSON decoding.
fn contains_ansi_stripped_review_marker(body: &[u8]) -> bool {
    let mut win = [0u8; 13];
    let mut win_len = 0usize;
    let mut i = 0usize;
    while let Some((b, next_i, _)) = next_decoded_byte(body, i) {
        if b == 0x1b {
            let Some((esc_kind, after_kind, _)) = next_decoded_byte(body, next_i) else {
                break;
            };
            match esc_kind {
                b'[' => {
                    i = after_kind;
                    while let Some((c, ni, is_raw_quote)) = next_decoded_byte(body, i) {
                        if is_raw_quote {
                            break;
                        }
                        i = ni;
                        if (0x40..=0x7e).contains(&c) {
                            break;
                        }
                    }
                }
                b']' => {
                    i = after_kind;
                    while let Some((c, ni, is_raw_quote)) = next_decoded_byte(body, i) {
                        if is_raw_quote {
                            break;
                        }
                        if c == 0x07 || c == b'\n' {
                            i = ni;
                            break;
                        }
                        if c == 0x1b {
                            if let Some((st, after_st, _)) = next_decoded_byte(body, ni) {
                                if st == b'\\' {
                                    i = after_st;
                                    break;
                                }
                            }
                        }
                        i = ni;
                    }
                }
                _ => {
                    i = after_kind;
                    while i < body.len() && (body[i] & 0xc0) == 0x80 {
                        i += 1;
                    }
                }
            }
            continue;
        }
        i = next_i;
        if win_len < win.len() {
            win[win_len] = b;
            win_len += 1;
        } else {
            win.copy_within(1.., 0);
            win[win.len() - 1] = b;
        }
        if (win_len >= 5 && &win[win_len - 5..win_len] == b"run: ")
            || (win_len >= 6 && &win[win_len - 6..win_len] == b"next: ")
            || (win_len >= 7 && &win[win_len - 7..win_len] == b"watch: ")
            || (win_len >= 6 && &win[win_len - 6..win_len] == b"run_id")
            || (win_len >= 13 && &win[win_len - 13..win_len] == b"watch_command")
        {
            return true;
        }
    }
    false
}

fn has_async_shell_launch_hint(body: &[u8]) -> bool {
    contains(body, b"\"jobId\"") || contains(body, b"[backgrounded as ")
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::has_review_result_hint;

    #[test]
    fn ansi_prefilter_admits_per_char_colored_markers_and_skips_unrelated_ansi_output() {
        let per_char_run = br#"{"text":"\u001b[32mr\u001b[0m\u001b[32mu\u001b[0m\u001b[32mn\u001b[0m\u001b[32m:\u001b[0m local-review-1"}"#;
        assert!(has_review_result_hint(per_char_run));

        let osc_wrapped_run = br#"{"text":"\u001b]8;;https://example.test\u0007run:\u001b]8;;\u0007 local-review-2"}"#;
        assert!(has_review_result_hint(osc_wrapped_run));

        let osc_st_wrapped_watch = br#"{"text":"\u001b]8;;https://example.test\u001b\\watch:\u001b]8;;\u001b\\ gitmoot run watch local-review-3"}"#;
        assert!(has_review_result_hint(osc_st_wrapped_watch));

        let ordinary_cargo = br#"{"text":"\u001b[32m   Compiling\u001b[0m herdr v0.9.5\n\u001b[32m    Finished\u001b[0m dev target(s)"}"#;
        assert!(!has_review_result_hint(ordinary_cargo));
    }

    #[test]
    fn ansi_prefilter_admits_json_unicode_escaped_markers() {
        let escaped_colon_ansi = br#"{"text":"\u001b[31mrun\u003a\u001b[0m fresh-escape"}"#;
        assert!(has_review_result_hint(escaped_colon_ansi));

        let escaped_colon_plain = br#"{"text":"run\u003a\u0020local-review-escaped-colon"}"#;
        assert!(has_review_result_hint(escaped_colon_plain));

        let escaped_watch_ansi =
            br#"{"text":"\u001b[36mwatch\u003a\u001b[0m gitmoot run watch local-review-escaped-watch"}"#;
        assert!(has_review_result_hint(escaped_watch_ansi));

        let escaped_run_id = br#"{"text":"{\"run\u005fid\":\"local-review-escaped-json\"}"}"#;
        assert!(has_review_result_hint(escaped_run_id));

        let ordinary_unicode = br#"{"text":"\u001b[32m   Compiling\u001b[0m herdr \u2500 ok"}"#;
        assert!(!has_review_result_hint(ordinary_unicode));
    }
}
