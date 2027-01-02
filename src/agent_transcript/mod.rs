//! `agent.transcript`: an omp agent's conversation, read from the session
//! JSONL omp appends as it runs, normalised into chat entries and paged by
//! turns from the newest end.
//!
//! The file is a tree (`id`/`parentId`); only the active branch, the parent
//! chain of the newest entry, is shown. A per-file index (see `index`) keeps
//! one small record per entry so a page reads only the lines it renders. What
//! omp moved out of the file continues it at its top (see `archive`).

pub(crate) mod agent_files;
pub(crate) mod agy;
mod archive;
pub(crate) mod ask_form;
pub(crate) mod background_work;
mod ci_checks;
pub(crate) mod external;
mod file_identity;
mod gitmoot_reviews;
#[cfg(test)]
pub(crate) use gitmoot_reviews::message_pane_for_test as gitmoot_message_pane_for_test;
pub(crate) use gitmoot_reviews::{
    remember_message_panes as remember_gitmoot_message_panes, show_message as show_gitmoot_message,
    Cli as GitmootCli, RunEnv, GITMOOT_ORG_ROLE_ENV_VAR,
};
mod history;
mod index;
pub(crate) mod inline_images;
mod normalize;
pub(crate) mod omp_path;
mod origin;
mod origin_updates;
mod seekable_zst;
mod sqlite_cache;
mod subagents;
#[cfg(test)]
pub(crate) mod tests;
pub(crate) mod topics;
pub(crate) mod web_images;

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

use base64::Engine as _;

use crate::api::schema::{AskFormAnswer, PendingAsk};
use crate::api::schema::{
    TopicSuggestionState, TranscriptCiCheck, TranscriptCompacting, TranscriptEntry,
    TranscriptModel, TranscriptOriginUpdate, TranscriptPlanItem, TranscriptRecap,
    TranscriptRelayDirection, TranscriptReview, TranscriptStepStatus, TranscriptSubagent,
    TranscriptTurnStatus, TranscriptWorking,
};
use archive::{Archive, ARCHIVED};
use index::{read_line, Kind, Record, SessionIndex};
use inline_images::ReplyImage;
use normalize::{
    AssistantLine, CompactionLine, NoteLine, RefusalLine, ResultLine, StampLine, SuggestionLine,
    SuggestionStateLine, UserLine, SUMMARY_TEXT,
};
pub(crate) use origin::{
    BrokeredPrompt, BrokeredPromptLog, ForgottenText, PromptOutcome, TooManyPendingPrompts,
};
#[cfg(test)]
pub(crate) use origin::{BROKERED_PROMPT_LIMIT, PENDING_PROMPT_LIMIT};
use origin_updates::{HeldOrigins, HeldUsers, OwedUpdates};

/// A user turn a remembered prompt produced: its branch position, its id and
/// who sent the prompt.
type MarkedTurn = (usize, String, crate::terminal::TurnOrigin);

#[cfg(test)]
thread_local! {
    /// Records rendered on this thread, so tests can see sizing render each
    /// record once.
    pub(crate) static RECORD_RENDERS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Record disk reads on this thread, so tests can verify warm polls do not
    /// re-read old JSONL records.
    pub(crate) static RECORD_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) const DEFAULT_TURNS: u32 = 20;
pub(crate) const MAX_TURNS: u32 = 50;
/// Rendered entries one page reads at most. A turn longer than this (hours of
/// autonomous work) is split, so a page never parses a whole giant session.
const PAGE_RECORD_BUDGET: usize = 1500;
/// Origin updates one `after` reply carries at most (see [`origin_updates`]);
/// the cursor keeps the rest owed for the next poll. Brokered prompts mark at
/// most 400 turns, so every changed mark fits under the count, and history of
/// unknown origin takes the room left. A [`ReplyLimit`] can admit fewer.
pub(crate) const ORIGIN_UPDATE_LIMIT: usize = 1024;
/// Session indexes kept warm; each is a few MB for a very long session.
const CACHED_SESSIONS: usize = 64;

#[derive(Debug, Clone, Default)]
pub(crate) struct PageRequest {
    pub(crate) before: Option<String>,
    pub(crate) after: Option<String>,
    pub(crate) limit: Option<u32>,
    /// Byte budget for a newest or `before` page's entries (their JSON).
    /// Ignored for `after` pages.
    pub(crate) max_bytes: Option<u32>,
    /// Page this subagent's own session file instead of the agent's.
    pub(crate) subagent: Option<String>,
    /// Page this topic's own session file instead of the agent's; with
    /// `subagent`, that topic's subagent.
    pub(crate) topic: Option<String>,
    /// Page this gitmoot review run's conversation (exported by gitmoot)
    /// instead of the agent's; the run must be one the agent (or `topic`)
    /// requested.
    pub(crate) review: Option<String>,
    /// The pane's remembered brokered prompts, oldest first; their user turns
    /// are marked with their origin (`mine` or `other`). Ignored for subagent
    /// and topic pages.
    pub(crate) brokered_prompts: Vec<BrokeredPrompt>,
    /// With `after`: the `before` cursor of the oldest page the client holds,
    /// or `""` when it holds the session from its start. Origin updates and
    /// changed topic suggestions cover the entries from there instead of from
    /// the cursor's floor.
    pub(crate) held_from: Option<String>,
    /// Show the handovers between the agent's Inbox and its topics as
    /// `relay` entries; without it they stay `user`/`note` entries.
    pub(crate) relay_entries: bool,
    /// The reply the page goes out in: an `after` page then admits only the
    /// origin updates that fit after its entries. `None` admits every owed
    /// one, up to [`ORIGIN_UPDATE_LIMIT`].
    pub(crate) reply: Option<ReplyLimit>,
    /// A guest reads the page: only `other` origins are theirs (see
    /// [`PageRequest::visible`]).
    pub(crate) guest: bool,
    /// Active compaction state reported by the agent hook for root pages.
    pub(crate) compacting: Option<TranscriptCompacting>,
    /// Internal-only: skip CI check evaluation (e.g. background prompt-log
    /// lookups that only read user prompts and never show CI checks).
    pub(crate) skip_ci_checks: bool,
}

impl PageRequest {
    /// [`origin::fingerprint`] of `prompts` as this page's client sees them.
    /// A guest's covers only the `other` prompts, so nothing in its cursor
    /// follows the owner's `mine` ones. A `mine` prompt can move which turn
    /// a same-text `other` prompt sent within seconds of it matches; a
    /// guest's page then catches up with the next user turn.
    fn fingerprint(&self, prompts: &[BrokeredPrompt]) -> u64 {
        origin::fingerprint(
            prompts.iter().filter(|prompt| {
                !self.guest || prompt.origin == crate::terminal::TurnOrigin::Other
            }),
        )
    }

    /// `marks` as this page's client sees them: a guest only the `other`
    /// ones. Its entries, origin updates and the origins its cursor holds
    /// all come from these, so a guest's cursor never encodes `mine`.
    fn visible(&self, mut marks: Vec<MarkedTurn>) -> Vec<MarkedTurn> {
        if self.guest {
            marks.retain(|&(_, _, origin)| origin == crate::terminal::TurnOrigin::Other);
        }
        marks
    }
}

/// The reply a page goes out in. A transport caps a reply's size (a
/// federation proxy reads at most `FEDERATION_MAX_RESPONSE_BYTES`); an
/// `after` page keeps its entries and admits the origin updates the rest of
/// the room takes (see [`origin_updates`]).
#[derive(Clone)]
pub(crate) struct ReplyLimit {
    /// The most bytes the serialized reply, its newline included, may take.
    pub(crate) max_bytes: usize,
    /// The bytes the serialized reply carrying a page takes, its newline
    /// included.
    pub(crate) measure: Arc<dyn Fn(&Page) -> usize + Send + Sync>,
}

impl std::fmt::Debug for ReplyLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplyLimit")
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

/// One transcript page.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Page {
    pub(crate) session_id: String,
    pub(crate) entries: Vec<TranscriptEntry>,
    pub(crate) before: Option<String>,
    pub(crate) after: String,
    pub(crate) pending_ask: Option<PendingAsk>,
    pub(crate) working: Option<TranscriptWorking>,
    pub(crate) compacting: Option<TranscriptCompacting>,
    pub(crate) model: Option<TranscriptModel>,
    pub(crate) plan: Option<Vec<TranscriptPlanItem>>,
    pub(crate) recap: Option<TranscriptRecap>,
    pub(crate) subagents: Option<Vec<TranscriptSubagent>>,
    /// The gitmoot reviews the agent requested (see [`gitmoot_reviews`]);
    /// `None` when there are none, and on subagent and review pages.
    pub(crate) reviews: Option<Vec<TranscriptReview>>,
    /// Owner-only CI / check summaries for PRs and workflow runs referenced in
    /// the agent's shell tool calls (see [`ci_checks`]); empty on guest,
    /// subagent, and review pages.
    pub(crate) ci_checks: Vec<TranscriptCiCheck>,
    /// On an `after` page, the ids of the entries re-sent from before the
    /// cursor, in page order; `None` on newest and `before` pages.
    pub(crate) resent: Option<Vec<String>>,
    /// On an `after` page, the origins now of the entries the cursor's
    /// client holds whose origin changed (see [`origin_updates`]).
    pub(crate) origin_updates: Vec<TranscriptOriginUpdate>,
    /// The page shows Inbox↔topic handovers as `relay` entries.
    pub(crate) relay_entries: bool,
    /// The agent's background work, tallied before the lists above were
    /// capped; empty on pages that list none of it.
    pub(crate) background_work: background_work::BackgroundCount,
}

/// Fixed public error message for [`TranscriptError::SessionNotFound`],
/// shared with the guest gate so it is never duplicated across modules.
pub(crate) const SESSION_NOT_FOUND_MESSAGE: &str = "the agent's session file could not be found";

#[derive(Debug)]
pub(crate) enum TranscriptError {
    /// The session file is unreadable, or missing along with its directory.
    Unavailable(std::io::Error),
    /// The reported session file is missing and could not be located in a
    /// sibling folder of the same sessions root.
    SessionNotFound,
    /// The cursor no longer names this file's active branch.
    CursorExpired,
    InvalidRequest(&'static str),
    /// No subagent of this session has that id.
    SubagentNotFound,
    /// The session records no topic with that id.
    TopicNotFound,
    /// The session requested no gitmoot review with that run id.
    ReviewNotFound,
    /// gitmoot is not installed, or the review's conversation could not be
    /// exported. Guests read the reason, so it is fixed text.
    ReviewUnavailable(&'static str),
}

impl TranscriptError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Unavailable(_) | Self::SessionNotFound => "transcript_unavailable",
            Self::CursorExpired => "cursor_expired",
            Self::InvalidRequest(_) => "invalid_request",
            Self::SubagentNotFound => "subagent_not_found",
            Self::TopicNotFound => "topic_not_found",
            Self::ReviewNotFound => "review_not_found",
            Self::ReviewUnavailable(_) => "review_unavailable",
        }
    }

    pub(crate) fn message(&self) -> String {
        match self {
            Self::Unavailable(error) => format!("the agent's session file is unreadable: {error}"),
            Self::SessionNotFound => SESSION_NOT_FOUND_MESSAGE.into(),
            Self::CursorExpired => {
                "the transcript changed under this cursor; reload the newest page".into()
            }
            Self::InvalidRequest(message) => (*message).into(),
            Self::SubagentNotFound => "no subagent of this agent has that id".into(),
            Self::TopicNotFound => "no topic of this agent has that id".into(),
            Self::ReviewNotFound => "this agent requested no gitmoot review with that id".into(),
            Self::ReviewUnavailable(reason) => {
                format!("the gitmoot review's conversation is unavailable: {reason}")
            }
        }
    }
}

impl From<std::io::Error> for TranscriptError {
    fn from(error: std::io::Error) -> Self {
        Self::Unavailable(error)
    }
}

struct CacheSlot {
    path: PathBuf,
    index: Arc<Mutex<SessionIndex>>,
}

static CACHE: LazyLock<Mutex<Vec<CacheSlot>>> = LazyLock::new(|| Mutex::new(Vec::new()));

/// The warm index for `path`, most recently used last.
///
/// Keyed by `PathBuf` outside the per-session mutex so looking up or paging
/// session B never blocks behind an active scan or read on session A.
fn cached_index(path: &Path) -> Arc<Mutex<SessionIndex>> {
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let slot = match cache.iter().position(|slot| slot.path == path) {
        Some(position) => cache.remove(position),
        None => CacheSlot {
            path: path.to_path_buf(),
            index: Arc::new(Mutex::new(SessionIndex::new(path))),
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
    path: &Path,
    read: impl FnOnce(&View<'_>) -> Result<T, TranscriptError>,
) -> Result<T, TranscriptError> {
    with_index_relaying(path, &Relays::None, read)
}

/// Entries of a `before` page, and the cursor of the page above it.
type BeforeWindow = (Vec<TranscriptEntry>, Option<String>);

/// What a read of a conversation came to.
enum Reach<T> {
    Done(T),
    /// It goes on in this archive part, which is not indexed yet.
    Part(u32),
}

/// [`with_index_relaying`] for a read that may reach what omp archived out of
/// `path`: `read` runs again with each part it asks for. Parts are indexed
/// without holding `path`'s own index, so its live readers never wait.
fn with_history<T>(
    path: &Path,
    relays: &Relays,
    read: impl Fn(&View<'_>, Option<&Archive>) -> Result<Reach<T>, TranscriptError>,
) -> Result<T, TranscriptError> {
    let first = match with_index_relaying(path, relays, |view| read(view, None))? {
        Reach::Done(done) => return Ok(done),
        Reach::Part(part) => part,
    };
    archive::with_archive(path, |archive| {
        let mut part = first;
        loop {
            archive.load(part);
            match with_index_relaying(path, relays, |view| read(view, Some(archive)))? {
                Reach::Done(done) => return Ok(done),
                Reach::Part(next) => part = next,
            }
        }
    })
}

/// [`with_index`] for a page that shows the handovers `relays` recognises.
fn with_index_relaying<T>(
    path: &Path,
    relays: &Relays,
    read: impl FnOnce(&View<'_>) -> Result<T, TranscriptError>,
) -> Result<T, TranscriptError> {
    let index = cached_index(path);
    let mut index = index
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let file = match index.refresh() {
        Ok(file) => file,
        Err(error) => {
            // Forget a file that vanished so a later one at the path starts clean.
            *index = SessionIndex::new(path);
            return Err(error.into());
        }
    };
    let view = View {
        index: &index,
        branch: index.branch(),
        file: Mutex::new(file),
        relays,
        older: None,
        archived_from: OnceCell::new(),
    };
    read(&view)
}

#[cfg(test)]
fn with_fresh_index<T>(
    path: &Path,
    read: impl FnOnce(&View<'_>) -> Result<T, TranscriptError>,
) -> Result<T, TranscriptError> {
    let mut index = SessionIndex::new(path);
    let file = index.refresh()?;
    let view = View {
        index: &index,
        branch: index.branch(),
        file: Mutex::new(file),
        relays: &Relays::None,
        older: None,
        archived_from: OnceCell::new(),
    };
    read(&view)
}

/// The handovers between an agent's Inbox and its topics a page shows as
/// `relay` entries, with the titles of the session's topics by id.
#[derive(Default)]
enum Relays {
    #[default]
    None,
    /// A topic's page: what the Inbox or another topic handed it.
    IntoTopic(HashMap<String, String>),
    /// The Inbox's page: what its topics sent it.
    IntoInbox(HashMap<String, String>),
}

/// The titles of the topics `session` records, by id (the id when untitled);
/// `None` when its topics cannot be read, so handovers cannot be told apart.
fn topic_titles(session: &Path) -> Option<HashMap<String, String>> {
    match topics::topic_sessions(session) {
        Ok(sessions) => Some(
            sessions
                .into_iter()
                .map(|topic| {
                    let title = topic.title.unwrap_or_else(|| topic.topic_id.clone());
                    (topic.topic_id, title)
                })
                .collect(),
        ),
        Err(error) => {
            tracing::debug!(error = %error, "agent transcript: topics unreadable, no relay entries");
            None
        }
    }
}

/// One page of `path`'s conversation, as the owner sees it, or of its topic
/// `request.topic`'s, or of the subagent `request.subagent` or the gitmoot
/// review `request.review` of either.
pub(crate) fn read_page(path: &Path, request: &PageRequest) -> Result<Page, TranscriptError> {
    let page = read_page_uncounted(path, request)?;
    background_work::record_page(path, request, &page);
    Ok(page)
}

/// Optional conversation scope for [`contains_reply_image`], matching the
/// `topic` / `subagent` / `review` selectors of `agent.transcript`.
#[derive(Debug, Clone, Default)]
pub(crate) struct ImageScope {
    pub(crate) topic: Option<String>,
    pub(crate) subagent: Option<String>,
    pub(crate) review: Option<String>,
}

enum ResolvedScope<'a> {
    Review { session: PathBuf, run_id: &'a str },
    Subagent { child_session: PathBuf },
    Session { session: PathBuf, is_topic: bool },
}

fn resolve_scope<'a>(
    path: &Path,
    topic: Option<&str>,
    subagent: Option<&str>,
    review: Option<&'a str>,
) -> Result<ResolvedScope<'a>, TranscriptError> {
    let (session, is_topic) = match topic {
        Some(id) => (
            topics::topic_session(path, id).ok_or(TranscriptError::TopicNotFound)?,
            true,
        ),
        None => (path.to_path_buf(), false),
    };
    if let Some(run_id) = review {
        if subagent.is_some() {
            return Err(TranscriptError::InvalidRequest(
                "pass either subagent or review, not both",
            ));
        }
        return Ok(ResolvedScope::Review { session, run_id });
    }
    match subagent {
        Some(id) => {
            let child_session =
                subagents::child_session(&session, id).ok_or(TranscriptError::SubagentNotFound)?;
            Ok(ResolvedScope::Subagent { child_session })
        }
        None => Ok(ResolvedScope::Session { session, is_topic }),
    }
}

/// Whether `image` is explicitly referenced by any assistant `reply` entry on the active visible
/// branch of `path`'s conversation (or its selected `topic`, `subagent`, or
/// `review`). User prompts, thinking, tool calls, summaries, notes, and
/// inactive branches never authorize an image.
pub(crate) fn contains_reply_image(
    path: &Path,
    scope: &ImageScope,
    image: &ReplyImage,
) -> Result<bool, TranscriptError> {
    match resolve_scope(
        path,
        scope.topic.as_deref(),
        scope.subagent.as_deref(),
        scope.review.as_deref(),
    )? {
        ResolvedScope::Review { session, run_id } => {
            gitmoot_reviews::review_contains_reply_image(&session, run_id, image)
        }
        ResolvedScope::Subagent { child_session } => {
            with_history(&child_session, &Relays::None, |view, archive| {
                view.history_contains_reply_image(image, archive)
            })
        }
        ResolvedScope::Session { session, .. } => {
            match with_history(&session, &Relays::None, |view, archive| {
                view.history_contains_reply_image(image, archive)
            }) {
                Err(TranscriptError::Unavailable(error))
                    if error.kind() == std::io::ErrorKind::NotFound
                        && omp_path::is_session_known_to_have_content(&session) =>
                {
                    Err(TranscriptError::SessionNotFound)
                }
                Err(TranscriptError::Unavailable(error)) if not_written_yet(&session, &error) => {
                    Ok(false)
                }
                res => res,
            }
        }
    }
}

/// Resolve `path` (or its `topic` child session) to the session JSONL file.
pub(super) fn resolve_topic_session_path(
    path: &Path,
    topic: Option<&str>,
) -> Result<PathBuf, TranscriptError> {
    match topic {
        Some(id) => topics::topic_session(path, id).ok_or(TranscriptError::TopicNotFound),
        None => Ok(path.to_path_buf()),
    }
}

/// Identifies a previously scanned live branch prefix across calls to
/// `agent.files`, keyed by both the `SessionIndex` generation and the entry
/// IDs at the prefix boundaries so file rewrites, compaction, rewinds, or
/// index evictions can never alias record numbers onto unrelated entries.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct LiveBranchPrefix {
    pub(super) generation: u64,
    pub(super) scanned_len: usize,
    pub(super) first_id: String,
    pub(super) tip_id: String,
}

impl LiveBranchPrefix {
    fn matches(&self, index: &SessionIndex, live_branch: &[u32]) -> bool {
        if self.generation == 0 || self.generation != index.generation {
            return false;
        }
        if self.scanned_len > live_branch.len() {
            return false;
        }
        if self.scanned_len == 0 {
            return true;
        }
        index.record(live_branch[0]).id.as_ref() == self.first_id
            && index.record(live_branch[self.scanned_len - 1]).id.as_ref() == self.tip_id
    }

    fn of(index: &SessionIndex, live_branch: &[u32]) -> Self {
        match (live_branch.first(), live_branch.last()) {
            (Some(&first), Some(&tip)) => Self {
                generation: index.generation,
                scanned_len: live_branch.len(),
                first_id: index.record(first).id.to_string(),
                tip_id: index.record(tip).id.to_string(),
            },
            _ => Self {
                generation: index.generation,
                scanned_len: 0,
                first_id: String::new(),
                tip_id: String::new(),
            },
        }
    }
}

/// Incremental delta returned by [`read_omp_assistant_replies_incremental`].
pub(super) struct OmpAssistantDelta {
    pub(super) session_id: String,
    pub(super) live_prefix: LiveBranchPrefix,
    pub(super) live_reset: bool,
    pub(super) new_live_replies: Vec<(u64, String)>,
    /// Key identifying the archived history prefix (`from` entry id), if any.
    pub(super) archive_anchor: Option<String>,
    /// Populated only when `archive_anchor` changed relative to `cached_archive_anchor`.
    pub(super) archived_replies: Option<Vec<(u64, String)>>,
    /// False when `archived_replies` lacks a part that may be readable next time.
    pub(super) archive_settled: bool,
}

/// Read an assistant reply line directly from an already-open `File` at
/// `(offset, len)` outside any `SessionIndex` lock.
fn read_assistant_reply_at(
    file: &mut File,
    offset: u64,
    len: u32,
) -> Result<Option<(u64, String)>, TranscriptError> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    #[cfg(test)]
    RECORD_READS.set(RECORD_READS.get() + 1);
    let mut bytes = vec![0u8; len as usize];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut bytes)?;
    Ok(parse_assistant_reply_bytes(&bytes))
}

fn parse_assistant_reply_bytes(bytes: &[u8]) -> Option<(u64, String)> {
    let line: AssistantLine = serde_json::from_slice(bytes).ok()?;
    let reply = assistant_reply_text(&line.message)?;
    let ts_ms = normalize::ts_ms(line.message.timestamp, line.timestamp.as_deref());
    Some((ts_ms, reply))
}

/// Narrow incremental seam for `agent_files`: snapshots only the newly appended
/// live assistant record byte ranges under a brief `SessionIndex` lock, then
/// reads and parses those records (and any uncached archive history) outside
/// the session index lock.
pub(super) fn read_omp_assistant_replies_incremental(
    path: &Path,
    prior_live_prefix: &LiveBranchPrefix,
    cached_archive_anchor: Option<&str>,
) -> Result<OmpAssistantDelta, TranscriptError> {
    read_omp_assistant_replies_incremental_with_hook(
        path,
        prior_live_prefix,
        cached_archive_anchor,
        &mut || {},
    )
}

pub(super) fn read_omp_assistant_replies_incremental_with_hook(
    path: &Path,
    prior_live_prefix: &LiveBranchPrefix,
    cached_archive_anchor: Option<&str>,
    before_archive_second_lock: &mut dyn FnMut(),
) -> Result<OmpAssistantDelta, TranscriptError> {
    struct LiveSnapshot {
        session_id: String,
        index_generation: u64,
        live_prefix: LiveBranchPrefix,
        live_reset: bool,
        new_ranges: Vec<(u64, u32)>,
        archived_from: Option<(u32, String)>,
        had_any_entries: bool,
    }

    enum ArchiveAttempt {
        Replies(Vec<(u64, String)>),
        Mismatch,
    }

    for attempt in 0..2 {
        let effective_prior = if attempt == 0 {
            prior_live_prefix
        } else {
            &LiveBranchPrefix::default()
        };
        let effective_archive_anchor = if attempt == 0 {
            cached_archive_anchor
        } else {
            None
        };

        let (mut file, snap) = {
            let index_arc = cached_index(path);
            let mut index = index_arc
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let file = match index.refresh() {
                Ok(file) => file,
                Err(error) => {
                    *index = SessionIndex::new(path);
                    if error.kind() == std::io::ErrorKind::NotFound
                        && omp_path::is_session_known_to_have_content(path)
                    {
                        return Err(TranscriptError::SessionNotFound);
                    }
                    if not_written_yet(path, &error) {
                        return Ok(OmpAssistantDelta {
                            session_id: file_session_id(path).unwrap_or_default().to_owned(),
                            live_prefix: LiveBranchPrefix::default(),
                            live_reset: true,
                            new_live_replies: Vec::new(),
                            archive_anchor: None,
                            archived_replies: None,
                            archive_settled: true,
                        });
                    }
                    return Err(error.into());
                }
            };

            let branch = index.branch();
            let archived_from = index
                .reparented()
                .filter_map(|(rec, part)| {
                    let pos = branch.iter().position(|&r| r == rec)?;
                    Some((pos, part, rec))
                })
                .max_by_key(|&(pos, part, _)| (pos, std::cmp::Reverse(part)))
                .and_then(|(pos, part, rec)| {
                    archive::has_part(index.path(), part).then(|| {
                        let from_id = index.record(rec).id.to_string();
                        (pos, part, from_id)
                    })
                });

            let live_start = archived_from.as_ref().map_or(0, |(pos, _, _)| *pos);
            let live_branch = &branch[live_start..];
            let live_reset = !effective_prior.matches(&index, live_branch);
            let scan_from = if live_reset {
                0
            } else {
                effective_prior.scanned_len
            };
            let mut new_ranges = Vec::new();
            for &rec_id in &live_branch[scan_from..] {
                let rec = index.record(rec_id);
                if rec.kind == Kind::Assistant {
                    new_ranges.push((rec.offset, rec.len));
                }
            }

            let session_id = index
                .session_id
                .as_deref()
                .or_else(|| file_session_id(path))
                .unwrap_or_default()
                .to_owned();
            let snap = LiveSnapshot {
                session_id,
                index_generation: index.generation,
                live_prefix: LiveBranchPrefix::of(&index, live_branch),
                live_reset,
                new_ranges,
                archived_from: archived_from.map(|(_, part, id)| (part, id)),
                had_any_entries: !branch.is_empty(),
            };
            (file, snap)
        };
        // `SessionIndex` lock is now released; all disk reads and JSON parsing happen below.

        let mut new_live_replies = Vec::with_capacity(snap.new_ranges.len());
        for (offset, len) in snap.new_ranges {
            if let Some(reply) = read_assistant_reply_at(&mut file, offset, len)? {
                new_live_replies.push(reply);
            }
        }

        let archive_anchor = snap.archived_from.as_ref().map(|(_, id)| id.clone());
        let mut archive_settled = true;
        let archived_replies = if let Some((first_part, ref anchor_id)) = snap.archived_from {
            if effective_archive_anchor == Some(anchor_id.as_str()) {
                None
            } else {
                before_archive_second_lock();
                let outcome = archive::with_archive(
                    path,
                    |archive| -> Result<ArchiveAttempt, TranscriptError> {
                        let mut part = first_part;
                        let (history_records, mut archive_live_file) = loop {
                            archive.load(part);
                            let step = {
                                let index_arc = cached_index(path);
                                let mut index = index_arc
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                let archive_live_file = match index.refresh() {
                                    Ok(f) => f,
                                    Err(error) => {
                                        *index = SessionIndex::new(path);
                                        return Err(error.into());
                                    }
                                };
                                if index.generation != snap.index_generation {
                                    return Ok(ArchiveAttempt::Mismatch);
                                }
                                let Some(current_from_rec) = index.find(anchor_id) else {
                                    return Ok(ArchiveAttempt::Mismatch);
                                };
                                let history = archive.history(&index, current_from_rec);
                                let mut recs = Vec::new();
                                if history.next.is_none() {
                                    for &number in &history.branch {
                                        if number & ARCHIVED != 0 {
                                            let rec = archive.record(number);
                                            if rec.kind == Kind::Assistant {
                                                recs.push((true, number, rec.offset, rec.len));
                                            }
                                        } else {
                                            let rec = index.record(number);
                                            if rec.kind == Kind::Assistant {
                                                recs.push((false, number, rec.offset, rec.len));
                                            }
                                        }
                                    }
                                }
                                (history.next, recs, archive_live_file)
                            };
                            match step.0 {
                                Some(next_part) => part = next_part,
                                None => break (step.1, step.2),
                            }
                        };
                        archive_settled = archive.all_settled();
                        // Read archived and non-archived history records outside the `SessionIndex` lock,
                        // using the `archive_live_file` handle from the same refresh as the offsets.
                        let reader = archive::Reader::new(archive);
                        let mut out = Vec::with_capacity(history_records.len());
                        for (is_archived, number, offset, len) in history_records {
                            if is_archived {
                                #[cfg(test)]
                                RECORD_READS.set(RECORD_READS.get() + 1);
                                let bytes = reader.read(number)?;
                                if let Some(reply) = parse_assistant_reply_bytes(&bytes) {
                                    out.push(reply);
                                }
                            } else if let Some(reply) =
                                read_assistant_reply_at(&mut archive_live_file, offset, len)?
                            {
                                out.push(reply);
                            }
                        }
                        Ok(ArchiveAttempt::Replies(out))
                    },
                )?;
                match outcome {
                    ArchiveAttempt::Replies(replies) => Some(replies),
                    ArchiveAttempt::Mismatch => {
                        if attempt == 0 {
                            continue;
                        }
                        return Err(TranscriptError::Unavailable(std::io::Error::other(
                            "omp session changed during archive read",
                        )));
                    }
                }
            }
        } else {
            None
        };

        if snap.had_any_entries {
            omp_path::remember_session_had_content(path);
        }

        return Ok(OmpAssistantDelta {
            session_id: snap.session_id,
            live_prefix: snap.live_prefix,
            live_reset: snap.live_reset,
            new_live_replies,
            archive_anchor,
            archived_replies,
            archive_settled,
        });
    }

    Err(TranscriptError::Unavailable(std::io::Error::other(
        "omp session changed during archive read",
    )))
}

/// [`read_page`] without recording the page's background work.
fn read_page_uncounted(path: &Path, request: &PageRequest) -> Result<Page, TranscriptError> {
    if request.before.is_some() && request.after.is_some() {
        return Err(TranscriptError::InvalidRequest(
            "pass either before or after, not both",
        ));
    }
    let limit = request.limit.unwrap_or(DEFAULT_TURNS).clamp(1, MAX_TURNS) as usize;
    let inbox = path;
    match resolve_scope(
        path,
        request.topic.as_deref(),
        request.subagent.as_deref(),
        request.review.as_deref(),
    )? {
        ResolvedScope::Review { session, run_id } => {
            gitmoot_reviews::review_page(&session, run_id, request, limit)
        }
        ResolvedScope::Subagent { child_session } => {
            with_history(&child_session, &Relays::None, |view, archive| {
                view.history_page(request, limit, &[], archive)
            })
        }
        ResolvedScope::Session { session, is_topic } => {
            let brokered_prompts = if is_topic {
                &[][..]
            } else {
                request.brokered_prompts.as_slice()
            };
            // Without the session's topics no handover can be told apart:
            // the page says so by its `relay_entries` staying false.
            let titles = request.relay_entries.then(|| topic_titles(inbox)).flatten();
            let relays = match (titles, is_topic) {
                (None, _) => Relays::None,
                (Some(titles), true) => Relays::IntoTopic(titles),
                (Some(titles), false) => Relays::IntoInbox(titles),
            };
            match with_history(&session, &relays, |view, archive| {
                view.history_page(request, limit, brokered_prompts, archive)
            }) {
                Ok(page) => {
                    if !page.entries.is_empty() {
                        omp_path::remember_session_had_content(&session);
                    }
                    Ok(page)
                }
                Err(TranscriptError::Unavailable(error))
                    if error.kind() == std::io::ErrorKind::NotFound
                        && omp_path::is_session_known_to_have_content(&session) =>
                {
                    Err(TranscriptError::SessionNotFound)
                }
                Err(TranscriptError::Unavailable(error)) if not_written_yet(&session, &error) => {
                    unwritten_page(&session, request)
                }
                read => read,
            }
        }
    }
}

/// omp names a new session's file before its first turn creates it: the file
/// is missing but the directory omp writes it to exists. A missing directory
/// (or any other error) stays unreadable.
fn not_written_yet(path: &Path, error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound && path.parent().is_some_and(Path::is_dir)
}

/// Marks the user entries brokered prompts produced (`marks`) with who sent
/// them.
fn mark_origins(entries: &mut [TranscriptEntry], marks: &[MarkedTurn]) {
    for entry in entries {
        if let TranscriptEntry::User { id, origin, .. } = entry {
            if let Some((_, _, marked)) = marks.iter().find(|(_, marked, _)| marked == id) {
                *origin = Some(*marked);
            }
        }
    }
}

/// A user entry for `text`, with its author.
fn user_entry(id: String, ts_ms: u64, text: &str) -> TranscriptEntry {
    let sender = normalize::user_author(text);
    TranscriptEntry::User {
        id,
        ts_ms,
        text: sender.text,
        author: sender.author,
        author_name: sender.name,
        author_via: sender.via,
        origin: None,
    }
}

/// Who handed a topic a message as its `relay` entry names them (`from`,
/// `topic_id`): the Inbox, or one of the session's topics (`titles`). `None`
/// for any other agent.
fn relay_sender(
    titles: &HashMap<String, String>,
    sender: normalize::RelaySender,
) -> Option<(String, Option<String>)> {
    match sender {
        normalize::RelaySender::Inbox => Some(("Inbox".to_owned(), None)),
        normalize::RelaySender::Agent(topic) => Some((titles.get(&topic)?.clone(), Some(topic))),
    }
}

/// The id of a topic turn's `n`th entry (see `View::relays_into_topic`): the
/// record's id for the first, `<id>:<n>` for later ones.
fn piece_id(id: &str, n: usize) -> String {
    match n {
        0 => id.to_owned(),
        n => format!("{id}:{n}"),
    }
}

/// Length of `value` serialized as JSON, without building the string.
pub(crate) fn json_len(value: &impl serde::Serialize) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    // Writing to a counter cannot fail; an entry always serializes.
    let _ = serde_json::to_writer(&mut count, value);
    count.0
}

/// The page of a session whose file omp has not written yet: an empty
/// conversation whose `after` cursor is the one the file accepts once omp
/// writes it, so the next poll returns the first turn.
fn unwritten_page(path: &Path, request: &PageRequest) -> Result<Page, TranscriptError> {
    let session_id = file_session_id(path).unwrap_or_default().to_owned();
    unwritten_page_with_id(session_id, request)
}

fn unwritten_page_with_id(
    session_id: String,
    request: &PageRequest,
) -> Result<Page, TranscriptError> {
    // There are no records yet: only an `after` cursor that has seen none
    // still names a position here.
    let valid = match (&request.before, &request.after) {
        (Some(_), _) => false,
        (None, Some(token)) => matches!(
            Cursor::decode(token, &session_id)?,
            Cursor::After {
                seen: 0,
                tip: None,
                ..
            }
        ),
        (None, None) => true,
    };
    if !valid {
        return Err(TranscriptError::CursorExpired);
    }
    let after = Cursor::After {
        seen: 0,
        tip: None,
        origins: Some(request.fingerprint(&request.brokered_prompts)),
        floor: Some(0),
        held: Some(HeldOrigins::default()),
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
        background_work: background_work::BackgroundCount::default(),
    })
}

/// The session id in omp's file name (`<timestamp>_<id>.jsonl`), for a file
/// whose `session` header is not written yet.
fn file_session_id(path: &Path) -> Option<&str> {
    let (_, id) = path.file_stem()?.to_str()?.split_once('_')?;
    (!id.is_empty()).then_some(id)
}

/// The newest `ask` on the active branch still waiting for its answer.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "agent.answer and its push (herdr#308/#309) call it"
    )
)]
pub(crate) fn pending_ask(session_path: &Path) -> std::io::Result<Option<PendingAsk>> {
    match with_index(session_path, |view| Ok(view.live_state()?.ask)) {
        Ok(ask) => Ok(ask),
        Err(TranscriptError::Unavailable(error)) => Err(error),
        Err(other) => Err(std::io::Error::other(other.message())),
    }
}

/// The model and thinking level a session last changed to.
#[cfg(unix)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ModelSelection {
    /// `PROVIDER/ID`.
    pub(crate) model: Option<String>,
    /// The level in use, `off` included.
    pub(crate) thinking: Option<String>,
    /// omp picks the level per turn.
    pub(crate) auto_thinking: bool,
}

/// What the session file says its agent uses now.
#[cfg(unix)]
pub(crate) fn model_selection(session_path: &Path) -> std::io::Result<ModelSelection> {
    let read = with_index(session_path, |view| {
        let change = view.thinking_change()?.unwrap_or_default();
        Ok(ModelSelection {
            model: view
                .selected_model()?
                .map(|(provider, id)| format!("{provider}/{id}")),
            auto_thinking: change.configured.as_deref() == Some("auto"),
            thinking: change.thinking_level.filter(|level| level != "inherit"),
        })
    });
    match read {
        Ok(selection) => Ok(selection),
        Err(TranscriptError::Unavailable(error)) => Err(error),
        Err(other) => Err(std::io::Error::other(other.message())),
    }
}

/// The pending `ask` and, for a form ask, its form HTML
/// (`agent.answer_form` drives the form from it).
pub(crate) fn pending_ask_with_form(
    session_path: &Path,
) -> std::io::Result<Option<(PendingAsk, Option<String>)>> {
    let read = with_index(session_path, |view| {
        let state = view.live_state()?;
        Ok(state.ask.map(|ask| (ask, state.form_html)))
    });
    match read {
        Ok(ask) => Ok(ask),
        Err(TranscriptError::Unavailable(error)) => Err(error),
        Err(other) => Err(std::io::Error::other(other.message())),
    }
}

/// A form `ask` call's recorded result.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct FormAskOutcome {
    /// `details.answers`.
    pub(crate) answers: Vec<AskFormAnswer>,
    /// The submitted data from the result text, when it parses.
    pub(crate) data: Option<serde_json::Map<String, serde_json::Value>>,
    pub(crate) timed_out: bool,
}

/// The result recorded for the form `ask` call `ask_id`, once written;
/// `None` while it is unanswered.
pub(crate) fn form_ask_outcome(
    session_path: &Path,
    ask_id: &str,
) -> std::io::Result<Option<FormAskOutcome>> {
    let read = with_index(session_path, |view| {
        let Some(result) = view.index.result_for(ask_id) else {
            return Ok(None);
        };
        let failed = view.index.record(result).failed;
        let line: ResultLine = view.parse(result)?.ok_or(TranscriptError::CursorExpired)?;
        let details = line.message.details.as_ref();
        let (answers, status) = normalize::form_result(details, failed);
        Ok(Some(FormAskOutcome {
            answers,
            data: (!failed)
                .then(|| normalize::form_result_data(&line.message.content))
                .flatten(),
            timed_out: status == crate::api::schema::AskFormStatus::TimedOut,
        }))
    });
    match read {
        Ok(outcome) => Ok(outcome),
        Err(TranscriptError::Unavailable(error)) => Err(error),
        Err(other) => Err(std::io::Error::other(other.message())),
    }
}

/// The selection recorded for the `ask` call `ask_id`, once its result is
/// written; `None` while it is unanswered (or not an ask in this file).
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "agent.answer and its push (herdr#308/#309) call it"
    )
)]
pub(crate) fn ask_result(
    session_path: &Path,
    ask_id: &str,
) -> std::io::Result<Option<Vec<String>>> {
    let read = with_index(session_path, |view| {
        let Some(result) = view.index.result_for(ask_id) else {
            return Ok(None);
        };
        let line: ResultLine = view.parse(result)?.ok_or(TranscriptError::CursorExpired)?;
        Ok(Some(normalize::ask_answer(line.message.details.as_ref())))
    });
    match read {
        Ok(answer) => Ok(answer),
        Err(TranscriptError::Unavailable(error)) => Err(error),
        Err(other) => Err(std::io::Error::other(other.message())),
    }
}

/// Whether the `ask` call `ask_id` (plain or form) ended cancelled, once its
/// result is written; `None` while it is unanswered. omp records a user's
/// Esc as an error result; a result without any selection or form answer
/// counts as cancelled too, as the apps show it.
pub(crate) fn ask_cancelled(session_path: &Path, ask_id: &str) -> std::io::Result<Option<bool>> {
    let read = with_index(session_path, |view| {
        let Some(result) = view.index.result_for(ask_id) else {
            return Ok(None);
        };
        let failed = view.index.record(result).failed;
        let line: ResultLine = view.parse(result)?.ok_or(TranscriptError::CursorExpired)?;
        let details = line.message.details.as_ref();
        let (form_answers, _) = normalize::form_result(details, failed);
        Ok(Some(
            failed || (normalize::ask_answer(details).is_empty() && form_answers.is_empty()),
        ))
    });
    match read {
        Ok(cancelled) => Ok(cancelled),
        Err(TranscriptError::Unavailable(error)) => Err(error),
        Err(other) => Err(std::io::Error::other(other.message())),
    }
}

/// Opaque cursors. `before` names the first record of a page. `after` holds
/// the number of records seen and the newest active-branch record among them
/// (`tip`), which must still be on the active branch: after a rewind the
/// client's view is gone and it reloads.
#[derive(Debug, PartialEq, Eq)]
enum Cursor {
    Before {
        /// The record's number in the session file. Archived records have no
        /// lasting one: theirs is an [`archived_mark`].
        record: u32,
        id: String,
    },
    After {
        seen: u32,
        tip: Option<(u32, String)>,
        /// [`origin::fingerprint`] of the brokered prompts the page was
        /// marked with; `None` in a cursor from before origins existed.
        origins: Option<u64>,
        /// The oldest record the client holds from the newest page it built
        /// on: user entries before it are history it has not loaded, so no
        /// origin update names them. `None` in a cursor from before floors
        /// existed, which covers the start.
        floor: Option<u32>,
        /// The origins the client holds (see [`HeldOrigins`]), as the line
        /// `o<held>`. `None` in a cursor from before origin updates (one
        /// without the line, or with a #645–#660 replay line): every held
        /// user entry then owes its origin.
        held: Option<HeldOrigins>,
    },
}

/// What a `before` cursor has as the number of an archived `record`: its time,
/// as two archived entries can have the same id.
fn archived_mark(record: &Record) -> u32 {
    ARCHIVED | record.stamp
}

/// The same in a cursor from before there were marks, or for an entry archived
/// since its cursor was made: the newest archived entry with the id.
const UNMARKED: u32 = u32::MAX;

impl Cursor {
    fn encode(&self, session_id: &str) -> String {
        let raw = match self {
            Self::Before { record, id } => format!("1\nb\n{session_id}\n{record}\n{id}"),
            Self::After {
                seen,
                tip,
                origins,
                floor,
                held,
            } => {
                let tip = tip
                    .as_ref()
                    .map(|(tip, id)| format!("{tip} {id}"))
                    .unwrap_or_default();
                let origins = origins
                    .map(|origins| format!("\n{origins:x}"))
                    .unwrap_or_default();
                // The held line needs the floor line before it; a missing
                // floor covers the start, as floor 0 does.
                let floor = held
                    .as_ref()
                    .map(|_| floor.unwrap_or(0))
                    .or(*floor)
                    .filter(|_| !origins.is_empty())
                    .map(|floor| format!("\n{floor}"))
                    .unwrap_or_default();
                let held = held
                    .as_ref()
                    .filter(|_| !origins.is_empty())
                    .map(|held| format!("\no{}", held.encode()))
                    .unwrap_or_default();
                format!("1\na\n{session_id}\n{seen}\n{tip}{origins}{floor}{held}")
            }
        };
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    }

    /// Any cursor this file did not issue (another session, a garbled or
    /// foreign token) is expired: the client restarts from the newest page.
    fn decode(token: &str, session_id: &str) -> Result<Self, TranscriptError> {
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(token)
            .ok()
            .and_then(|raw| String::from_utf8(raw).ok())
            .ok_or(TranscriptError::CursorExpired)?;
        let mut fields = raw.splitn(5, '\n');
        let (Some("1"), Some(kind), Some(session), Some(number), Some(id)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(TranscriptError::CursorExpired);
        };
        if session != session_id {
            return Err(TranscriptError::CursorExpired);
        }
        let number = number.parse().map_err(|_| TranscriptError::CursorExpired)?;
        match kind {
            "b" => Ok(Self::Before {
                record: number,
                id: id.to_owned(),
            }),
            "a" => {
                let (tip, origins, floor, held) = match id.split_once('\n') {
                    Some((tip, rest)) => {
                        let mut rest = rest.splitn(3, '\n');
                        let origins = u64::from_str_radix(rest.next().unwrap_or_default(), 16)
                            .map_err(|_| TranscriptError::CursorExpired)?;
                        let floor: Option<u32> = rest
                            .next()
                            .map(str::parse)
                            .transpose()
                            .map_err(|_| TranscriptError::CursorExpired)?;
                        // A line this did not write (a #645–#660 replay
                        // line) leaves the held origins unknown, never an
                        // error the client would poll into again.
                        let held = rest
                            .next()
                            .and_then(|line| line.strip_prefix('o'))
                            .and_then(HeldOrigins::decode);
                        (tip, Some(origins), floor, held)
                    }
                    None => (id, None, None, None),
                };
                let tip = if tip.is_empty() {
                    None
                } else {
                    let (tip, id) = tip.split_once(' ').ok_or(TranscriptError::CursorExpired)?;
                    let tip = tip.parse().map_err(|_| TranscriptError::CursorExpired)?;
                    Some((tip, id.to_owned()))
                };
                Ok(Self::After {
                    seen: number,
                    tip,
                    origins,
                    floor,
                    held,
                })
            }
            _ => Err(TranscriptError::CursorExpired),
        }
    }
}

/// A `thinking_level_change` entry.
#[derive(Default, serde::Deserialize)]
struct ThinkingLevelChange {
    #[serde(rename = "thinkingLevel", default)]
    thinking_level: Option<String>,
    #[serde(default)]
    configured: Option<String>,
}

struct View<'a> {
    index: &'a SessionIndex,
    /// Visible active branch: record indices, root first.
    branch: &'a [u32],
    file: Mutex<File>,
    relays: &'a Relays,
    /// Set on a view that starts in the session's archive; its branch then
    /// also holds [`ARCHIVED`] numbers, and is not in number order.
    older: Option<Older<'a>>,
    /// See [`View::archived_from`].
    archived_from: OnceCell<Option<(usize, u32)>>,
}

/// The archived start of a [`View`]'s branch.
struct Older<'a> {
    reader: archive::Reader<'a>,
    /// Where the branch reaches what the session file itself shows.
    kept: usize,
}

impl HeldUsers for View<'_> {
    fn position(&self, number: u32) -> usize {
        self.branch.partition_point(|&record| record < number)
    }

    fn number(&self, position: usize) -> u32 {
        self.branch[position]
    }

    fn len(&self) -> usize {
        self.branch.len()
    }

    /// The id `render` gives the record's user entry, without rendering it.
    fn user_id(&self, position: usize) -> Result<Option<String>, TranscriptError> {
        if self.kind(position) != Kind::User {
            return Ok(None);
        }
        let record = self.branch[position];
        let Some(line) = self.parse::<UserLine>(record)? else {
            return Ok(None);
        };
        let text = normalize::content_text(&line.message.content);
        if text.trim().is_empty() {
            return Ok(None);
        }
        let id = &*self.record(record).id;
        // A topic's turn the Inbox or other topics handed messages to splits
        // (see `relays_into_topic`); its first text piece is the user entry.
        let Relays::IntoTopic(titles) = self.relays else {
            return Ok(Some(id.to_owned()));
        };
        let Some(pieces) =
            normalize::relays_into_topic(&text, |sender, _| relay_sender(titles, sender))
        else {
            return Ok(Some(id.to_owned()));
        };
        Ok(pieces
            .iter()
            .position(|piece| matches!(piece, normalize::TopicTurnPiece::Text(_)))
            .map(|n| piece_id(id, n)))
    }
}

impl View<'_> {
    /// The `session` header's id; until omp writes it, the id in the file
    /// name, so cursors issued before the header still resolve after it.
    fn session_id(&self) -> &str {
        self.index
            .session_id
            .as_deref()
            .or_else(|| file_session_id(self.index.path()))
            .unwrap_or_default()
    }

    fn kind(&self, position: usize) -> Kind {
        self.record(self.branch[position]).kind
    }

    fn record(&self, number: u32) -> &Record {
        match &self.older {
            Some(older) if number & ARCHIVED != 0 => older.reader.archive.record(number),
            _ => self.index.record(number),
        }
    }

    fn result_for(&self, tool_call_id: &str) -> Option<u32> {
        self.index.result_for(tool_call_id).or_else(|| {
            let older = self.older.as_ref()?;
            older.reader.archive.result_for(tool_call_id)
        })
    }

    /// Branch position of `record`, if it is on the visible branch.
    fn position_of(&self, record: u32) -> Option<usize> {
        match self.older {
            Some(_) => self.branch.iter().position(|&number| number == record),
            None => self.branch.binary_search(&record).ok(),
        }
    }

    /// Where the visible branch continues what omp archived: the position of
    /// the oldest entry the file kept in its place, and the part its parent
    /// went to. What stands before it only repeats archived entries or
    /// precedes them. `None` when nothing was archived, or the part is gone:
    /// the file is then all there is.
    fn archived_from(&self) -> Option<(usize, u32)> {
        *self.archived_from.get_or_init(|| {
            let (position, part) = self
                .index
                .reparented()
                .filter_map(|(record, part)| Some((self.position_of(record)?, part)))
                .max_by_key(|&(position, part)| (position, std::cmp::Reverse(part)))?;
            archive::has_part(self.index.path(), part).then_some((position, part))
        })
    }

    /// Where this view's own part of the branch starts.
    fn first(&self) -> usize {
        self.archived_from().map_or(0, |(position, _)| position)
    }

    /// Runs `read` with the branch from as far back in `archive` as it is
    /// indexed, and the part that continues it. `from` is where this view's
    /// own part starts.
    fn with_older<T>(
        &self,
        archive: &Archive,
        from: usize,
        read: impl FnOnce(&View<'_>, Option<u32>) -> Result<T, TranscriptError>,
    ) -> Result<T, TranscriptError> {
        let archive::History { mut branch, next } = archive.history(self.index, self.branch[from]);
        let kept = branch.len();
        branch.extend_from_slice(&self.branch[from..]);
        let file = self
            .file
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .try_clone()?;
        let view = View {
            index: self.index,
            branch: &branch,
            file: Mutex::new(file),
            relays: self.relays,
            older: Some(Older {
                reader: archive::Reader::new(archive),
                kept,
            }),
            archived_from: OnceCell::from(None),
        };
        read(&view, next)
    }

    /// Parse one record's line; `None` when it no longer parses as `T`.
    fn parse<T: serde::de::DeserializeOwned>(
        &self,
        record: u32,
    ) -> Result<Option<T>, TranscriptError> {
        let line = self.read_record_bytes(record)?;
        Ok(serde_json::from_slice(&line).ok())
    }

    /// Read one record's raw JSONL bytes (without trailing newline).
    fn read_record_bytes(&self, record: u32) -> Result<Vec<u8>, TranscriptError> {
        #[cfg(test)]
        RECORD_READS.with(|reads| reads.set(reads.get() + 1));
        if let Some(older) = self.older.as_ref().filter(|_| record & ARCHIVED != 0) {
            return Ok(older.reader.read(record)?);
        }
        let mut file = self
            .file
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(read_line(&mut file, self.record(record))?)
    }

    /// Branch positions, ids and origins of the user turns the remembered
    /// brokered prompts produced. Matching runs over the branch's user turns
    /// since the oldest prompt, so every page sees the same marks whatever its
    /// window.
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
            if self.kind(position) != Kind::User {
                continue;
            }
            let record = self.branch[position];
            let (index, number) = match &self.older {
                Some(older) if record & ARCHIVED != 0 => older.reader.archive.index_of(record),
                _ => (self.index, record),
            };
            let cached = index.user_turn_cache.borrow().get(&number).cloned();
            let entry = match cached {
                Some(entry) => entry,
                None => {
                    let computed = match self.parse::<UserLine>(record)? {
                        None => index::CachedUserTurn::Unparseable,
                        Some(line) => {
                            let ts_ms =
                                normalize::ts_ms(line.message.timestamp, line.timestamp.as_deref());
                            let text = normalize::content_text(&line.message.content);
                            let sha256 =
                                (!text.trim().is_empty()).then(|| origin::text_digest(&text));
                            index::CachedUserTurn::Parsed { ts_ms, sha256 }
                        }
                    };
                    index
                        .user_turn_cache
                        .borrow_mut()
                        .insert(number, computed.clone());
                    computed
                }
            };
            match entry {
                index::CachedUserTurn::Unparseable => continue,
                index::CachedUserTurn::Parsed { ts_ms, sha256 } => {
                    if ts_ms < earliest_ms {
                        break;
                    }
                    let Some(sha256) = sha256 else {
                        continue;
                    };
                    positions.push(position);
                    turns.push(origin::UserTurn {
                        id: self.record(record).id.to_string(),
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

    /// [`View::history_page`] of a file nothing was archived out of.
    fn page(
        &self,
        request: &PageRequest,
        limit: usize,
        brokered_prompts: &[BrokeredPrompt],
    ) -> Result<Page, TranscriptError> {
        match self.history_page(request, limit, brokered_prompts, None)? {
            Reach::Done(page) => Ok(page),
            Reach::Part(_) => Err(TranscriptError::CursorExpired),
        }
    }

    /// The entries of the page before the entry with this id and
    /// [`View::mark`], which is archived or where `from` this file's own part
    /// starts, and the page's `before` cursor.
    fn archived_entries(
        &self,
        entry: (&str, u32),
        from: usize,
        archive: &Archive,
        request: &PageRequest,
        limit: usize,
        brokered_prompts: &[BrokeredPrompt],
    ) -> Result<Reach<BeforeWindow>, TranscriptError> {
        self.with_older(archive, from, |view, next| {
            let Some(end) = view.marked_position(entry) else {
                return next.map(Reach::Part).ok_or(TranscriptError::CursorExpired);
            };
            let start = view.page_start(end, limit);
            // The page's first turn may have begun in the next part.
            if let Some(part) = next {
                if !(0..end.min(start + 1)).any(|position| view.kind(position) == Kind::User) {
                    return Ok(Reach::Part(part));
                }
            }
            let marks = if (start..end).any(|position| view.kind(position) == Kind::User) {
                request.visible(view.marked_user_turns(brokered_prompts)?)
            } else {
                Vec::new()
            };
            let mut entries = Vec::new();
            let start = match request.max_bytes {
                Some(max_bytes) => view.render_within(
                    start,
                    end,
                    max_bytes as usize,
                    &marks,
                    request.guest,
                    &mut entries,
                )?,
                None => {
                    let owners = view.plan_owners(start, end);
                    view.render_records(start, end, &mut entries, Some(&owners), request.guest)?;
                    mark_origins(&mut entries, &marks);
                    start
                }
            };
            let before = (start > 0 || next.is_some()).then(|| {
                let record = view.record(view.branch[start]);
                Cursor::Before {
                    record: archived_mark(record),
                    id: record.id.to_string(),
                }
                .encode(self.session_id())
            });
            Ok(Reach::Done((entries, before)))
        })
    }

    /// One page of the conversation. A `before` page that ends where the file
    /// itself starts, or further back, comes from `archive`, and so does a
    /// topic suggestion an `after` page sends again from there; `Reach::Part`
    /// asks for a part it lacks.
    fn history_page(
        &self,
        request: &PageRequest,
        limit: usize,
        brokered_prompts: &[BrokeredPrompt],
        archive: Option<&Archive>,
    ) -> Result<Reach<Page>, TranscriptError> {
        let mut archived = None;
        let session_id = self.session_id().to_owned();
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
                    let end = match self.current_record(record, &id) {
                        Some(current) => match self.position_of(current) {
                            // What has the id beside an archived entry.
                            None if record & ARCHIVED != 0 => None,
                            None => return Err(TranscriptError::CursorExpired),
                            end => end,
                        },
                        None => None,
                    };
                    let end = match (end, self.archived_from()) {
                        (Some(end), None) => end,
                        (Some(end), Some((from, _))) if end > from => end,
                        (None, None) => return Err(TranscriptError::CursorExpired),
                        (_, Some((from, part))) => {
                            let Some(archive) = archive else {
                                return Ok(Reach::Part(part));
                            };
                            match self.archived_entries(
                                (&id, self.mark(record, &id)),
                                from,
                                archive,
                                request,
                                limit,
                                brokered_prompts,
                            )? {
                                Reach::Done(page) => archived = Some(page),
                                Reach::Part(part) => return Ok(Reach::Part(part)),
                            }
                            // The rest of the page is the session's live state.
                            from
                        }
                    };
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
        let floor_at = |floor: Option<u32>| {
            self.branch
                .partition_point(|&record| record < floor.unwrap_or(0))
        };
        let mut entries = Vec::new();
        if let Some(seen) = changed_since {
            if let Reach::Part(part) = self.resend_changed(
                seen,
                floor_at(served_floor),
                start..end,
                request,
                archive,
                &mut entries,
            )? {
                return Ok(Reach::Part(part));
            }
        }
        // Everything rendered so far precedes the new range: it is re-sent.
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
                let start = self.render_within(
                    start,
                    end,
                    max_bytes as usize,
                    &matched,
                    request.guest,
                    &mut entries,
                )?;
                marks = Some(matched);
                start
            }
            _ => {
                self.render(start, end, request.guest, &mut entries)?;
                start
            }
        };
        // The origin updates this poll owes (see `origin_updates`). Marks
        // change when the prompts do (one was delivered or forgotten) or when
        // a new user turn moves a match; the cursor may also still owe some
        // (past the last reply's room, or for held history of unknown origin).
        // Otherwise the client's origins are as served and nothing is matched.
        let owed = match (changed_since, held.take()) {
            (Some(seen), Some(held)) => {
                let held = held.prepare(served_floor.unwrap_or(0), seen, request.guest);
                let new_user =
                    (start..self.branch.len()).any(|position| self.kind(position) == Kind::User);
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
                id: self.record(record).id.to_string(),
            }
            .encode(&session_id)
        });
        let (entries, before) = archived.unwrap_or((entries, before));
        // An `after` page that hit the budget continues from where it stopped.
        let seen = match changed_since {
            Some(_) if end < self.branch.len() => self.branch[end],
            _ => self.index.records.len() as u32,
        };
        let tip = self.branch[..self.branch.partition_point(|&record| record < seen)]
            .last()
            .map(|&tip| (tip, self.record(tip).id.to_string()));
        // A newest or older page starts the client's window; an `after` page
        // keeps the window it extends.
        let floor = match changed_since {
            Some(_) => served_floor,
            None => Some(
                self.branch
                    .get(start)
                    .copied()
                    .unwrap_or(self.index.records.len() as u32),
            ),
        };
        // The origins the client holds once it has this page: an `after`
        // page's, with the marks of the entries it delivered; a newest
        // page's own marks from its floor. A `before` page's `after` cursor
        // knows nothing of what the client holds.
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
        let LiveState {
            ask: pending_ask,
            working,
            form_html: _,
        } = self.live_state()?;
        let (subagents, subagent_tally) = self.current_subagents_tallied()?;
        // A subagent's or a review's page lists no reviews of its own.
        let (reviews, review_tally) = if request.subagent.is_none() && request.review.is_none() {
            self.current_reviews()?
        } else {
            Default::default()
        };
        // Omitted on subagent, review, and internal prompt-only pages; guests
        // see the granted agent's CI checks.
        let (ci_checks, ci_tally) =
            if !request.skip_ci_checks && request.subagent.is_none() && request.review.is_none() {
                self.current_ci_checks()?
            } else {
                Default::default()
            };
        let mut page = Page {
            session_id: session_id.clone(),
            entries,
            before,
            after: String::new(),
            pending_ask,
            working,
            compacting: request.compacting.clone(),
            model: self.current_model()?,
            plan: self.current_plan()?,
            recap: self.current_recap()?,
            subagents,
            reviews,
            ci_checks,
            resent,
            origin_updates: Vec::new(),
            relay_entries: !matches!(self.relays, Relays::None),
            background_work: background_work::BackgroundCount::of(
                subagent_tally,
                review_tally,
                ci_tally,
            ),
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
        Ok(Reach::Done(page))
    }

    /// The selected model with the effort the harness runs it at.
    fn current_model(&self) -> Result<Option<TranscriptModel>, TranscriptError> {
        let Some((provider, id)) = self.selected_model()? else {
            return Ok(None);
        };
        let (thinking_level, thinking_auto) = self.thinking_level()?;
        let harness = if provider == "agy-cli" { "agy" } else { "omp" };
        Ok(Some(TranscriptModel {
            provider,
            id,
            harness: Some(harness.to_owned()),
            thinking_level,
            thinking_auto,
        }))
    }

    fn thinking_change(&self) -> Result<Option<ThinkingLevelChange>, TranscriptError> {
        match self.index.thinking_record() {
            Some(record) => self.parse(record),
            None => Ok(None),
        }
    }

    /// The newest `thinking_level_change`: its level when it is a real effort
    /// (not off, inherit or unknown), and whether omp picks it per turn.
    /// Entries older than the `configured` field fall back to `thinkingLevel`.
    fn thinking_level(&self) -> Result<(Option<String>, bool), TranscriptError> {
        let Some(change) = self.thinking_change()? else {
            return Ok((None, false));
        };
        let level = change
            .thinking_level
            .filter(|level| normalize::THINKING_LEVELS.contains(&level.as_str()));
        Ok((level, change.configured.as_deref() == Some("auto")))
    }

    fn selected_model(&self) -> Result<Option<(String, String)>, TranscriptError> {
        let mut read_assistant = false;
        for record in self.index.model_records() {
            if self.record(record).kind == Kind::ModelChange {
                #[derive(serde::Deserialize)]
                struct ModelChange {
                    model: String,
                }
                return Ok(self.parse::<ModelChange>(record)?.and_then(|change| {
                    let (provider, id) = change.model.split_once('/')?;
                    (!provider.is_empty() && !id.is_empty())
                        .then(|| (provider.to_owned(), id.to_owned()))
                }));
            }
            if !read_assistant {
                read_assistant = true;
                if let Some(model) = self.parse::<AssistantLine>(record)?.and_then(|line| {
                    let provider = line.message.provider?;
                    let id = line.message.model?;
                    (!provider.is_empty() && !id.is_empty()).then_some((provider, id))
                }) {
                    return Ok(Some(model));
                }
            }
        }
        Ok(None)
    }

    fn current_plan(&self) -> Result<Option<Vec<TranscriptPlanItem>>, TranscriptError> {
        let record = self
            .branch
            .iter()
            .rev()
            .copied()
            .find(|&record| self.record(record).kind == Kind::TodoResult);
        match record {
            Some(record) => Ok(self
                .parse::<ResultLine>(record)?
                .and_then(|line| normalize::plan_items(line.message.details.as_ref()))),
            None => Ok(None),
        }
    }

    /// The completion recap for the newest turn. A session whose omp writes
    /// turn-bound `completion-recap` records is read from those alone; older omp
    /// only saves recaps to its `history.db`, matched to the turn by time.
    fn current_recap(&self) -> Result<Option<TranscriptRecap>, TranscriptError> {
        if self
            .branch
            .iter()
            .any(|&record| self.record(record).kind == Kind::Recap)
        {
            self.turn_bound_recap()
        } else {
            self.history_recap()
        }
    }

    /// A `history.db` recap is current only when written after the newest
    /// conversational entry and that entry is the assistant's reply. Rows keep
    /// whole seconds, so an entry in the recap's own second counts as newer.
    fn history_recap(&self) -> Result<Option<TranscriptRecap>, TranscriptError> {
        let Some(&latest) = self.branch.iter().rev().find(|&&record| {
            matches!(
                self.record(record).kind,
                Kind::User
                    | Kind::Assistant
                    | Kind::ToolResult
                    | Kind::TaskResult
                    | Kind::WaitResult
                    | Kind::ReviewResult
                    | Kind::TodoResult
                    | Kind::Compaction
                    | Kind::ResetBoundary
                    | Kind::Refusal
            )
        }) else {
            return Ok(None);
        };
        let entry = self.record(latest);
        if entry.kind != Kind::Assistant {
            return Ok(None);
        }
        let Some(latest_ms) = self
            .parse::<StampLine>(latest)?
            .and_then(|line| line.timestamp)
            .and_then(|stamp| normalize::parse_iso8601_ms(&stamp))
        else {
            return Ok(None);
        };
        let Some(db) = history::history_db(self.index.path()) else {
            *self.index.history_recap_cache.borrow_mut() = None;
            return Ok(None);
        };
        let session_id = self.session_id();
        let recap = {
            let mut slot = self.index.history_recap_cache.borrow_mut();
            let cache = match slot.as_mut() {
                Some(existing)
                    if existing.db.path() == db.as_path() && existing.session_id == session_id =>
                {
                    existing
                }
                _ => slot.insert(index::CachedHistoryRecap {
                    db: sqlite_cache::SqliteReadCache::new(db.clone(), history::BUSY_TIMEOUT),
                    session_id: session_id.to_owned(),
                    recap: None,
                }),
            };
            let has_cached = cache.recap.is_some();
            match cache.db.read_if_changed(
                has_cached,
                |conn, _replaced| {
                    history::query_latest_recap(conn, session_id).map_err(|err| err.to_string())
                },
                |err| err.to_string(),
                |err| err.to_string(),
            ) {
                Ok(sqlite_cache::CacheCheck::Unchanged) => cache.recap.clone().flatten(),
                Ok(sqlite_cache::CacheCheck::Reloaded(fetched)) => {
                    cache.recap = Some(fetched.clone());
                    fetched
                }
                Err(error) => {
                    tracing::debug!(db = %db.display(), %error, "omp history recap unavailable");
                    // Never cache transient SQLite/IO failures as confirmed `None`.
                    cache.recap = None;
                    None
                }
            }
        };
        let Some(recap) = recap else {
            return Ok(None);
        };
        let text = recap.text.trim();
        Ok(
            (latest_ms < recap.created_at_ms && !text.is_empty()).then(|| TranscriptRecap {
                turn_id: entry.id.to_string(),
                text: text.to_owned(),
            }),
        )
    }

    fn turn_bound_recap(&self) -> Result<Option<TranscriptRecap>, TranscriptError> {
        #[derive(serde::Deserialize)]
        struct RecapLine {
            data: RecapData,
        }
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RecapData {
            version: u32,
            session_id: String,
            turn_id: String,
            state: String,
            #[serde(default)]
            text: Option<String>,
        }
        for &record in self.branch.iter().rev() {
            match self.record(record).kind {
                Kind::Recap => {
                    let Some(line) = self.parse::<RecapLine>(record)? else {
                        return Ok(None);
                    };
                    let data = line.data;
                    if data.version != 1
                        || data.state != "available"
                        || data.session_id != self.session_id()
                    {
                        return Ok(None);
                    }
                    let latest_assistant = self
                        .branch
                        .iter()
                        .rev()
                        .map(|&id| self.record(id))
                        .find(|entry| {
                            matches!(
                                entry.kind,
                                Kind::User
                                    | Kind::Assistant
                                    | Kind::ToolResult
                                    | Kind::TaskResult
                                    | Kind::WaitResult
                                    | Kind::ReviewResult
                                    | Kind::TodoResult
                                    | Kind::Compaction
                                    | Kind::ResetBoundary
                                    | Kind::Refusal
                            )
                        })
                        .filter(|entry| entry.kind == Kind::Assistant)
                        .map(|entry| entry.id.as_ref());
                    if latest_assistant != Some(data.turn_id.as_str()) {
                        return Ok(None);
                    }
                    return Ok(data
                        .text
                        .filter(|text| !text.trim().is_empty())
                        .map(|text| TranscriptRecap {
                            turn_id: data.turn_id,
                            text,
                        }));
                }
                Kind::User
                | Kind::Assistant
                | Kind::ToolResult
                | Kind::TaskResult
                | Kind::WaitResult
                | Kind::ReviewResult
                | Kind::TodoResult
                | Kind::Compaction
                | Kind::ResetBoundary
                | Kind::Refusal => return Ok(None),
                _ => {}
            }
        }
        Ok(None)
    }

    /// The oldest record an `after` page's origin updates cover: the
    /// cursor's floor, lowered to the oldest history the client says it
    /// holds (`held_from`). A legacy cursor without a floor already covers
    /// the start; a `held_from` this file did not issue is ignored.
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
                Ok(Cursor::Before { record, id }) => match self.current_record(record, &id) {
                    Some(record) => record,
                    // The client scrolled into the archive: it holds all of
                    // this file.
                    None if self.archived_from().is_some() => 0,
                    None => return floor,
                },
                _ => return floor,
            },
        };
        floor.map(|floor| floor.min(held))
    }

    fn valid_record(&self, record: u32, id: &str) -> Option<u32> {
        let found = self.index.records.get(record as usize)?;
        (*found.id == *id).then_some(record)
    }

    /// The record a `before` cursor names. Archiving rewrites the file and
    /// renumbers what it keeps, so the entry's id then finds it.
    fn current_record(&self, record: u32, id: &str) -> Option<u32> {
        self.valid_record(record, id).or_else(|| {
            let archived = !self.index.segments.is_empty();
            let found = archived.then(|| self.index.find(id)).flatten()?;
            let marked = record & ARCHIVED != 0 && record != UNMARKED;
            (!marked || record == archived_mark(self.record(found))).then_some(found)
        })
    }

    /// The [`archived_mark`] of the entry a `before` cursor names.
    fn mark(&self, record: u32, id: &str) -> u32 {
        match self.valid_record(record, id) {
            Some(record) => archived_mark(self.record(record)),
            None if record & ARCHIVED != 0 => record,
            None => UNMARKED,
        }
    }

    /// Where the branch of a view with archived records has the entry with
    /// this id and [`View::mark`]: the newest one that fits.
    fn marked_position(&self, (id, mark): (&str, u32)) -> Option<usize> {
        let archive = self.older.as_ref()?.reader.archive;
        // A copy the file kept is not on this branch, its original is.
        let mut found = self.index.find(id).into_iter().chain(archive.entries(id));
        found.find_map(|record| {
            let fits = mark == UNMARKED || mark == archived_mark(self.record(record));
            fits.then(|| self.position_of(record)).flatten()
        })
    }

    /// Where a page ending before `end` starts: `limit` turns back, each turn
    /// starting at a user entry, but never more than the record budget. A
    /// single turn over budget is split mid-turn.
    fn page_start(&self, end: usize, limit: usize) -> usize {
        let mut turns = 0;
        let mut cost = 0;
        let mut last_turn_start = None;
        let mut position = end;
        let first = self.first();
        while position > first {
            position -= 1;
            let kind = self.kind(position);
            if kind.is_rendered() {
                cost += 1;
            }
            if kind == Kind::User {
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
        position
    }

    /// The end of an `after` page starting at `start`, within the budget.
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

    /// The turn (its user entry, or the branch start) `position` belongs to.
    fn turn_start(&self, position: usize) -> usize {
        let first = self.first().min(position);
        (first..=position)
            .rev()
            .find(|&candidate| self.kind(candidate) == Kind::User)
            .unwrap_or(first)
    }

    fn turn_end(&self, position: usize) -> usize {
        (position + 1..self.branch.len())
            .find(|&candidate| self.kind(candidate) == Kind::User)
            .unwrap_or(self.branch.len())
    }

    /// omp may continue after a stop (retries, todo nudges, a pending async
    /// wake): the turn settled only if what comes next is not more model
    /// output (a reply or a refusal), i.e. the user, a note that wakes the
    /// agent, an exit, or nothing.
    fn continues_after(&self, position: usize) -> bool {
        matches!(
            (position + 1..self.branch.len())
                .map(|candidate| self.kind(candidate))
                .find(|kind| {
                    matches!(
                        kind,
                        Kind::User
                            | Kind::Assistant
                            | Kind::Refusal
                            | Kind::Note
                            | Kind::AsyncResult
                            | Kind::SessionExit
                    )
                }),
            Some(Kind::Assistant | Kind::Refusal)
        )
    }

    fn assistant_after(&self, position: usize) -> bool {
        (position + 1..self.branch.len())
            .any(|candidate| matches!(self.kind(candidate), Kind::Assistant | Kind::SessionExit))
    }

    fn render(
        &self,
        start: usize,
        end: usize,
        guest: bool,
        entries: &mut Vec<TranscriptEntry>,
    ) -> Result<(), TranscriptError> {
        self.render_records(start, end, entries, None, guest)
    }

    /// The first todo result of every turn in `start..end`: the one its plan
    /// goes with, wherever a page starts. The plan of a turn that goes on in
    /// the session file is left to it when it has todo results there too.
    fn plan_owners(&self, start: usize, end: usize) -> HashSet<usize> {
        let mut owners = HashSet::new();
        let mut turn_has_plan = false;
        for position in self.turn_start(start)..end {
            match self.kind(position) {
                Kind::User => turn_has_plan = false,
                Kind::TodoResult if !turn_has_plan => {
                    turn_has_plan = true;
                    owners.insert(position);
                }
                _ => {}
            }
        }
        if let Some(Older { kept, .. }) = self.older {
            let turn = self.turn_start(kept);
            if turn < kept
                && (kept..self.turn_end(kept)).any(|at| self.kind(at) == Kind::TodoResult)
            {
                owners.retain(|&owner| owner < turn);
            }
        }
        owners
    }

    /// Renders the newest records of `start..end` whose entries, as the final
    /// JSON array (origins marked, brackets and commas counted), fit in
    /// `max_bytes`, and returns where the kept records start. The newest record
    /// that renders anything is kept even when it alone is over. Each turn's
    /// plan belongs to the turn's first todo result wherever the page starts,
    /// so pages walked with `before` never repeat or move it. One pass: each
    /// record renders once.
    fn render_within(
        &self,
        start: usize,
        end: usize,
        max_bytes: usize,
        marks: &[MarkedTurn],
        guest: bool,
        entries: &mut Vec<TranscriptEntry>,
    ) -> Result<usize, TranscriptError> {
        if start == end {
            // An empty branch has no turn to resolve.
            return Ok(start);
        }
        let owners = self.plan_owners(start, end);
        // The array's "[" and "]" and a comma before every entry but the
        // first: one byte, plus each entry's length and one.
        let mut total = 1;
        let mut kept_any = false;
        let mut kept = end;
        let mut rendered: Vec<Vec<TranscriptEntry>> = Vec::new();
        for position in (start..end).rev() {
            let mut record = Vec::new();
            self.render_records(position, position + 1, &mut record, Some(&owners), guest)?;
            mark_origins(&mut record, marks);
            let size: usize = record.iter().map(|entry| json_len(entry) + 1).sum();
            if size > 0 && kept_any && total + size > max_bytes {
                break;
            }
            total += size;
            kept_any |= size > 0;
            kept = position;
            rendered.push(record);
        }
        entries.extend(rendered.into_iter().rev().flatten());
        Ok(kept)
    }

    /// On a topic's page, a user turn with messages the Inbox or other topics
    /// handed it: each such message a `relay` entry, the text around them
    /// `user` entries. The turn's first entry keeps the record's id, the
    /// `n`th later one is `<id>:<n>`. `None` when no message in it came from
    /// either; it stays one `user` entry.
    fn relays_into_topic(&self, id: &str, ts_ms: u64, text: &str) -> Option<Vec<TranscriptEntry>> {
        let Relays::IntoTopic(titles) = self.relays else {
            return None;
        };
        let pieces = normalize::relays_into_topic(text, |sender, text| {
            let (from, topic_id) = relay_sender(titles, sender)?;
            Some((from, topic_id, text))
        })?;
        let entries = pieces.into_iter().enumerate().map(|(n, piece)| {
            let id = piece_id(id, n);
            match piece {
                normalize::TopicTurnPiece::Relay((from, topic_id, text)) => {
                    TranscriptEntry::Relay {
                        id,
                        ts_ms,
                        from,
                        topic_id,
                        direction: TranscriptRelayDirection::ToTopic,
                        text,
                    }
                }
                normalize::TopicTurnPiece::Text(text) => user_entry(id, ts_ms, &text),
            }
        });
        Some(entries.collect())
    }

    /// An `irc:incoming` note as a `relay` entry: on a topic's page, a message
    /// the Inbox or another topic sent it as plain IRC (omp's path for a
    /// reply or progress while the topic works); on the Inbox's page, one of
    /// its topics sent it. Other agents' messages stay notes.
    fn relay_note(&self, id: &str, ts_ms: u64, line: &NoteLine) -> Option<TranscriptEntry> {
        let (sender, text) = normalize::irc_incoming(line)?;
        let (from, topic_id, direction) = match (self.relays, sender) {
            (Relays::None, _) => return None,
            (Relays::IntoTopic(titles), sender) => {
                let (from, topic_id) = relay_sender(titles, sender)?;
                (from, topic_id, TranscriptRelayDirection::ToTopic)
            }
            (Relays::IntoInbox(_), normalize::RelaySender::Inbox) => return None,
            (Relays::IntoInbox(titles), normalize::RelaySender::Agent(topic)) => (
                titles.get(&topic)?.clone(),
                Some(topic),
                TranscriptRelayDirection::ToInbox,
            ),
        };
        Some(TranscriptEntry::Relay {
            id: id.to_owned(),
            ts_ms,
            from,
            topic_id,
            direction,
            text: text.to_owned(),
        })
    }

    /// Renders `start..end`. A turn's plan goes with the first todo result in
    /// the range, or, given `plan_owners`, only with those records.
    fn render_records(
        &self,
        start: usize,
        end: usize,
        entries: &mut Vec<TranscriptEntry>,
        plan_owners: Option<&HashSet<usize>>,
        guest: bool,
    ) -> Result<(), TranscriptError> {
        let mut planned = HashSet::new();
        for position in start..end {
            #[cfg(test)]
            RECORD_RENDERS.with(|renders| renders.set(renders.get() + 1));
            let record = self.branch[position];
            let id = &*self.record(record).id;
            match self.kind(position) {
                Kind::User => {
                    if let Some(line) = self.parse::<UserLine>(record)? {
                        let text = normalize::content_text(&line.message.content);
                        if text.trim().is_empty() {
                            continue;
                        }
                        let ts_ms =
                            normalize::ts_ms(line.message.timestamp, line.timestamp.as_deref());
                        if let Some(relays) = self.relays_into_topic(id, ts_ms, &text) {
                            entries.extend(relays);
                            continue;
                        }
                        entries.push(user_entry(id.to_owned(), ts_ms, &text));
                    }
                }
                Kind::Assistant => self.render_assistant(position, None, guest, entries)?,
                Kind::TodoResult => {
                    let turn = self.turn_start(position);
                    let owns = match plan_owners {
                        Some(owners) => owners.contains(&position),
                        None => planned.insert(turn),
                    };
                    if owns {
                        entries.extend(self.plan(turn)?);
                    }
                }
                Kind::Note | Kind::AsyncResult => {
                    if let Some(line) = self.parse::<NoteLine>(record)? {
                        let ts_ms = normalize::ts_ms(None, line.timestamp.as_deref());
                        if let Some(relay) = self.relay_note(id, ts_ms, &line) {
                            entries.push(relay);
                        } else if let Some(note) = normalize::note(&line) {
                            entries.push(TranscriptEntry::Note {
                                id: id.to_owned(),
                                ts_ms,
                                source: note.source,
                                title: note.title,
                                from: note.from,
                                body: note.body,
                                message_ids: note.message_ids,
                                job_statuses: note.job_statuses,
                            });
                        }
                    }
                }
                Kind::Compaction => {
                    let line = self.parse::<CompactionLine>(record)?;
                    let ts_ms = line
                        .as_ref()
                        .map(|line| normalize::ts_ms(None, line.timestamp.as_deref()))
                        .unwrap_or(0);
                    entries.push(TranscriptEntry::Summary {
                        id: id.to_owned(),
                        ts_ms,
                        text: SUMMARY_TEXT.to_owned(),
                        tokens_before: line.as_ref().and_then(|line| line.tokens_before),
                        tokens_after: line.as_ref().and_then(|line| line.tokens_after),
                    });
                }
                Kind::Suggestion => entries.extend(self.suggestion_entry(record)?),
                Kind::Refusal => {
                    if self.continues_after(position) {
                        continue;
                    }
                    if let Some(line) = self.parse::<RefusalLine>(record)? {
                        entries.push(TranscriptEntry::TurnEnd {
                            id: format!("{id}:end"),
                            ts_ms: normalize::ts_ms(None, line.timestamp.as_deref()),
                            status: TranscriptTurnStatus::Error,
                            error: Some(normalize::refusal_error(line.data)),
                        });
                    }
                }
                Kind::ToolResult
                | Kind::TaskResult
                | Kind::WaitResult
                | Kind::ReviewResult
                | Kind::ResetBoundary
                | Kind::SessionExit
                | Kind::Hidden
                | Kind::ModelChange
                | Kind::ThinkingLevelChange
                | Kind::Recap
                | Kind::SuggestionState => {}
            }
        }
        Ok(())
    }

    /// An assistant message: its thinking, its reply, one step per tool call
    /// (an `ask` call as an ask card), then the turn end if it settled the
    /// turn. With `changed_since`, only the steps and asks whose result
    /// arrived at or after that record (their status changed).
    fn render_assistant(
        &self,
        position: usize,
        changed_since: Option<u32>,
        guest: bool,
        entries: &mut Vec<TranscriptEntry>,
    ) -> Result<(), TranscriptError> {
        let record = self.branch[position];
        let id = &*self.record(record).id;
        let Some(line) = self.parse::<AssistantLine>(record)? else {
            return Ok(());
        };
        let message = &line.message;
        let ts_ms = normalize::ts_ms(message.timestamp, line.timestamp.as_deref());
        let resend_only = changed_since.is_some();
        if !resend_only {
            let thinking = message
                .content
                .iter()
                .filter(|part| part.kind == "thinking")
                .filter_map(|part| part.thinking.as_deref())
                .filter(|text| !text.trim().is_empty())
                .collect::<Vec<_>>()
                .join("\n\n");
            if !thinking.is_empty() {
                entries.push(TranscriptEntry::Thinking {
                    id: format!("{id}:thinking"),
                    ts_ms,
                    text: thinking,
                });
            }
            if let Some(reply) = assistant_reply_text(message) {
                entries.push(TranscriptEntry::Reply {
                    id: format!("{id}:reply"),
                    ts_ms,
                    text: reply,
                    is_final: normalize::is_final_stop(message.stop_reason.as_deref()),
                });
            }
        }
        let lost = self.assistant_after(position);
        for part in message
            .content
            .iter()
            .filter(|part| part.kind == "toolCall")
        {
            let (Some(call_id), Some(tool)) = (part.id.as_deref(), part.name.as_deref()) else {
                continue;
            };
            if tool == "todo" {
                continue;
            }
            let result = self.result_for(call_id);
            if let Some(seen) = changed_since {
                // Re-send only what moved since the client's cursor: a result
                // that landed after it, or a call that will never get one.
                let moved = match result {
                    Some(result) => result >= seen,
                    None => lost,
                };
                if !moved {
                    continue;
                }
            }
            if tool == "ask" {
                let form = ask_form::form_html(part.arguments.as_ref())
                    .map(ask_form::parse)
                    .map(|parsed| {
                        let wire = parsed.to_wire();
                        (parsed.compat_questions(&wire), wire)
                    });
                let (questions, form) = match form {
                    Some((questions, wire)) => (questions, Some(wire)),
                    None => (normalize::ask_questions(part.arguments.as_ref()), None),
                };
                let (answer, form_answer, form_status) = match result {
                    Some(result) => {
                        let failed = self.record(result).failed;
                        let line = self.parse::<ResultLine>(result)?;
                        let details = line.as_ref().and_then(|line| line.message.details.as_ref());
                        match &form {
                            Some(wire) => {
                                let (answers, status) = normalize::form_result(details, failed);
                                let lines = normalize::form_answer_lines(wire, &answers);
                                (
                                    (!lines.is_empty()).then_some(lines),
                                    Some(answers),
                                    Some(status),
                                )
                            }
                            None => {
                                // An ask with no selection (cancelled, failed) has no
                                // answer; its `form_status` reads `cancelled` (omp's
                                // Esc, or `agent.dismiss_ask`) as a form's does.
                                let answer = normalize::ask_answer(details);
                                let status = (failed || answer.is_empty())
                                    .then_some(crate::api::schema::AskFormStatus::Cancelled);
                                ((!answer.is_empty()).then_some(answer), None, status)
                            }
                        }
                    }
                    None => (None, None, None),
                };
                entries.push(TranscriptEntry::Ask {
                    id: call_id.to_owned(),
                    ts_ms,
                    questions,
                    answer,
                    form,
                    form_answer,
                    form_status,
                });
                continue;
            }
            let status = match result {
                Some(result) if self.record(result).failed => TranscriptStepStatus::Error,
                Some(_) => TranscriptStepStatus::Ok,
                // A later model message or an exit means the call never finished.
                None if lost => TranscriptStepStatus::Error,
                None => TranscriptStepStatus::Running,
            };
            let messages_sent = if !guest && tool == "bash" {
                if let Some(result_rec) = result {
                    let command = part
                        .arguments
                        .as_ref()
                        .and_then(|args| args.get("command"))
                        .and_then(serde_json::Value::as_str);
                    match command.and_then(gitmoot_reviews::SentMessageCommand::parse) {
                        Some(cmd) => {
                            if let Some(line) = self.parse::<ResultLine>(result_rec)? {
                                let output = normalize::content_text(&line.message.content);
                                cmd.extract_sent(&output)
                            } else {
                                Vec::new()
                            }
                        }
                        None => Vec::new(),
                    }
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };
            entries.push(TranscriptEntry::Step {
                id: format!("{id}:{call_id}"),
                ts_ms,
                tool: tool.to_owned(),
                intent: normalize::step_intent(part),
                status,
                detail: normalize::step_detail(tool, part.arguments.as_ref()),
                messages_sent,
            });
        }
        if resend_only {
            return Ok(());
        }
        if let Some(status) = normalize::turn_status(message.stop_reason.as_deref()) {
            if !self.continues_after(position) {
                let error = (status == TranscriptTurnStatus::Error)
                    .then(|| message.error_message.clone())
                    .flatten();
                entries.push(TranscriptEntry::TurnEnd {
                    id: format!("{id}:end"),
                    ts_ms: message.completed_at.unwrap_or(ts_ms),
                    status,
                    error,
                });
            }
        }
        Ok(())
    }

    /// The turn's todo list: one entry per turn (id from the turn's first
    /// record), holding the newest todo state the turn has written so far.
    fn plan(&self, turn: usize) -> Result<Option<TranscriptEntry>, TranscriptError> {
        let end = self.turn_end(turn);
        for position in (turn..end).rev() {
            if self.kind(position) != Kind::TodoResult {
                continue;
            }
            let Some(line) = self.parse::<ResultLine>(self.branch[position])? else {
                continue;
            };
            let Some(items) = normalize::plan_items(line.message.details.as_ref()) else {
                continue;
            };
            let turn_id = &self.record(self.branch[turn]).id;
            return Ok(Some(TranscriptEntry::Plan {
                id: format!("{turn_id}:plan"),
                ts_ms: normalize::ts_ms(line.message.timestamp, line.timestamp.as_deref()),
                items,
            }));
        }
        Ok(None)
    }

    /// The end an earlier page sent for the newest attempt before `start` when
    /// it had failed or was aborted, if omp has gone on with the turn since (a
    /// retry). Clients merge by id and cannot drop an entry, so it is `done`
    /// now, which they do not draw; a fresh page has no end there at all.
    fn continued_end(&self, start: usize) -> Result<Option<TranscriptEntry>, TranscriptError> {
        let Some(position) = (0..start)
            .rev()
            .find(|&position| matches!(self.kind(position), Kind::Assistant | Kind::Refusal))
            .filter(|&position| self.continues_after(position))
        else {
            return Ok(None);
        };
        let record = self.branch[position];
        let ts_ms = if self.kind(position) == Kind::Refusal {
            self.parse::<RefusalLine>(record)?
                .map(|line| normalize::ts_ms(None, line.timestamp.as_deref()))
        } else {
            self.parse::<AssistantLine>(record)?
                .filter(|line| {
                    matches!(
                        normalize::turn_status(line.message.stop_reason.as_deref()),
                        Some(TranscriptTurnStatus::Error | TranscriptTurnStatus::Aborted)
                    )
                })
                .map(|line| {
                    line.message.completed_at.unwrap_or_else(|| {
                        normalize::ts_ms(line.message.timestamp, line.timestamp.as_deref())
                    })
                })
        };
        Ok(ts_ms.map(|ts_ms| TranscriptEntry::TurnEnd {
            id: format!("{}:end", self.record(record).id),
            ts_ms,
            status: TranscriptTurnStatus::Done,
            error: None,
        }))
    }

    /// Entries emitted before the client's `after` cursor whose state moved
    /// since: the steps and asks of the newest earlier model message (its
    /// results land after it), the failed end of an attempt omp has retried
    /// (`continued_end`), and the topic suggestions from `floor` on
    /// whose state the new `range` changes. A changed plan needs
    /// nothing here: its new todo result is in the range and re-renders the
    /// plan under the turn's id.
    fn resend_changed(
        &self,
        seen: u32,
        floor: usize,
        range: std::ops::Range<usize>,
        request: &PageRequest,
        archive: Option<&Archive>,
        entries: &mut Vec<TranscriptEntry>,
    ) -> Result<Reach<()>, TranscriptError> {
        let start = range.start;
        if let Some(position) = (0..start)
            .rev()
            .find(|&position| self.kind(position) == Kind::Assistant)
        {
            self.render_assistant(position, Some(seen), request.guest, entries)?;
        }
        entries.extend(self.continued_end(start)?);
        let mut resent = HashSet::new();
        for position in range {
            if self.kind(position) != Kind::SuggestionState {
                continue;
            }
            let Some(line) = self.parse::<SuggestionStateLine>(self.branch[position])? else {
                continue;
            };
            let id = line.data.id;
            if resent.contains(&id) {
                continue;
            }
            // A suggestion in the new range renders there with its newest
            // state; one before the client's floor comes with an older page.
            if let Some(suggestion) = self.index.suggestion(&id) {
                if self
                    .position_of(suggestion)
                    .is_some_and(|at| (floor..start).contains(&at))
                {
                    entries.extend(self.suggestion_entry(suggestion)?);
                }
            } else {
                match self.archived_suggestion(&id, request.held_from.as_deref(), archive)? {
                    Reach::Done(entry) => entries.extend(entry),
                    Reach::Part(part) => return Ok(Reach::Part(part)),
                }
            }
            resent.insert(id);
        }
        Ok(Reach::Done(()))
    }

    /// The entry of suggestion `id` from the archive, when the client
    /// scrolled back to it: `held_from` names the oldest entry it holds.
    fn archived_suggestion(
        &self,
        id: &str,
        held_from: Option<&str>,
        archive: Option<&Archive>,
    ) -> Result<Reach<Option<TranscriptEntry>>, TranscriptError> {
        let (Some(held_from), Some((from, part))) = (held_from, self.archived_from()) else {
            return Ok(Reach::Done(None));
        };
        let oldest = if held_from.is_empty() {
            None
        } else {
            let Ok(Cursor::Before { record, id }) = Cursor::decode(held_from, self.session_id())
            else {
                return Ok(Reach::Done(None));
            };
            let live = self
                .current_record(record, &id)
                .and_then(|record| self.position_of(record))
                .is_some_and(|at| at >= from);
            if live {
                return Ok(Reach::Done(None));
            }
            let mark = self.mark(record, &id);
            Some((id, mark))
        };
        let Some(archive) = archive else {
            return Ok(Reach::Part(part));
        };
        self.with_older(archive, from, |view, next| {
            let held = oldest.and_then(|(id, mark)| view.marked_position((&id, mark)));
            let suggestion = archive
                .suggestion(id)
                .and_then(|record| Some((record, view.position_of(record)?)));
            match (suggestion, held, next) {
                (Some((record, at)), held, _) if held.is_none_or(|held| at >= held) => {
                    Ok(Reach::Done(view.suggestion_entry(record)?))
                }
                // The client holds more than is indexed yet.
                (None, None, Some(part)) => Ok(Reach::Part(part)),
                _ => Ok(Reach::Done(None)),
            }
        })
    }

    /// The `topic-suggestion` record `record` as its entry, in the newest
    /// state the visible branch records for it.
    fn suggestion_entry(&self, record: u32) -> Result<Option<TranscriptEntry>, TranscriptError> {
        let Some(line) = self.parse::<SuggestionLine>(record)? else {
            return Ok(None);
        };
        let details = line.details;
        let mut state = TopicSuggestionState::Open;
        let mut topic_id = None;
        let mut by = None;
        let archived = self
            .older
            .iter()
            .flat_map(|older| older.reader.archive.suggestion_states(&details.id));
        let live = self.index.suggestion_states(&details.id).iter().rev();
        for change in live.copied().chain(archived) {
            if self.position_of(change).is_none() {
                continue;
            }
            let Some(change) = self.parse::<SuggestionStateLine>(change)? else {
                continue;
            };
            let Some(newest) = normalize::suggestion_state(&change.data.state) else {
                continue;
            };
            state = newest;
            topic_id = change
                .data
                .topic_id
                .filter(|id| state == TopicSuggestionState::Accepted && !id.is_empty());
            by = change.data.by.filter(|by| !by.is_empty());
            break;
        }
        let created_ms = details
            .created_ms
            .filter(|ms| ms.is_finite() && *ms > 0.0)
            .map(|ms| ms as u64);
        Ok(Some(TranscriptEntry::TopicSuggestion {
            id: details.id,
            ts_ms: normalize::ts_ms(created_ms, line.timestamp.as_deref()),
            title: details.title,
            reason: details.reason,
            message_count: details.message_ids.len() as u64,
            message_ids: details.message_ids,
            state,
            topic_id,
            by,
        }))
    }

    /// The ask waiting for an answer and the step running now, both from the
    /// newest model message (an exit after it cancels both), plus the pending
    /// ask's form HTML when it is a form ask.
    fn live_state(&self) -> Result<LiveState, TranscriptError> {
        let none = || LiveState {
            ask: None,
            working: None,
            form_html: None,
        };
        let Some(position) = (0..self.branch.len())
            .rev()
            .find(|&position| matches!(self.kind(position), Kind::Assistant | Kind::SessionExit))
        else {
            return Ok(none());
        };
        if self.kind(position) == Kind::SessionExit {
            return Ok(none());
        }
        let Some(line) = self.parse::<AssistantLine>(self.branch[position])? else {
            return Ok(none());
        };
        let message = &line.message;
        let open = message.content.iter().filter(|part| {
            part.kind == "toolCall"
                && part
                    .id
                    .as_deref()
                    .is_some_and(|call_id| self.result_for(call_id).is_none())
        });
        // A prompt typed after the ask means the user moved on without it.
        let abandoned =
            (position + 1..self.branch.len()).any(|later| self.kind(later) == Kind::User);
        let mut ask = None;
        let mut form_html = None;
        let mut running = None;
        for part in open {
            if part.name.as_deref() == Some("ask") {
                if abandoned {
                    continue;
                }
                let id = part.id.clone().unwrap_or_default();
                let html = ask_form::form_html(part.arguments.as_ref());
                ask = Some(match html {
                    Some(html) => {
                        let parsed = ask_form::parse(html);
                        let wire = parsed.to_wire();
                        PendingAsk {
                            id,
                            questions: parsed.compat_questions(&wire),
                            answerable: false,
                            form: Some(wire),
                            form_answerable: parsed.drivable(),
                            dismissable: true,
                        }
                    }
                    None => {
                        let questions = normalize::ask_questions(part.arguments.as_ref());
                        let answerable = matches!(questions.as_slice(), [only] if !only.multi && !only.options.is_empty());
                        PendingAsk {
                            id,
                            questions,
                            answerable,
                            form: None,
                            form_answerable: false,
                            dismissable: true,
                        }
                    }
                });
                form_html = html.map(str::to_owned);
            } else {
                running = Some(part);
            }
        }
        let working = match (&ask, running) {
            (None, Some(part)) => Some(TranscriptWorking {
                intent: normalize::step_intent(part),
                tool: part.name.clone().unwrap_or_default(),
                since_ms: message.completed_at.unwrap_or_else(|| {
                    normalize::ts_ms(message.timestamp, line.timestamp.as_deref())
                }),
            }),
            _ => None,
        };
        Ok(LiveState {
            ask,
            working,
            form_html,
        })
    }

    /// [`View::contains_reply_image`] of the whole conversation, with what
    /// `archive` holds; `Reach::Part` asks for a part it lacks.
    fn history_contains_reply_image(
        &self,
        image: &ReplyImage,
        archive: Option<&Archive>,
    ) -> Result<Reach<bool>, TranscriptError> {
        if self.contains_reply_image(image)? {
            return Ok(Reach::Done(true));
        }
        let Some((from, part)) = self.archived_from() else {
            return Ok(Reach::Done(false));
        };
        let Some(archive) = archive else {
            return Ok(Reach::Part(part));
        };
        self.with_older(archive, from, |view, next| {
            let found = view.contains_reply_image(image)?;
            Ok(match next {
                Some(part) if !found => Reach::Part(part),
                _ => Reach::Done(found),
            })
        })
    }

    /// Whether any assistant `reply` entry on the active visible branch
    /// explicitly references `image` as an inline image. Scans newest
    /// first so recent replies match on the first record.
    pub(super) fn contains_reply_image(&self, image: &ReplyImage) -> Result<bool, TranscriptError> {
        // The rest of a view with archived records is what the caller tried.
        let own = self
            .older
            .as_ref()
            .map_or(self.branch.len(), |older| older.kept);
        for &record in self.branch[..own].iter().rev() {
            if self.record(record).kind != Kind::Assistant {
                continue;
            }
            if let Some(older) = self.older.as_ref().filter(|_| record & ARCHIVED != 0) {
                if !older.reader.archive.may_show_image(record) {
                    continue;
                }
            }
            let Some(line) = self.parse::<AssistantLine>(record)? else {
                continue;
            };
            let Some(reply) = assistant_reply_text(&line.message) else {
                continue;
            };
            if image.is_shown_in(&reply) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Assemble the visible `reply` text of an assistant message; shared by
/// `render_assistant` and `contains_reply_image` so rendering and inline-image
/// authorization cannot drift.
fn assistant_reply_text(message: &normalize::AssistantMessage) -> Option<String> {
    let reply = message
        .content
        .iter()
        .filter(|part| part.kind == "text")
        .filter_map(|part| part.text.as_deref())
        .filter(|text| !text.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");
    (!reply.is_empty()).then_some(reply)
}

struct LiveState {
    ask: Option<PendingAsk>,
    working: Option<TranscriptWorking>,
    form_html: Option<String>,
}
