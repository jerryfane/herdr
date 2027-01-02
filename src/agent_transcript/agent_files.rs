//! `agent.files`: extract, deduplicate, classify, cache, and page files that
//! an agent named or sent in its assistant replies (plus `pane.show_tool`
//! previews).
//!
//! Works for omp (including topics), Claude Code, and Codex conversations
//! through one narrow call into each transcript reader. An unchanged session
//! file hits the stamp-keyed LRU cache and performs zero transcript reads.
//! File existence and guest-root containment checks always run off the main
//! loop.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::SystemTime;

use sha2::{Digest, Sha256};

use crate::api::schema::{AgentFileItem, AgentFileKind};

use super::external::ExternalFormat;
use super::file_identity::{ctime_of_metadata, FileIdentity, UnixTimestamp};
use super::inline_images::{
    html_tag_len, is_escaped, normalize_local_image_path, starts_with_ascii_case_insensitive,
    uri_autolink, BlockKind, Blocks, CodeSpans,
};
use super::TranscriptError;

/// Default page size for `agent.files`.
pub(crate) const DEFAULT_LIMIT: u32 = 50;
/// Maximum page size for `agent.files`.
pub(crate) const MAX_LIMIT: u32 = 200;
/// Maximum cached session extraction entries.
const CACHE_CAPACITY: usize = 64;
/// Maximum custom title length taken from a Markdown link label or image alt.
const MAX_TITLE_CHARS: usize = 120;
/// Maximum raw path/destination bytes scanned in one token.
const MAX_DEST_LEN: usize = 4096;

/// Metadata stamp identifying a session file (and any omp archive parts)
/// without reading its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
    identity: Option<FileIdentity>,
    ctime: Option<UnixTimestamp>,
    archive_digest: Option<[u8; 32]>,
}

impl FileStamp {
    /// Stat `path` once and return its stamp, or `None` if inaccessible.
    pub(crate) fn of_path(path: &Path) -> Option<Self> {
        let meta = fs::metadata(path).ok()?;
        Some(Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            identity: FileIdentity::from_path(path),
            ctime: ctime_of_metadata(&meta),
            archive_digest: None,
        })
    }

    /// Stat an omp session file and its archive folder metadata.
    pub(crate) fn of_omp_session(path: &Path) -> Option<Self> {
        let mut stamp = Self::of_path(path)?;
        stamp.archive_digest = super::archive::archive_parts_digest(path);
        Some(stamp)
    }
}

/// An extra file mention recorded outside the transcript JSONL (for example
/// `pane.show_tool` with `tool: "preview"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExtraFileMention {
    pub(crate) path: PathBuf,
    pub(crate) title: Option<String>,
    pub(crate) named_unix_ms: u64,
}

/// One page returned by `agent.files`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentFilesPage {
    pub(crate) files: Vec<AgentFileItem>,
    pub(crate) revision: u64,
    pub(crate) before: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawMention {
    path: PathBuf,
    title: Option<String>,
    named_unix_ms: u64,
    order: u64,
}

#[derive(Debug, Clone)]
struct CachedOmpSession {
    stamp: Option<FileStamp>,
    session_id: String,
    archive_key: Option<(Option<[u8; 32]>, String)>,
    archived_mentions: Vec<RawMention>,
    live_prefix: super::LiveBranchPrefix,
    live_mentions: Vec<RawMention>,
    combined: Vec<RawMention>,
}

struct OmpExtractionCache {
    entries: HashMap<PathBuf, CachedOmpSession>,
    order: VecDeque<PathBuf>,
}

impl OmpExtractionCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get_if_stamp_matches(
        &mut self,
        path: &Path,
        stamp: FileStamp,
    ) -> Option<(String, Vec<RawMention>)> {
        let hit = self
            .entries
            .get(path)
            .filter(|entry| entry.stamp == Some(stamp))
            .map(|entry| (entry.session_id.clone(), entry.combined.clone()))?;
        self.touch(path);
        Some(hit)
    }

    fn snapshot_prior(&self, path: &Path) -> Option<CachedOmpSession> {
        self.entries.get(path).cloned()
    }

    fn insert(&mut self, path: PathBuf, entry: CachedOmpSession) {
        if !self.entries.contains_key(&path) && self.entries.len() >= CACHE_CAPACITY {
            if let Some(evict) = self.order.pop_front() {
                self.entries.remove(&evict);
            }
        }
        self.entries.insert(path.clone(), entry);
        self.touch(&path);
    }

    fn touch(&mut self, path: &Path) {
        if let Some(pos) = self.order.iter().position(|p| p == path) {
            self.order.remove(pos);
        }
        self.order.push_back(path.to_path_buf());
    }
}

static OMP_CACHE: LazyLock<Mutex<OmpExtractionCache>> =
    LazyLock::new(|| Mutex::new(OmpExtractionCache::new()));

#[derive(Debug, Clone)]
struct CachedSession {
    stamp: FileStamp,
    session_id: String,
    mentions: Vec<RawMention>,
}

struct ExtractionCache {
    entries: HashMap<PathBuf, CachedSession>,
    order: VecDeque<PathBuf>,
}

impl ExtractionCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&mut self, path: &Path, stamp: FileStamp) -> Option<(String, Vec<RawMention>)> {
        let hit = self
            .entries
            .get(path)
            .filter(|entry| entry.stamp == stamp)
            .map(|entry| (entry.session_id.clone(), entry.mentions.clone()))?;
        self.touch(path);
        Some(hit)
    }

    fn insert(&mut self, path: PathBuf, entry: CachedSession) {
        if !self.entries.contains_key(&path) && self.entries.len() >= CACHE_CAPACITY {
            if let Some(evict) = self.order.pop_front() {
                self.entries.remove(&evict);
            }
        }
        self.entries.insert(path.clone(), entry);
        self.touch(&path);
    }

    fn touch(&mut self, path: &Path) {
        if let Some(pos) = self.order.iter().position(|p| p == path) {
            self.order.remove(pos);
        }
        self.order.push_back(path.to_path_buf());
    }
}

static CACHE: LazyLock<Mutex<ExtractionCache>> =
    LazyLock::new(|| Mutex::new(ExtractionCache::new()));
#[cfg(test)]
thread_local! {
    static TRANSCRIPT_READ_COUNT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn transcript_read_count_for_test() -> u64 {
    TRANSCRIPT_READ_COUNT.get()
}

/// Resolve an omp session (or topic) and list its agent-named files.
pub(crate) fn list_files_for_omp(
    path: &Path,
    topic: Option<&str>,
    extra: &[ExtraFileMention],
    guest_root: Option<&Path>,
    before: Option<&str>,
    limit: Option<u32>,
) -> Result<AgentFilesPage, TranscriptError> {
    let session_path = super::resolve_topic_session_path(path, topic)?;
    let (session_id, mentions) = cached_omp_mentions(&session_path)?;
    Ok(build_page(
        &session_id,
        &mentions,
        extra,
        guest_root,
        before,
        limit,
    ))
}

fn cached_omp_mentions(path: &Path) -> Result<(String, Vec<RawMention>), TranscriptError> {
    let stamp = FileStamp::of_omp_session(path);
    let prior = if let Ok(mut guard) = OMP_CACHE.lock() {
        if let Some(stamp) = stamp {
            if let Some(hit) = guard.get_if_stamp_matches(path, stamp) {
                return Ok(hit);
            }
        }
        guard.snapshot_prior(path)
    } else {
        None
    };

    let archive_digest = stamp.and_then(|s| s.archive_digest);
    let (prior_live_prefix, prior_live_mentions, prior_archive_key, prior_archived_mentions) =
        match prior {
            Some(prev) => (
                prev.live_prefix,
                prev.live_mentions,
                prev.archive_key,
                prev.archived_mentions,
            ),
            None => (
                super::LiveBranchPrefix::default(),
                Vec::new(),
                None,
                Vec::new(),
            ),
        };
    let reusable_archive_anchor = prior_archive_key
        .as_ref()
        .filter(|(dig, _)| *dig == archive_digest)
        .map(|(_, anchor)| anchor.as_str());

    #[cfg(test)]
    TRANSCRIPT_READ_COUNT.set(TRANSCRIPT_READ_COUNT.get() + 1);
    let delta = super::read_omp_assistant_replies_incremental(
        path,
        &prior_live_prefix,
        reusable_archive_anchor,
    )?;

    let mut live_mentions = if delta.live_reset {
        Vec::new()
    } else {
        prior_live_mentions
    };
    for (ts_ms, reply_text) in delta.new_live_replies {
        for extracted in extract_reply_file_mentions(&reply_text) {
            live_mentions.push(RawMention {
                path: extracted.path,
                title: extracted.title,
                named_unix_ms: ts_ms,
                order: 0,
            });
        }
    }

    let (archive_key, archived_mentions) = match (delta.archive_anchor, delta.archived_replies) {
        (Some(anchor), Some(replies)) => {
            let mut extracted_all = Vec::new();
            for (ts_ms, reply_text) in replies {
                for extracted in extract_reply_file_mentions(&reply_text) {
                    extracted_all.push(RawMention {
                        path: extracted.path,
                        title: extracted.title,
                        named_unix_ms: ts_ms,
                        order: 0,
                    });
                }
            }
            (Some((archive_digest, anchor)), extracted_all)
        }
        (Some(anchor), None) => (Some((archive_digest, anchor)), prior_archived_mentions),
        (None, _) => (None, Vec::new()),
    };

    let mut combined = Vec::with_capacity(archived_mentions.len() + live_mentions.len());
    let mut order: u64 = 0;
    for m in archived_mentions.iter().chain(live_mentions.iter()) {
        order = order.saturating_add(1);
        combined.push(RawMention {
            path: m.path.clone(),
            title: m.title.clone(),
            named_unix_ms: m.named_unix_ms,
            order,
        });
    }

    // The stamps do not tell when an unreadable archive part can be read again,
    // so without that part the archive is read anew next time.
    let (final_stamp, archive_key) = if delta.archive_readable {
        let stamp = stamp.or_else(|| FileStamp::of_omp_session(path));
        (stamp, archive_key)
    } else {
        (None, None)
    };
    if let Ok(mut guard) = OMP_CACHE.lock() {
        guard.insert(
            path.to_path_buf(),
            CachedOmpSession {
                stamp: final_stamp,
                session_id: delta.session_id.clone(),
                archive_key,
                archived_mentions,
                live_prefix: delta.live_prefix,
                live_mentions,
                combined: combined.clone(),
            },
        );
    }

    Ok((delta.session_id, combined))
}

/// List agent-named files for a Claude Code or Codex conversation.
pub(crate) fn list_files_for_external(
    format: ExternalFormat,
    path: &Path,
    reported_session_id: Option<&str>,
    extra: &[ExtraFileMention],
    guest_root: Option<&Path>,
    before: Option<&str>,
    limit: Option<u32>,
) -> Result<AgentFilesPage, TranscriptError> {
    let (session_id, mentions) = cached_mentions(path, FileStamp::of_path, || {
        super::external::read_assistant_replies(format, path, reported_session_id)
    })?;
    Ok(build_page(
        &session_id,
        &mentions,
        extra,
        guest_root,
        before,
        limit,
    ))
}

fn cached_mentions<S, F>(
    path: &Path,
    stamp_of: S,
    read_replies: F,
) -> Result<(String, Vec<RawMention>), TranscriptError>
where
    S: Fn(&Path) -> Option<FileStamp>,
    F: FnOnce() -> Result<(String, Vec<(u64, String)>), TranscriptError>,
{
    let stamp = stamp_of(path);
    if let Some(stamp) = stamp {
        if let Ok(mut guard) = CACHE.lock() {
            if let Some(hit) = guard.get(path, stamp) {
                return Ok(hit);
            }
        }
    }

    #[cfg(test)]
    TRANSCRIPT_READ_COUNT.set(TRANSCRIPT_READ_COUNT.get() + 1);
    let (session_id, replies) = read_replies()?;
    let mut mentions = Vec::new();
    let mut order: u64 = 0;
    for (ts_ms, reply_text) in replies {
        for extracted in extract_reply_file_mentions(&reply_text) {
            order = order.saturating_add(1);
            mentions.push(RawMention {
                path: extracted.path,
                title: extracted.title,
                named_unix_ms: ts_ms,
                order,
            });
        }
    }

    if let Some(stamp) = stamp.or_else(|| stamp_of(path)) {
        if let Ok(mut guard) = CACHE.lock() {
            guard.insert(
                path.to_path_buf(),
                CachedSession {
                    stamp,
                    session_id: session_id.clone(),
                    mentions: mentions.clone(),
                },
            );
        }
    }

    Ok((session_id, mentions))
}

/// Deterministic, restart-stable item id for `(conversation_id, path)`.
pub(crate) fn stable_file_id(conversation_id: &str, path: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"herdr-agent-file-v1\0");
    hasher.update(conversation_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(path.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(3 + 24);
    out.push_str("af_");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in &digest[..12] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Whether `path` can be opened by a guest whose canonical project root is
/// `root`, matching `guest_gate::resolve_guest_path` + `fs.read_file`.
pub(crate) fn guest_openable_size(root: &Path, path: &Path) -> Option<u64> {
    let canonical = fs::canonicalize(path).ok()?;
    if !canonical.starts_with(root) {
        return None;
    }
    let meta = fs::metadata(&canonical).ok()?;
    if !meta.is_file() {
        return None;
    }
    Some(meta.len())
}

fn build_page(
    conversation_id: &str,
    transcript_mentions: &[RawMention],
    extra: &[ExtraFileMention],
    guest_root: Option<&Path>,
    before: Option<&str>,
    limit: Option<u32>,
) -> AgentFilesPage {
    // Deduplicate by normalized path; newest mention wins.
    let mut latest: HashMap<PathBuf, RawMention> = HashMap::new();
    let mut max_order = transcript_mentions
        .iter()
        .map(|m| m.order)
        .max()
        .unwrap_or(0);

    for mention in transcript_mentions {
        insert_if_newer(&mut latest, mention.clone());
    }
    for extra_mention in extra {
        let Some(normalized) = normalize_local_image_path(&extra_mention.path.to_string_lossy())
        else {
            continue;
        };
        max_order = max_order.saturating_add(1);
        insert_if_newer(
            &mut latest,
            RawMention {
                path: normalized,
                title: extra_mention.title.clone(),
                named_unix_ms: extra_mention.named_unix_ms,
                order: max_order,
            },
        );
    }

    let mut deduped: Vec<RawMention> = latest.into_values().collect();
    // Newest first; deterministic tie-breakers.
    deduped.sort_by(|a, b| {
        b.named_unix_ms
            .cmp(&a.named_unix_ms)
            .then_with(|| b.order.cmp(&a.order))
            .then_with(|| a.path.cmp(&b.path))
    });

    let cursor = before.and_then(parse_cursor);
    // Where the page after the cursor begins. Looked up before files a guest
    // cannot open are left out, so a cursor file that is gone keeps its place.
    let mut after_cursor = None;
    let mut items: Vec<AgentFileItem> = Vec::with_capacity(deduped.len());
    for mention in deduped {
        let id = stable_file_id(conversation_id, &mention.path);
        let listed = if let Some(root) = guest_root {
            guest_openable_size(root, &mention.path).map(|len| (true, Some(len)))
        } else {
            match fs::metadata(&mention.path) {
                Ok(meta) if meta.is_file() => Some((true, Some(meta.len()))),
                _ => Some((false, None)),
            }
        };
        if cursor.is_some_and(|(_, cursor_id)| cursor_id == id) {
            after_cursor = Some(items.len() + usize::from(listed.is_some()));
        }
        let Some((exists, size)) = listed else {
            continue;
        };

        let (kind, mime) = classify_file(&mention.path);
        let path_str = mention.path.to_string_lossy().into_owned();
        let title = mention
            .title
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| default_title(&mention.path));

        items.push(AgentFileItem {
            id,
            title,
            path: path_str,
            kind,
            mime: mime.to_owned(),
            size,
            named_unix_ms: mention.named_unix_ms,
            exists,
        });
    }

    let revision = compute_revision(&items);
    let page_limit = limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT) as usize;

    let start_idx = match cursor {
        Some((cursor_ms, cursor_id)) => after_cursor.unwrap_or_else(|| {
            items
                .iter()
                .position(|item| {
                    item.named_unix_ms < cursor_ms
                        || (item.named_unix_ms == cursor_ms && item.id.as_str() > cursor_id)
                })
                .unwrap_or(items.len())
        }),
        None => 0,
    };

    let end_idx = start_idx.saturating_add(page_limit).min(items.len());
    let has_more = end_idx < items.len();
    let page_files = items[start_idx..end_idx].to_vec();
    let next_before = if has_more {
        page_files
            .last()
            .map(|last| format!("{}:{}", last.named_unix_ms, last.id))
    } else {
        None
    };

    AgentFilesPage {
        files: page_files,
        revision,
        before: next_before,
    }
}

fn insert_if_newer(map: &mut HashMap<PathBuf, RawMention>, candidate: RawMention) {
    match map.get_mut(&candidate.path) {
        Some(existing) => {
            if candidate.named_unix_ms > existing.named_unix_ms
                || (candidate.named_unix_ms == existing.named_unix_ms
                    && candidate.order >= existing.order)
            {
                *existing = candidate;
            }
        }
        None => {
            map.insert(candidate.path.clone(), candidate);
        }
    }
}

fn parse_cursor(raw: &str) -> Option<(u64, &str)> {
    let (ms, id) = raw.split_once(':')?;
    let ms = ms.parse::<u64>().ok()?;
    if id.is_empty() {
        return None;
    }
    Some((ms, id))
}

fn compute_revision(items: &[AgentFileItem]) -> u64 {
    if items.is_empty() {
        return 0;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"herdr-agent-files-rev-v1\0");
    for item in items {
        hasher.update(item.id.as_bytes());
        hasher.update(b"\0");
        hasher.update(item.title.as_bytes());
        hasher.update(b"\0");
        hasher.update(item.path.as_bytes());
        hasher.update(b"\0");
        hasher.update(item.named_unix_ms.to_le_bytes());
        hasher.update([u8::from(item.exists)]);
        if let Some(size) = item.size {
            hasher.update([1u8]);
            hasher.update(size.to_le_bytes());
        } else {
            hasher.update([0u8]);
        }
    }
    let digest = hasher.finalize();
    let rev = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    if rev == 0 {
        1
    } else {
        rev
    }
}

fn default_title(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

/// Classify a file into one of the closed `AgentFileKind` values and a closed
/// MIME string (falling back to `"application/octet-stream"`).
pub(crate) fn classify_file(path: &Path) -> (AgentFileKind, &'static str) {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        // Image
        Some("png") => (AgentFileKind::Image, "image/png"),
        Some("jpg" | "jpeg") => (AgentFileKind::Image, "image/jpeg"),
        Some("gif") => (AgentFileKind::Image, "image/gif"),
        Some("webp") => (AgentFileKind::Image, "image/webp"),
        Some("svg") => (AgentFileKind::Image, "image/svg+xml"),
        Some("bmp") => (AgentFileKind::Image, "image/bmp"),
        Some("ico") => (AgentFileKind::Image, "image/x-icon"),
        Some("tif" | "tiff") => (AgentFileKind::Image, "image/tiff"),
        Some("avif") => (AgentFileKind::Image, "image/avif"),
        Some("heic") => (AgentFileKind::Image, "image/heic"),
        Some("heif") => (AgentFileKind::Image, "image/heif"),
        // PDF
        Some("pdf") => (AgentFileKind::Pdf, "application/pdf"),
        // Sheet
        Some("csv") => (AgentFileKind::Sheet, "text/csv"),
        Some("tsv") => (AgentFileKind::Sheet, "text/tab-separated-values"),
        Some("xlsx") => (
            AgentFileKind::Sheet,
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ),
        Some("xls") => (AgentFileKind::Sheet, "application/vnd.ms-excel"),
        Some("ods") => (
            AgentFileKind::Sheet,
            "application/vnd.oasis.opendocument.spreadsheet",
        ),
        Some("numbers") => (AgentFileKind::Sheet, "application/vnd.apple.numbers"),
        // Document
        Some("docx") => (
            AgentFileKind::Document,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ),
        Some("doc") => (AgentFileKind::Document, "application/msword"),
        Some("odt") => (
            AgentFileKind::Document,
            "application/vnd.oasis.opendocument.text",
        ),
        Some("rtf") => (AgentFileKind::Document, "application/rtf"),
        Some("pages") => (AgentFileKind::Document, "application/vnd.apple.pages"),
        // Slides
        Some("pptx") => (
            AgentFileKind::Slides,
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        ),
        Some("ppt") => (AgentFileKind::Slides, "application/vnd.ms-powerpoint"),
        Some("odp") => (
            AgentFileKind::Slides,
            "application/vnd.oasis.opendocument.presentation",
        ),
        Some("key") => (AgentFileKind::Slides, "application/vnd.apple.keynote"),
        // Audio
        Some("mp3") => (AgentFileKind::Audio, "audio/mpeg"),
        Some("wav") => (AgentFileKind::Audio, "audio/wav"),
        Some("ogg" | "oga") => (AgentFileKind::Audio, "audio/ogg"),
        Some("opus") => (AgentFileKind::Audio, "audio/opus"),
        Some("flac") => (AgentFileKind::Audio, "audio/flac"),
        Some("m4a") => (AgentFileKind::Audio, "audio/mp4"),
        Some("aac") => (AgentFileKind::Audio, "audio/aac"),
        Some("weba") => (AgentFileKind::Audio, "audio/webm"),
        // Video
        Some("mp4" | "m4v") => (AgentFileKind::Video, "video/mp4"),
        Some("webm") => (AgentFileKind::Video, "video/webm"),
        Some("mov") => (AgentFileKind::Video, "video/quicktime"),
        Some("mkv") => (AgentFileKind::Video, "video/x-matroska"),
        Some("avi") => (AgentFileKind::Video, "video/x-msvideo"),
        Some("ogv") => (AgentFileKind::Video, "video/ogg"),
        // Page
        Some("html" | "htm") => (AgentFileKind::Page, "text/html"),
        Some("xhtml") => (AgentFileKind::Page, "application/xhtml+xml"),
        // Text & code
        Some("txt" | "log") => (AgentFileKind::Text, "text/plain"),
        Some("md" | "markdown") => (AgentFileKind::Text, "text/markdown"),
        Some("json" | "jsonl" | "ndjson") => (AgentFileKind::Text, "application/json"),
        Some("xml") => (AgentFileKind::Text, "application/xml"),
        Some("yaml" | "yml") => (AgentFileKind::Text, "application/yaml"),
        Some("toml") => (AgentFileKind::Text, "application/toml"),
        Some("css" | "scss" | "less") => (AgentFileKind::Text, "text/css"),
        Some("js" | "mjs" | "cjs" | "jsx") => (AgentFileKind::Text, "text/javascript"),
        Some("ts" | "tsx") => (AgentFileKind::Text, "text/typescript"),
        Some(
            "ini" | "cfg" | "conf" | "sh" | "bash" | "zsh" | "py" | "rs" | "swift" | "go" | "java"
            | "kt" | "c" | "h" | "cpp" | "hpp" | "cc" | "cs" | "rb" | "php" | "sql" | "vue"
            | "svelte" | "diff" | "patch" | "env" | "dockerfile" | "makefile",
        ) => (AgentFileKind::Text, "text/plain"),
        // Archive
        Some("zip") => (AgentFileKind::Archive, "application/zip"),
        Some("tar") => (AgentFileKind::Archive, "application/x-tar"),
        Some("gz" | "tgz") => (AgentFileKind::Archive, "application/gzip"),
        Some("bz2") => (AgentFileKind::Archive, "application/x-bzip2"),
        Some("xz") => (AgentFileKind::Archive, "application/x-xz"),
        Some("zst") => (AgentFileKind::Archive, "application/zstd"),
        Some("7z") => (AgentFileKind::Archive, "application/x-7z-compressed"),
        Some("rar") => (AgentFileKind::Archive, "application/vnd.rar"),
        _ => (AgentFileKind::Other, "application/octet-stream"),
    }
}

// ---------------------------------------------------------------------------
// Reply text extraction (reuses inline_images path normalization & structure)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExtractedMention {
    pub(crate) path: PathBuf,
    pub(crate) title: Option<String>,
}

/// Extract local file paths referenced in an assistant reply's Markdown text:
/// - Markdown images `![alt](dest)`
/// - Markdown links `[label](dest)` (stripping `#fragment` line anchors)
/// - HTML `<img src="dest">` and `<a href="dest">`
/// - Single-path inline code spans `` `/abs/path/file.ext` ``
/// - Bare local paths `/abs/path/file.ext` and `file:///abs/path/file.ext`
///
/// Fenced code blocks, indented code blocks, and HTML comments are skipped.
pub(crate) fn extract_reply_file_mentions(markdown: &str) -> Vec<ExtractedMention> {
    if !markdown.contains('/') && !markdown.contains('\\') {
        return Vec::new();
    }
    let bytes = markdown.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0;

    let mut blocks = Blocks::default();
    // Where the block of text that is being read ends. No mention leaves it, and
    // the state below is about it.
    let mut text_end = 0;
    let mut in_html = false;
    let mut spans = CodeSpans::default();

    while i < len {
        if i == text_end {
            let kind = blocks.enter(bytes, i, &mut text_end);
            if kind == BlockKind::NoText {
                i = text_end;
                continue;
            }
            in_html = kind == BlockKind::Html;
            spans.reset();
        }

        let text = &markdown[..text_end];
        if let Some(next) = blocks.skip_html_text(bytes, text_end, i, in_html, true) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'`' if !in_html => {
                if let Some(content) = spans.advance(text.as_bytes(), &mut i) {
                    if let Some(path) = extract_single_code_span_path(&text[content]) {
                        out.push(ExtractedMention { path, title: None });
                    }
                }
            }
            b'!' if !in_html && bytes[i + 1..].starts_with(b"[") && !is_escaped(bytes, i) => {
                if let Some((label, dest, next)) = parse_markdown_link_or_image(text, i + 1) {
                    if let Some(path) = normalize_link_dest(dest, false) {
                        let title = clean_label_title(label, &path);
                        out.push(ExtractedMention { path, title });
                    }
                    i = next;
                    continue;
                }
                i += 1;
            }
            b'[' if !in_html && !is_escaped(bytes, i) => {
                if let Some((label, dest, next)) = parse_markdown_link_or_image(text, i) {
                    if let Some(path) = normalize_link_dest(dest, true) {
                        let title = clean_label_title(label, &path);
                        out.push(ExtractedMention { path, title });
                    }
                    i = next;
                    continue;
                }
                i += 1;
            }
            b'<' if in_html || !is_escaped(bytes, i) => {
                if let Some((mention, next)) = parse_html_file_tag(text, i) {
                    if let Some(mention) = mention {
                        out.push(mention);
                    }
                    i = next;
                    continue;
                }
                i += 1;
            }
            b'f' | b'F'
                if is_bare_path_boundary(bytes, i, in_html)
                    && markdown[i..].len() > 7
                    && starts_with_ascii_case_insensitive(&markdown[i..], "file://") =>
            {
                let end = scan_bare_token_end(text.as_bytes(), i);
                let token = strip_trailing_punctuation(&markdown[i..end]);
                if let Some(path) = normalize_link_dest(token, true) {
                    out.push(ExtractedMention { path, title: None });
                }
                i = end.max(i + 1);
            }
            b'/' if is_bare_path_boundary(bytes, i, in_html) => {
                let end = scan_bare_token_end(text.as_bytes(), i);
                let token = strip_trailing_punctuation(&markdown[i..end]);
                if let Some(path) = normalize_bare_path(token) {
                    out.push(ExtractedMention { path, title: None });
                }
                i = end.max(i + 1);
            }
            _ => {
                i += 1;
            }
        }
    }

    out
}

fn normalize_link_dest(raw: &str, strip_fragment: bool) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_DEST_LEN {
        return None;
    }
    let cleaned = if strip_fragment {
        strip_url_fragment(trimmed)
    } else {
        trimmed
    };
    normalize_local_image_path(cleaned)
}

fn strip_url_fragment(s: &str) -> &str {
    let without_hash = match s.find('#') {
        Some(idx) => &s[..idx],
        None => s,
    };
    if starts_with_ascii_case_insensitive(without_hash, "file://") {
        match without_hash.find('?') {
            Some(idx) => &without_hash[..idx],
            None => without_hash,
        }
    } else {
        without_hash
    }
}

fn extract_single_code_span_path(inner: &str) -> Option<PathBuf> {
    let trimmed = inner.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_DEST_LEN
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return None;
    }
    if trimmed.len() > 7 && starts_with_ascii_case_insensitive(trimmed, "file://") {
        return normalize_link_dest(trimmed, true);
    }
    normalize_bare_path(trimmed)
}

fn normalize_bare_path(token: &str) -> Option<PathBuf> {
    // After a scheme, as in `https://host/file.pdf`, `//` starts a host name.
    if !token.starts_with('/')
        || token.starts_with("//")
        || token.len() < 4
        || token.len() > MAX_DEST_LEN
    {
        return None;
    }
    let path = normalize_local_image_path(token)?;
    // Require at least two normal components (e.g. `/dir/file.ext`) and a
    // plausible file extension so slash commands (`/init`) or API routes
    // (`/api/v1/users`) are never mistaken for files.
    let mut normal_count = 0usize;
    for comp in path.components() {
        if matches!(comp, std::path::Component::Normal(_)) {
            normal_count += 1;
        }
    }
    if normal_count < 2 {
        return None;
    }
    if !has_plausible_file_extension(&path) {
        return None;
    }
    Some(path)
}

fn has_plausible_file_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    if ext.is_empty() || ext.len() > 12 {
        return false;
    }
    ext.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn clean_label_title(label: &str, path: &Path) -> Option<String> {
    let trimmed = label.trim().trim_matches('`').trim();
    if trimmed.is_empty() {
        return None;
    }
    // If the label is literally the full path or a file:// URL, let the
    // filename be used as the title instead.
    if trimmed == path.to_string_lossy()
        || (trimmed.len() > 7 && starts_with_ascii_case_insensitive(trimmed, "file://"))
    {
        return None;
    }
    let collapsed: String = trimmed
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(MAX_TITLE_CHARS)
        .collect();
    (!collapsed.is_empty()).then_some(collapsed)
}

/// Whether a bare path can start at `pos`. An HTML block has no code spans, so
/// backticks are plain text in there.
fn is_bare_path_boundary(bytes: &[u8], pos: usize, in_html: bool) -> bool {
    if pos == 0 || (in_html && matches!(bytes[pos - 1], b'>' | b'`')) {
        return true;
    }
    matches!(
        bytes[pos - 1],
        b' ' | b'\t'
            | b'\n'
            | b'\r'
            | b'('
            | b'['
            | b'{'
            | b'"'
            | b'\''
            | b'='
            | b':'
            | b';'
            | b','
            | b'*'
            | b'_'
    )
}

fn scan_bare_token_end(bytes: &[u8], start: usize) -> usize {
    let limit = (start + MAX_DEST_LEN).min(bytes.len());
    let mut i = start;
    while i < limit {
        let b = bytes[i];
        if b.is_ascii_whitespace()
            || matches!(
                b,
                b'<' | b'>' | b'"' | b'\'' | b'`' | b'[' | b']' | b'{' | b'}'
            )
        {
            break;
        }
        i += 1;
    }
    // Never stop inside a multi-byte UTF-8 sequence when capped at `limit`.
    while i < bytes.len() && (bytes[i] & 0xC0) == 0x80 {
        i += 1;
    }
    i
}

fn strip_trailing_punctuation(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim_end_matches(['.', ',', ':', ';', '!', '?', ')', ']']);
        if trimmed.len() == s.len() {
            return s;
        }
        s = trimmed;
    }
}

/// Parse `[label](dest)` starting at `[` (`open_bracket`).
/// Returns `(label, dest, next_byte_index)`.
fn parse_markdown_link_or_image(
    markdown: &str,
    open_bracket: usize,
) -> Option<(&str, &str, usize)> {
    let bytes = markdown.as_bytes();
    if bytes.get(open_bracket) != Some(&b'[') {
        return None;
    }
    let label_limit = (open_bracket + 1 + 512).min(bytes.len());
    let mut depth = 1usize;
    let mut j = open_bracket + 1;
    let mut close_bracket = None;
    while j < label_limit {
        match bytes[j] {
            b'\\' if j + 1 < label_limit => j += 2,
            b'\n' => return None,
            b'[' => {
                depth += 1;
                j += 1;
            }
            b']' => {
                depth -= 1;
                if depth == 0 {
                    close_bracket = Some(j);
                    break;
                }
                j += 1;
            }
            _ => j += 1,
        }
    }
    let close_bracket = close_bracket?;
    if bytes.get(close_bracket + 1) != Some(&b'(') {
        return None;
    }
    let mut pos = close_bracket + 2;
    let dest_limit = (pos + MAX_DEST_LEN).min(bytes.len());
    while pos < dest_limit && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos >= dest_limit {
        return None;
    }

    let (dest, after_dest) = if bytes[pos] == b'<' {
        let start = pos + 1;
        let mut k = start;
        while k < dest_limit && bytes[k] != b'>' && bytes[k] != b'\n' {
            k += 1;
        }
        if k >= dest_limit || bytes[k] != b'>' {
            return None;
        }
        (&markdown[start..k], k + 1)
    } else {
        let start = pos;
        let mut k = start;
        let mut paren_depth = 0usize;
        while k < dest_limit {
            match bytes[k] {
                b'\n' | b'\r' | b' ' | b'\t' => break,
                b'(' => {
                    paren_depth += 1;
                    k += 1;
                }
                b')' => {
                    if paren_depth == 0 {
                        break;
                    }
                    paren_depth -= 1;
                    k += 1;
                }
                _ => k += 1,
            }
        }
        if k >= dest_limit {
            return None;
        }
        (&markdown[start..k], k)
    };

    // Scan to closing `)` (allowing optional title).
    let mut k = after_dest;
    while k < dest_limit && bytes[k] != b')' && bytes[k] != b'\n' {
        k += 1;
    }
    if k >= dest_limit || bytes[k] != b')' {
        return None;
    }
    let label = &markdown[open_bracket + 1..close_bracket];
    Some((label, dest, k + 1))
}

/// Parse a URI autolink, `<img src="...">` or `<a href="...">` starting at `<`.
fn parse_html_file_tag(markdown: &str, start: usize) -> Option<(Option<ExtractedMention>, usize)> {
    let bytes = markdown.as_bytes();
    let rest = &bytes[start..];
    if let Some(len) = uri_autolink(rest) {
        let mention = normalize_link_dest(&markdown[start + 1..start + len - 1], true)
            .map(|path| ExtractedMention { path, title: None });
        return Some((mention, start + len));
    }
    let (attr_name, tag_prefix_len) = if rest.len() > 5
        && rest[..4].eq_ignore_ascii_case(b"<img")
        && rest[4].is_ascii_whitespace()
    {
        ("src", 4)
    } else if rest.len() > 3
        && rest[..2].eq_ignore_ascii_case(b"<a")
        && rest[2].is_ascii_whitespace()
    {
        ("href", 2)
    } else {
        return None;
    };

    let end = start + html_tag_len(rest)? - 1;
    let tag_inner = &markdown[start + tag_prefix_len..end];
    // A missing destination still consumes the tag: a title is not another file.
    let mention = extract_html_attr(tag_inner, attr_name)
        .and_then(|dest| normalize_link_dest(&dest, true))
        .map(|path| {
            let title =
                extract_html_attr(tag_inner, "alt").and_then(|alt| clean_label_title(&alt, &path));
            ExtractedMention { path, title }
        });
    Some((mention, end + 1))
}

fn extract_html_attr(tag_inner: &str, name: &str) -> Option<String> {
    let bytes = tag_inner.as_bytes();
    let nbytes = name.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_')
        {
            i += 1;
        }
        let key = &bytes[key_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let val = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            let slice = &tag_inner[val_start..i];
            if i < bytes.len() {
                i += 1;
            }
            slice
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
                i += 1;
            }
            &tag_inner[val_start..i]
        };
        if key.eq_ignore_ascii_case(nbytes) {
            return Some(val.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_transcript::tests::{call, text, Fixture};
    use serde_json::json;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "herdr-agent-files-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn write_file_bytes(path: &Path, data: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(path, data).expect("write fixture file");
    }

    #[test]
    fn omp_newest_mention_wins_stable_id_deleted_file_and_exclusions() {
        let dir = temp_dir("omp-core");
        let report = dir.join("shop-report.pdf");
        let chart = dir.join("orders.png");
        let table = dir.join("orders.csv");
        let user_upload = dir.join("user-upload.pdf");
        let tool_output = dir.join("tool-output.pdf");
        let thinking_file = dir.join("thinking.pdf");
        let fenced_file = dir.join("example.pdf");

        write_file_bytes(&report, b"%PDF-1.4\nhello");
        write_file_bytes(&chart, b"\x89PNG\r\n\x1a\npngdata");
        write_file_bytes(&table, b"a,b\n1,2\n");
        write_file_bytes(&user_upload, b"%PDF-1.4\nuser");
        write_file_bytes(&tool_output, b"%PDF-1.4\ntool");
        write_file_bytes(&thinking_file, b"%PDF-1.4\nthink");
        write_file_bytes(&fenced_file, b"%PDF-1.4\nfenced");

        let mut fx = Fixture::new("omp-agent-files");
        // User turn mentioning user attachment — must NEVER be listed.
        fx.user(&format!(
            "Please inspect [my file]({})",
            user_upload.display()
        ));
        // Assistant turn with thinking + tool call + reply text (including fenced code).
        fx.assistant_at(
            vec![
                json!({"type": "thinking", "thinking": format!("Let me check {}", thinking_file.display())}),
                call("c1", "read", None, json!({"path": tool_output.display().to_string()})),
                text(&format!(
                    "Draft ready: [Old Title]({}) and ![Orders Chart]({}).\n\n```\n{}\n```",
                    report.display(),
                    chart.display(),
                    fenced_file.display(),
                )),
            ],
            "toolUse",
            2_000,
        );
        // Tool output naming a file — must NEVER be listed.
        fx.push(json!({
            "type": "message",
            "message": {
                "role": "toolResult",
                "toolCallId": "c1",
                "toolName": "read",
                "isError": false,
                "content": [{"type": "text", "text": format!("Wrote {}", tool_output.display())}],
                "timestamp": 2_500u64,
            }
        }));
        // Newer assistant reply re-mentioning report.pdf + naming orders.csv.
        fx.assistant_at(
            vec![text(&format!(
                "Updated [Shop Report]({}) and exported `{}`.",
                report.display(),
                table.display(),
            ))],
            "stop",
            5_000,
        );

        let page1 = list_files_for_omp(&fx.path, None, &[], None, None, None).expect("list omp");
        assert_eq!(page1.files.len(), 3, "{:?}", page1.files);
        // Newest first: orders.csv & shop-report.pdf at 5000 (orders.csv mentioned second in reply),
        // then orders.png at 2000.
        assert_eq!(page1.files[0].path, table.to_string_lossy());
        assert_eq!(page1.files[0].kind, AgentFileKind::Sheet);
        assert_eq!(page1.files[0].mime, "text/csv");
        assert_eq!(page1.files[0].named_unix_ms, 5_000);
        assert!(page1.files[0].exists);
        assert_eq!(page1.files[0].size, Some(8));

        // Newest mention wins for shop-report.pdf (title updated, timestamp 5000).
        assert_eq!(page1.files[1].path, report.to_string_lossy());
        assert_eq!(page1.files[1].title, "Shop Report");
        assert_eq!(page1.files[1].kind, AgentFileKind::Pdf);
        assert_eq!(page1.files[1].mime, "application/pdf");
        assert_eq!(page1.files[1].named_unix_ms, 5_000);
        assert!(page1.files[1].exists);

        assert_eq!(page1.files[2].path, chart.to_string_lossy());
        assert_eq!(page1.files[2].title, "Orders Chart");
        assert_eq!(page1.files[2].kind, AgentFileKind::Image);
        assert_eq!(page1.files[2].named_unix_ms, 2_000);

        // Unchanged conversation costs zero transcript reads.
        let reads_before = transcript_read_count_for_test();
        let page_cached =
            list_files_for_omp(&fx.path, None, &[], None, None, None).expect("cached list");
        assert_eq!(transcript_read_count_for_test(), reads_before);
        assert_eq!(page_cached, page1);

        // Stable ID after a restart (simulated by clearing the in-memory cache).
        let report_id_before = page1.files[1].id.clone();
        if let Ok(mut guard) = CACHE.lock() {
            guard.entries.clear();
            guard.order.clear();
        }
        let page_after_restart =
            list_files_for_omp(&fx.path, None, &[], None, None, None).expect("after restart");
        assert_eq!(page_after_restart.files[1].id, report_id_before);

        // Moved / deleted file flips exists to false and clears size.
        fs::remove_file(&chart).expect("delete chart");
        let page_after_delete =
            list_files_for_omp(&fx.path, None, &[], None, None, None).expect("after delete");
        let chart_item = page_after_delete
            .files
            .iter()
            .find(|f| f.path == chart.to_string_lossy())
            .expect("deleted file stays listed");
        assert!(!chart_item.exists);
        assert_eq!(chart_item.size, None);

        // Pagination with limit=2 and before cursor.
        let p_a = list_files_for_omp(&fx.path, None, &[], None, None, Some(2)).expect("page a");
        assert_eq!(p_a.files.len(), 2);
        assert!(p_a.before.is_some());
        let p_b = list_files_for_omp(&fx.path, None, &[], None, p_a.before.as_deref(), Some(2))
            .expect("page b");
        assert_eq!(p_b.files.len(), 1);
        assert_eq!(p_b.files[0].path, chart.to_string_lossy());
        assert!(p_b.before.is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn omp_new_topic_is_isolated_from_main_conversation() {
        let dir = temp_dir("omp-topic");
        let main_file = dir.join("main-plan.md");
        let topic_file = dir.join("topic-slides.pptx");
        write_file_bytes(&main_file, b"# main");
        write_file_bytes(&topic_file, b"PK\x03\x04slides");

        let mut main_fx = Fixture::new("omp-topic-main");
        main_fx.assistant_at(
            vec![text(&format!("Main doc: {}", main_file.display()))],
            "stop",
            1_000,
        );

        // Create a topic child session beside the main session file.
        let topic_dir = main_fx.path.with_extension("");
        fs::create_dir_all(&topic_dir).expect("topic dir");
        let topic_path = topic_dir.join("topic-1.jsonl");
        let topic_lines = [
            json!({
                "type": "session",
                "version": 3,
                "id": "topic-session-1",
                "timestamp": "2026-12-27T10:00:00Z",
                "cwd": dir.to_string_lossy(),
            }),
            json!({
                "type": "message",
                "id": "ta1",
                "parentId": null,
                "timestamp": "2026-12-27T10:01:00Z",
                "message": {
                    "role": "assistant",
                    "timestamp": 2_000u64,
                    "content": [{"type": "text", "text": format!("Deck: [Launch Deck]({})", topic_file.display())}]
                }
            }),
        ];
        fs::write(
            &topic_path,
            topic_lines
                .iter()
                .map(|v| serde_json::to_string(v).expect("json"))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        )
        .expect("write topic session");

        // Record topic spawn lifecycle entry in main session.
        main_fx.push(json!({
            "type": "custom",
            "id": "spawn1",
            "parentId": "a1",
            "timestamp": "2026-12-27T10:00:00Z",
            "customType": "vibe-session-lifecycle",
            "data": {
                "version": 1,
                "ownerId": "owner",
                "parentSessionId": "sess-1",
                "scope": "topics",
                "action": "spawn",
                "cli": "good",
                "agent": "task",
                "id": "topic-1",
                "title": "Launch",
                "createdAt": 1_500,
                "childSessionFile": "topic-1.jsonl",
            }
        }));

        let main_page =
            list_files_for_omp(&main_fx.path, None, &[], None, None, None).expect("main");
        assert_eq!(main_page.files.len(), 1);
        assert_eq!(main_page.files[0].path, main_file.to_string_lossy());

        let topic_page = list_files_for_omp(&main_fx.path, Some("topic-1"), &[], None, None, None)
            .expect("topic");
        assert_eq!(topic_page.files.len(), 1);
        assert_eq!(topic_page.files[0].path, topic_file.to_string_lossy());
        assert_eq!(topic_page.files[0].kind, AgentFileKind::Slides);
        assert_eq!(topic_page.files[0].title, "Launch Deck");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn claude_and_codex_sessions_extract_reply_files_only() {
        let dir = temp_dir("claude-codex");
        let ok_pdf = dir.join("summary.pdf");
        let ok_page = dir.join("index.html");
        let secret_tool = dir.join("tool-secret.txt");
        let user_att = dir.join("user-att.png");
        write_file_bytes(&ok_pdf, b"%PDF-1.4\n");
        write_file_bytes(&ok_page, b"<html></html>");
        write_file_bytes(&secret_tool, b"secret");
        write_file_bytes(&user_att, b"\x89PNG\r\n\x1a\n");

        // Invented Claude Code JSONL
        let claude_path = dir.join("claude-sess-1.jsonl");
        let claude_lines = [
            json!({
                "type": "user",
                "uuid": "u1",
                "parentUuid": null,
                "sessionId": "claude-sess-1",
                "timestamp": "2026-12-27T12:00:00.000Z",
                "message": {"role": "user", "content": format!("Check {}", user_att.display())}
            }),
            json!({
                "type": "assistant",
                "uuid": "a1",
                "parentUuid": "u1",
                "sessionId": "claude-sess-1",
                "timestamp": "2026-12-27T12:01:00.000Z",
                "message": {
                    "role": "assistant",
                    "content": [
                        {"type": "thinking", "thinking": format!("internal {}", secret_tool.display())},
                        {"type": "tool_use", "id": "tu1", "name": "Read", "input": {"file_path": secret_tool.display().to_string()}},
                        {"type": "text", "text": format!("See [Summary](file://{}#page=1).", ok_pdf.display())}
                    ]
                }
            }),
            json!({
                "type": "user",
                "uuid": "u2",
                "parentUuid": "a1",
                "sessionId": "claude-sess-1",
                "timestamp": "2026-12-27T12:01:05.000Z",
                "message": {
                    "role": "user",
                    "content": [{"type": "tool_result", "tool_use_id": "tu1", "content": format!("Read {}", secret_tool.display())}]
                }
            }),
            json!({
                "type": "assistant",
                "uuid": "a2",
                "parentUuid": "u2",
                "sessionId": "claude-sess-1",
                "timestamp": "2026-12-27T12:02:00.000Z",
                "message": {
                    "role": "assistant",
                    "content": [{"type": "text", "text": format!("Web page ready at {}", ok_page.display())}]
                }
            }),
        ];
        fs::write(
            &claude_path,
            claude_lines
                .iter()
                .map(|v| serde_json::to_string(v).expect("json"))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        )
        .expect("write claude");

        let claude_page = list_files_for_external(
            ExternalFormat::Claude,
            &claude_path,
            Some("claude-sess-1"),
            &[],
            None,
            None,
            None,
        )
        .expect("claude files");
        assert_eq!(claude_page.files.len(), 2, "{:?}", claude_page.files);
        assert_eq!(claude_page.files[0].path, ok_page.to_string_lossy());
        assert_eq!(claude_page.files[0].kind, AgentFileKind::Page);
        assert_eq!(claude_page.files[1].path, ok_pdf.to_string_lossy());
        assert_eq!(claude_page.files[1].title, "Summary");

        // Invented Codex JSONL
        let codex_path = dir.join("rollout-codex-1.jsonl");
        let codex_lines = [
            json!({
                "timestamp": "2026-12-27T13:00:00.000Z",
                "type": "session_meta",
                "payload": {"id": "codex-sess-1", "cwd": dir.to_string_lossy()}
            }),
            json!({
                "timestamp": "2026-12-27T13:00:10.000Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{"type": "input_text", "text": format!("User sent {}", user_att.display())}]
                }
            }),
            json!({
                "timestamp": "2026-12-27T13:00:20.000Z",
                "type": "response_item",
                "payload": {
                    "type": "function_call_output",
                    "call_id": "call-1",
                    "output": format!("output: {}", secret_tool.display())
                }
            }),
            json!({
                "timestamp": "2026-12-27T13:01:00.000Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": format!("Built [Shop Report]({}).", ok_pdf.display())}]
                }
            }),
        ];
        fs::write(
            &codex_path,
            codex_lines
                .iter()
                .map(|v| serde_json::to_string(v).expect("json"))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        )
        .expect("write codex");

        let codex_page = list_files_for_external(
            ExternalFormat::Codex,
            &codex_path,
            Some("codex-sess-1"),
            &[],
            None,
            None,
            None,
        )
        .expect("codex files");
        assert_eq!(codex_page.files.len(), 1, "{:?}", codex_page.files);
        assert_eq!(codex_page.files[0].path, ok_pdf.to_string_lossy());
        assert_eq!(codex_page.files[0].title, "Shop Report");
        // Different conversation -> different id for the same file path.
        assert_ne!(codex_page.files[0].id, claude_page.files[1].id);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guest_filter_keeps_only_openable_files_inside_root() {
        let dir = temp_dir("guest-root");
        let root = dir.join("project");
        let outside = dir.join("outside");
        let inside_file = root.join("report.pdf");
        let missing_inside = root.join("gone.pdf");
        let outside_file = outside.join("secret.pdf");
        write_file_bytes(&inside_file, b"%PDF-1.4\nok");
        write_file_bytes(&outside_file, b"%PDF-1.4\nsecret");

        let canon_root = fs::canonicalize(&root).expect("canon root");
        let mut fx = Fixture::new("omp-guest-filter");
        fx.assistant_at(
            vec![text(&format!(
                "Files: {} {} {}",
                outside_file.display(),
                missing_inside.display(),
                inside_file.display(),
            ))],
            "stop",
            1_000,
        );

        let owner = list_files_for_omp(&fx.path, None, &[], None, None, None).expect("owner");
        assert_eq!(owner.files.len(), 3);

        let guest =
            list_files_for_omp(&fx.path, None, &[], Some(&canon_root), None, None).expect("guest");
        assert_eq!(guest.files.len(), 1, "{:?}", guest.files);
        assert_eq!(guest.files[0].path, inside_file.to_string_lossy());
        assert!(guest.files[0].exists);
        assert_ne!(guest.revision, owner.revision);

        // Files named in one reply share its time. When the last file of a page
        // is deleted, the next page still goes on right behind it.
        let many: Vec<PathBuf> = (0..8).map(|n| root.join(format!("part-{n}.txt"))).collect();
        for path in &many {
            write_file_bytes(path, b"part");
        }
        let named: Vec<String> = many.iter().map(|p| p.display().to_string()).collect();
        fx.assistant_at(vec![text(&named.join(" "))], "stop", 2_000);
        let guest_page = |before: Option<&str>, limit: u32| {
            list_files_for_omp(&fx.path, None, &[], Some(&canon_root), before, Some(limit))
                .expect("guest page")
        };
        let all: Vec<String> = guest_page(None, 50)
            .files
            .into_iter()
            .map(|file| file.path)
            .collect();
        assert_eq!(all.len(), 9);
        for shown in 1..=many.len() {
            let cursor = guest_page(None, shown as u32).before.expect("more files");
            let last_shown = Path::new(&all[shown - 1]);
            fs::remove_file(last_shown).unwrap();
            let rest: Vec<String> = guest_page(Some(&cursor), 50)
                .files
                .into_iter()
                .map(|file| file.path)
                .collect();
            write_file_bytes(last_shown, b"part");
            assert_eq!(rest, all[shown..], "after {}", last_shown.display());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    /// A lone backtick in one item of a quoted list must not hide the file that
    /// the next item names.
    #[test]
    fn code_spans_in_quoted_lists_end_with_their_item_for_files_too() {
        for markdown in [
            "> 1. Press the ` key\n> 2. [report](/tmp/a.pdf)\n> 3. Press ` again",
            "> - Press the ` key\n> - [report](/tmp/a.pdf)\n> - Press ` again",
            "> > 1. Press the ` key\n> > 2. [report](/tmp/a.pdf)\n> > 3. Press ` again",
            "> 1. Step:\n>\n>    Press the ` key\n> 2. [report](/tmp/a.pdf)\n> 3. Press ` again",
            "> ```\n> ls\n\n[report](/tmp/a.pdf)",
        ] {
            let paths: Vec<PathBuf> = extract_reply_file_mentions(markdown)
                .into_iter()
                .map(|mention| mention.path)
                .collect();
            assert_eq!(paths, [PathBuf::from("/tmp/a.pdf")], "{markdown:?}");
        }
    }

    #[test]
    fn extract_reply_file_mentions_handles_non_ascii_at_every_offset_without_panic() {
        // Real-world triggers from Finding 1: em dash, curly apostrophe, umlauts,
        // CJK, emoji, combining marks, RTL, and half-finished Markdown.
        let direct_cases = [
            ("file — check /tmp/a.txt", Some("/tmp/a.txt")),
            ("fails — and note /tmp/b.txt", Some("/tmp/b.txt")),
            ("field\u{2019}s defaults /tmp/c.txt", Some("/tmp/c.txt")),
            (
                "f\u{00fc}nf \u{00c4}nderungen /tmp/d.txt",
                Some("/tmp/d.txt"),
            ),
            ("`中文路径/a.txt`", None),
            ("[中文标签](/tmp/e.txt)", Some("/tmp/e.txt")),
            ("file🚀/tmp/f.txt", None),
            ("filee\u{0301}a\u{0300} /tmp/g.txt", Some("/tmp/g.txt")),
            ("مرحبا /tmp/h.txt שלום", Some("/tmp/h.txt")),
            ("[unclosed(file://中文", None),
            ("`unclosed file://中文", None),
            ("<img src=\"file://中文", None),
            ("<!-- unclosed file://中文", None),
            ("![alt](file://中文", None),
        ];
        for (input, expected_path) in direct_cases {
            let mentions = extract_reply_file_mentions(input);
            if let Some(expected) = expected_path {
                assert!(
                    mentions.iter().any(|m| m.path == Path::new(expected)),
                    "expected {expected} in {mentions:?} for input {input:?}"
                );
            }
        }

        // Sweep multi-byte samples at every offset 0..=12 after `f`, `F`, `file:`,
        // `file:/`, `file://`, links `[...]`, and code spans `` `...` ``.
        let samples = [
            "—",
            "ä",
            "ü",
            "中文",
            "🚀",
            "e\u{0301}",
            "مرحبا",
            "\u{2019}",
        ];
        let prefixes = ["f", "F", "file:", "file:/", "file://"];
        for sample in samples {
            for offset in 0..=12usize {
                let pad = "a".repeat(offset);
                for prefix in prefixes {
                    let s = format!("{prefix}{pad}{sample} /tmp/ok.txt");
                    let mentions = extract_reply_file_mentions(&s);
                    assert!(
                        mentions.iter().any(|m| m.path == Path::new("/tmp/ok.txt")),
                        "missing /tmp/ok.txt for {s:?}"
                    );
                }
                let code_span = format!("`{pad}{sample}/file.txt` /tmp/ok.txt");
                let mentions = extract_reply_file_mentions(&code_span);
                assert!(mentions.iter().any(|m| m.path == Path::new("/tmp/ok.txt")));

                let link = format!("[{pad}{sample}](/tmp/ok.txt#L1)");
                let mentions = extract_reply_file_mentions(&link);
                assert!(mentions.iter().any(|m| m.path == Path::new("/tmp/ok.txt")));

                let link_frag = format!("[label]({pad}{sample}#frag) /tmp/ok.txt");
                let mentions = extract_reply_file_mentions(&link_frag);
                assert!(mentions.iter().any(|m| m.path == Path::new("/tmp/ok.txt")));
            }
        }

        // Over-long bare token and link destination (> MAX_DEST_LEN = 4096) with
        // a multi-byte UTF-8 character straddling byte 4096.
        for pad_len in 4090..=4098 {
            let long_bare = format!("/tmp/{}中文.txt /tmp/after.txt", "a".repeat(pad_len));
            let mentions = extract_reply_file_mentions(&long_bare);
            assert!(mentions
                .iter()
                .any(|m| m.path == Path::new("/tmp/after.txt")));

            let long_link = format!("[x](/tmp/{}中文.txt) /tmp/after.txt", "a".repeat(pad_len));
            let mentions = extract_reply_file_mentions(&long_link);
            assert!(mentions
                .iter()
                .any(|m| m.path == Path::new("/tmp/after.txt")));
        }
    }

    #[test]
    fn r2_f5_omp_append_reads_only_new_records_and_archive_once() {
        use std::io::Write as _;

        let dir = std::env::temp_dir().join(format!(
            "herdr-r2-f5-omp-inc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let session_path = dir.join("sess-r2-f5.jsonl");
        let archive_dir = dir.join("sess-r2-f5").join("archive");
        fs::create_dir_all(&archive_dir).unwrap();

        // Build archive part-0001.jsonl with 10 assistant replies.
        let mut arch_buf = String::new();
        arch_buf.push_str(
            r#"{"type":"session","version":3,"id":"sess-r2-f5","timestamp":"2026-12-28T01:00:00Z","cwd":"/tmp"}"#,
        );
        arch_buf.push('\n');
        let mut parent = "null".to_string();
        for i in 0..10 {
            let id = format!("arch-a{i}");
            let ts = 1_735_347_600_000u64 + (i as u64) * 1000;
            arch_buf.push_str(&format!(
                r#"{{"type":"message","id":"{id}","parentId":{parent},"timestamp":"2026-12-28T01:00:00Z","message":{{"role":"assistant","content":[{{"type":"text","text":"Archived /tmp/r2-f5-arch-{i}.txt"}}],"stopReason":"stop","timestamp":{ts}}}}}"#
            ));
            arch_buf.push('\n');
            parent = format!("\"{id}\"");
        }
        fs::write(archive_dir.join("part-0001.jsonl"), &arch_buf).unwrap();

        // Build live session file referencing archive part 1 + 20 live assistant replies.
        let mut live_buf = String::new();
        live_buf.push_str(
            r#"{"type":"session","version":3,"id":"sess-r2-f5","timestamp":"2026-12-28T01:01:00Z","cwd":"/tmp"}"#,
        );
        live_buf.push('\n');
        live_buf.push_str(
            r#"{"type":"custom","id":"seg1","parentId":null,"timestamp":"2026-12-28T01:01:00Z","customType":"session-archive-segment","data":{"part":1,"reparentedLinks":[{"entryId":"live-a0","originalParentId":"arch-a9"}]}}"#,
        );
        live_buf.push('\n');
        let mut live_parent = "\"seg1\"".to_string();
        for i in 0..20 {
            let id = format!("live-a{i}");
            let ts = 1_735_347_700_000u64 + (i as u64) * 1000;
            live_buf.push_str(&format!(
                r#"{{"type":"message","id":"{id}","parentId":{live_parent},"timestamp":"2026-12-28T01:01:00Z","message":{{"role":"assistant","content":[{{"type":"text","text":"Live /tmp/r2-f5-live-{i}.txt"}}],"stopReason":"stop","timestamp":{ts}}}}}"#
            ));
            live_buf.push('\n');
            live_parent = format!("\"{id}\"");
        }
        fs::write(&session_path, &live_buf).unwrap();

        // Initial read: all 30 files (10 archived + 20 live).
        super::super::RECORD_READS.set(0);
        let first = list_files_for_omp(&session_path, None, &[], None, None, None).unwrap();
        let initial_reads = super::super::RECORD_READS.get();
        assert_eq!(first.files.len(), 30);
        assert!(
            initial_reads >= 30,
            "initial read should read all 30 replies, got {initial_reads}"
        );

        // Append 1 new assistant reply: must read ONLY the 1 new record (0 archive reads).
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(&session_path)
                .unwrap();
            writeln!(
                f,
                r#"{{"type":"message","id":"live-a20","parentId":"live-a19","timestamp":"2026-12-28T01:02:00Z","message":{{"role":"assistant","content":[{{"type":"text","text":"Appended /tmp/r2-f5-live-20.txt"}}],"stopReason":"stop","timestamp":1735347800000}}}}"#
            )
            .unwrap();
        }
        super::super::RECORD_READS.set(0);
        let second = list_files_for_omp(&session_path, None, &[], None, None, None).unwrap();
        let append_reads = super::super::RECORD_READS.get();
        assert_eq!(second.files.len(), 31);
        assert!(
            second
                .files
                .iter()
                .any(|f| f.path == "/tmp/r2-f5-arch-0.txt"),
            "archived files must remain present"
        );
        assert!(
            second
                .files
                .iter()
                .any(|f| f.path == "/tmp/r2-f5-live-20.txt"),
            "newly appended file must be present"
        );
        assert!(
            append_reads <= 1,
            "appending 1 assistant reply must read at most 1 record (no archive/history re-read), read {append_reads}"
        );

        // Append 1 user turn (non-assistant): must read 0 records.
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(&session_path)
                .unwrap();
            writeln!(
                f,
                r#"{{"type":"message","id":"live-u1","parentId":"live-a20","timestamp":"2026-12-28T01:02:05Z","message":{{"role":"user","content":"thanks","timestamp":1735347805000}}}}"#
            )
            .unwrap();
        }
        super::super::RECORD_READS.set(0);
        let third = list_files_for_omp(&session_path, None, &[], None, None, None).unwrap();
        let user_reads = super::super::RECORD_READS.get();
        assert_eq!(third.files.len(), 31);
        assert_eq!(
            user_reads, 0,
            "appending a user turn must read 0 assistant records, read {user_reads}"
        );

        // A part that cannot be read for a moment must not leave its files out for good.
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt as _;

            let part = archive_dir.join("part-0001.jsonl");
            let allow = |mode| {
                fs::set_permissions(&part, fs::Permissions::from_mode(mode)).unwrap();
            };
            arch_buf.push('\n');
            fs::write(&part, &arch_buf).unwrap();
            allow(0o000);
            // Root reads any file. Take that right (CAP_DAC_OVERRIDE and
            // CAP_DAC_READ_SEARCH) from this thread for one read.
            let mut header = [0x2008_0522_u32, 0];
            let mut caps = [0_u32; 6];
            let mut call = |number, caps: &mut [u32; 6]| unsafe {
                libc::syscall(number, header.as_mut_ptr(), caps.as_mut_ptr())
            };
            assert_eq!(call(libc::SYS_capget, &mut caps), 0);
            let effective = caps[0];
            caps[0] &= !0b110;
            assert_eq!(call(libc::SYS_capset, &mut caps), 0);
            let without_part = list_files_for_omp(&session_path, None, &[], None, None, None);
            caps[0] = effective;
            assert_eq!(call(libc::SYS_capset, &mut caps), 0);
            assert_eq!(without_part.unwrap().files.len(), 21);

            allow(0o644);
            let again = list_files_for_omp(&session_path, None, &[], None, None, None).unwrap();
            assert_eq!(again.files.len(), 31);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_f5_rewrite_same_record_numbers_does_not_return_stale_mentions() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-r2-f5-rewrite-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let session_path = dir.join("sess-rewrite.jsonl");

        // Initial file: 2 assistant replies (record numbers 0 and 1).
        let v1 = concat!(
            r#"{"type":"session","version":3,"id":"sess-rewrite","timestamp":"2026-12-28T01:00:00Z","cwd":"/tmp"}"#,
            "\n",
            r#"{"type":"message","id":"old-0","parentId":null,"timestamp":"2026-12-28T01:00:01Z","message":{"role":"assistant","content":[{"type":"text","text":"Old /tmp/r2-f5-old-0.txt"}],"stopReason":"stop","timestamp":1735347601000}}"#,
            "\n",
            r#"{"type":"message","id":"old-1","parentId":"old-0","timestamp":"2026-12-28T01:00:02Z","message":{"role":"assistant","content":[{"type":"text","text":"Old /tmp/r2-f5-old-1.txt"}],"stopReason":"stop","timestamp":1735347602000}}"#,
            "\n",
        );
        fs::write(&session_path, v1).unwrap();
        let first = list_files_for_omp(&session_path, None, &[], None, None, None).unwrap();
        let first_paths: Vec<&str> = first.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            first_paths,
            vec!["/tmp/r2-f5-old-1.txt", "/tmp/r2-f5-old-0.txt"]
        );

        // Rewrite the file with completely different entries at the same record numbers 0, 1, plus 2.
        let v2 = concat!(
            r#"{"type":"session","version":3,"id":"sess-rewrite","timestamp":"2026-12-28T01:05:00Z","cwd":"/tmp"}"#,
            "\n",
            r#"{"type":"message","id":"new-0","parentId":null,"timestamp":"2026-12-28T01:05:01Z","message":{"role":"assistant","content":[{"type":"text","text":"New /tmp/r2-f5-new-0.txt"}],"stopReason":"stop","timestamp":1735347901000}}"#,
            "\n",
            r#"{"type":"message","id":"new-1","parentId":"new-0","timestamp":"2026-12-28T01:05:02Z","message":{"role":"assistant","content":[{"type":"text","text":"New /tmp/r2-f5-new-1.txt"}],"stopReason":"stop","timestamp":1735347902000}}"#,
            "\n",
            r#"{"type":"message","id":"new-2","parentId":"new-1","timestamp":"2026-12-28T01:05:03Z","message":{"role":"assistant","content":[{"type":"text","text":"New /tmp/r2-f5-new-2.txt"}],"stopReason":"stop","timestamp":1735347903000}}"#,
            "\n",
        );
        fs::write(&session_path, v2).unwrap();

        let second = list_files_for_omp(&session_path, None, &[], None, None, None).unwrap();
        let second_paths: Vec<&str> = second.files.iter().map(|f| f.path.as_str()).collect();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            second_paths,
            vec![
                "/tmp/r2-f5-new-2.txt",
                "/tmp/r2-f5-new-1.txt",
                "/tmp/r2-f5-new-0.txt",
            ],
            "rewritten file with same record numbers must not keep stale mentions"
        );
    }

    #[test]
    fn r2_f5_stale_archive_anchor_between_locks_retries_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-r2-f5-stale-anchor-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let session_path = dir.join("sess-stale-anchor.jsonl");
        let archive_dir = dir.join("sess-stale-anchor").join("archive");
        fs::create_dir_all(&archive_dir).unwrap();

        let arch = concat!(
            r#"{"type":"session","version":3,"id":"sess-stale-anchor","timestamp":"2026-12-28T01:00:00Z","cwd":"/tmp"}"#,
            "\n",
            r#"{"type":"message","id":"arch-0","parentId":null,"timestamp":"2026-12-28T01:00:01Z","message":{"role":"assistant","content":[{"type":"text","text":"Arch /tmp/r2-f5-stale-arch.txt"}],"stopReason":"stop","timestamp":1735347601000}}"#,
            "\n",
        );
        fs::write(archive_dir.join("part-0001.jsonl"), arch).unwrap();

        let live_with_archive = concat!(
            r#"{"type":"session","version":3,"id":"sess-stale-anchor","timestamp":"2026-12-28T01:01:00Z","cwd":"/tmp"}"#,
            "\n",
            r#"{"type":"custom","id":"seg1","parentId":null,"timestamp":"2026-12-28T01:01:00Z","customType":"session-archive-segment","data":{"part":1,"reparentedLinks":[{"entryId":"live-0","originalParentId":"arch-0"}]}}"#,
            "\n",
            r#"{"type":"message","id":"live-0","parentId":"seg1","timestamp":"2026-12-28T01:01:01Z","message":{"role":"assistant","content":[{"type":"text","text":"Live /tmp/r2-f5-stale-live0.txt"}],"stopReason":"stop","timestamp":1735347701000}}"#,
            "\n",
        );
        fs::write(&session_path, live_with_archive).unwrap();

        let rewrite_path = session_path.clone();
        let mut fired = false;
        let delta = super::super::read_omp_assistant_replies_incremental_with_hook(
            &session_path,
            &super::super::LiveBranchPrefix::default(),
            None,
            &mut || {
                if !fired {
                    fired = true;
                    // Rewrite the live file completely between lock 1 and lock 2,
                    // removing `seg1` and `live-0` so the old `from_rec` is stale.
                    let replaced = concat!(
                        r#"{"type":"session","version":3,"id":"sess-stale-anchor","timestamp":"2026-12-28T01:02:00Z","cwd":"/tmp"}"#,
                        "\n",
                        r#"{"type":"message","id":"fresh-0","parentId":null,"timestamp":"2026-12-28T01:02:01Z","message":{"role":"assistant","content":[{"type":"text","text":"Fresh /tmp/r2-f5-fresh-only.txt"}],"stopReason":"stop","timestamp":1735347801000}}"#,
                        "\n",
                    );
                    fs::write(&rewrite_path, replaced).unwrap();
                }
            },
        )
        .expect("mismatch between locks must retry cleanly");

        assert!(fired, "test hook must have fired before second lock");
        assert!(delta.archive_anchor.is_none());
        assert!(delta.archived_replies.is_none());
        assert_eq!(delta.new_live_replies.len(), 1);
        assert!(delta.new_live_replies[0]
            .1
            .contains("/tmp/r2-f5-fresh-only.txt"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn literal_openers_do_not_hide_files() {
        for text in [
            "<https://example.test/Rubik's_Cube> has [report](/tmp/report.pdf) and <https://example.test/Rubik's_Cube>",
            "Runs when i <n, output /tmp/report.pdf -> done",
            "Runs when i <a and b, output /tmp/report.pdf -> done",
            "Runs when i <img width, output [report](/tmp/report.pdf) -> done",
            "<title> is now set from config.\n\nSee [report](/tmp/report.pdf)",
            "<title> is now set from config.\n\nSee [report](/tmp/report.pdf)\n\nIt renders `<title>Foo</title>` now.",
            "<title> is now set from config.\n\nSee [report](/tmp/report.pdf)\n\n```html\n<title>Foo</title>\n```",
            "<script> is now set from config.\n\nSee [report](/tmp/report.pdf)\n\nIt renders ``<script>Foo</script>`` now.",
            "Set the page <title> from config.\n\nSee [report](/tmp/report.pdf)",
            "Removed the <?php opener.\n\nSee [report](/tmp/report.pdf)",
            "Removed the <script> tag. See [report](/tmp/report.pdf)",
            "Removed <![CDATA[ here. See [report](/tmp/report.pdf)",
            "Ignore <?php /tmp/no.pdf ?> but show [report](/tmp/report.pdf)",
        ] {
            let mentions = extract_reply_file_mentions(text);
            let paths: Vec<_> = mentions.iter().map(|m| m.path.as_path()).collect();
            assert_eq!(paths, [Path::new("/tmp/report.pdf")], "{text}");
        }
    }

    #[test]
    fn files_after_raw_blocks_and_escaped_ticks_remain_visible() {
        for text in [
            "<style>\nbody {}\n\n* { margin: 0 }\n\np { background: url(\"/tmp/no.png\") }\n</style>\n\n[p](/tmp/p.pdf)",
            "<textarea>\n\n```\n</textarea>\n\n[p](/tmp/p.pdf)",
            "- step\n  - nested\n\n    <script>\n\n    x = \"<img src='/tmp/no.png'>\"\n    </script>\n\n[p](/tmp/p.pdf)",
            r"\` [p](/tmp/p.pdf) `",
        ] {
            let mentions = extract_reply_file_mentions(text);
            let paths: Vec<_> = mentions.iter().map(|m| m.path.as_path()).collect();
            assert_eq!(paths, [Path::new("/tmp/p.pdf")], "{text}");
        }
    }

    #[test]
    fn raw_closers_decide_which_files_are_visible() {
        for text in [
            "<textarea>\n\n```\n</textarea>\n\n[p](/tmp/p.pdf)\n\n```sh\nls /tmp/no.txt\n```\n",
            "<textarea> text\n\n```\n</textarea>\n\n[p](/tmp/p.pdf)\n\n```\n/tmp/no.txt\n```",
            "<title> in prose\n\n[p](/tmp/p.pdf)\n\n```html\n<title>x</title>\n/tmp/no.txt",
        ] {
            let mentions = extract_reply_file_mentions(text);
            let paths: Vec<_> = mentions.iter().map(|m| m.path.as_path()).collect();
            assert_eq!(paths, [Path::new("/tmp/p.pdf")], "{text}");
        }
    }

    #[test]
    fn paths_in_html_blocks_are_listed_as_they_are_shown() {
        for (text, shown) in [
            (
                "<details>\n<summary>Files</summary>\n/w/a.pdf\n</details>",
                &["/w/a.pdf"][..],
            ),
            ("<p>/w/a.pdf</p>", &["/w/a.pdf"]),
            // Markdown links and code spans are plain text in there.
            ("<p>[/w/a.pdf](/w/b.pdf)</p>", &["/w/a.pdf", "/w/b.pdf"]),
            (
                "<table>\n<tr><td>[<a href=\"/w/a.pdf\">a</a>](https://x.y/no.pdf)</td></tr>\n</table>",
                &["/w/a.pdf"],
            ),
            (
                "<p>[<img src=\"/w/a.png\">](/w/b.png)</p>",
                &["/w/a.png", "/w/b.png"],
            ),
            (
                "<div>\n![a](file:///w/a.png) [b]( /w/b.pdf )\n</div>",
                &["/w/a.png", "/w/b.pdf"],
            ),
            (
                "<details>\n<summary>Files</summary>\n- `/w/a.pdf`\n- `file:///w/b.pdf`\n</details>",
                &["/w/a.pdf", "/w/b.pdf"],
            ),
            ("<div>\n<!-- `/w/no.pdf` -->\n`/w/a.pdf`\n</div>", &["/w/a.pdf"]),
            // The line of a closing tag starts an HTML block of its own.
            (
                "<title>\n\n</title>\n[a](/w/a.pdf)\n\n[b](/w/b.pdf)",
                &["/w/a.pdf", "/w/b.pdf"],
            ),
            (
                "<iframe>\n/w/no.pdf\n</iframe>\n[a](file:///w/a.pdf)\n<a href='/w/b.pdf'>b</a>",
                &["/w/a.pdf", "/w/b.pdf"],
            ),
        ] {
            let mentions = extract_reply_file_mentions(text);
            let paths: Vec<_> = mentions.iter().filter_map(|m| m.path.to_str()).collect();
            assert_eq!(paths, shown, "{text}");
        }
    }

    #[test]
    fn file_autolinks_are_not_tags_and_attributes_are_not_mentions() {
        let mentions = extract_reply_file_mentions(
            r#"See <file:///tmp/report.pdf> <a title="/tmp/no.pdf">text</a> <img title="/tmp/no.png"> <file:///tmp/next.pdf#part> <https://example.test/no.pdf>"#,
        );
        let paths: Vec<_> = mentions.iter().map(|m| m.path.as_path()).collect();
        assert_eq!(
            paths,
            [Path::new("/tmp/report.pdf"), Path::new("/tmp/next.pdf")]
        );
    }

    /// The same block rules as for pictures: an HTML block has tags but no
    /// Markdown, and nothing in one block hides or joins text of the next.
    #[test]
    fn mentions_follow_html_blocks() {
        let paths = |reply: &str| -> Vec<String> {
            extract_reply_file_mentions(reply)
                .into_iter()
                .map(|mention| mention.path.to_string_lossy().into_owned())
                .collect()
        };
        assert_eq!(
            paths(
                "<div>\n[no](/w/no) <a href=\"/w/tag.pdf\">yes</a>\n</div>\n\n[yes](/w/after.md)"
            ),
            ["/w/tag.pdf", "/w/after.md"]
        );
        assert_eq!(
            paths("Text <!-- open\n\n[report](/w/report.pdf)"),
            ["/w/report.pdf"]
        );
        assert_eq!(
            paths("<div>\n<!--\n\n<img src='/w/no.png'> -->\n<script> /w/no.txt </script><a href='/w/yes.pdf'>ok</a>"),
            ["/w/yes.pdf"]
        );
        assert_eq!(
            paths("<!-- [no](/w/no.md)\n\n[no](/w/no2.md) -->\n[yes](/w/yes.md)"),
            ["/w/yes.md"]
        );
        assert_eq!(
            paths("- [open\n- item](/w/no) [yes](/w/yes.md)"),
            ["/w/yes.md"]
        );
    }

    #[test]
    fn r2_f5_random_differential_matches_fresh_read() {
        use std::io::Write as _;

        let base = std::env::temp_dir().join(format!(
            "herdr-r2-f5-diff-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let sessions_root = base.join("sessions");
        let mut dir_idx = 0usize;
        let first_dir = sessions_root.join(format!("--dir-{dir_idx}--"));
        fs::create_dir_all(&first_dir).unwrap();
        let file_name = "2026-12-28T01-00-00-000Z_sess-diff.jsonl";
        let mut cur_path = first_dir.join(file_name);
        let initial_path = cur_path.clone();

        let header = r#"{"type":"session","version":3,"id":"sess-diff","timestamp":"2026-12-28T01:00:00Z","cwd":"/tmp"}"#;
        let mut live_lines: Vec<(String, String)> = Vec::new(); // (id, json_line)
        let mut archive_part_num: u32 = 0;
        let mut next_id: u64 = 1;
        let mut ts: u64 = 1_735_347_600_000;
        let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_rand = || -> u64 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        let write_live = |path: &Path, lines: &[(String, String)]| {
            let mut out = String::from(header);
            out.push('\n');
            for (_, line) in lines {
                out.push_str(line);
                out.push('\n');
            }
            fs::write(path, out).unwrap();
        };
        write_live(&cur_path, &live_lines);

        for step in 0..240usize {
            let op = next_rand() % 10;
            ts += 1000;
            match op {
                0..=3 => {
                    // Append assistant reply naming a file.
                    let id = format!("a-{next_id}");
                    next_id += 1;
                    let parent = live_lines
                        .last()
                        .map(|(pid, _)| format!("\"{pid}\""))
                        .unwrap_or_else(|| "null".to_string());
                    let file_num = next_rand() % 12;
                    let line = format!(
                        r#"{{"type":"message","id":"{id}","parentId":{parent},"timestamp":"2026-12-28T01:00:00Z","message":{{"role":"assistant","content":[{{"type":"text","text":"Step {step} /tmp/r2-f5-diff-{file_num}.txt"}}],"stopReason":"stop","timestamp":{ts}}}}}"#
                    );
                    let mut f = fs::OpenOptions::new().append(true).open(&cur_path).unwrap();
                    writeln!(f, "{line}").unwrap();
                    live_lines.push((id, line));
                }
                4..=5 => {
                    // Append user turn.
                    let id = format!("u-{next_id}");
                    next_id += 1;
                    let parent = live_lines
                        .last()
                        .map(|(pid, _)| format!("\"{pid}\""))
                        .unwrap_or_else(|| "null".to_string());
                    let line = format!(
                        r#"{{"type":"message","id":"{id}","parentId":{parent},"timestamp":"2026-12-28T01:00:00Z","message":{{"role":"user","content":"continue {step}","timestamp":{ts}}}}}"#
                    );
                    let mut f = fs::OpenOptions::new().append(true).open(&cur_path).unwrap();
                    writeln!(f, "{line}").unwrap();
                    live_lines.push((id, line));
                }
                6 if live_lines.len() >= 3 => {
                    // Compaction + archive: move prefix into archive/part-NNNN.jsonl and rewrite live file.
                    archive_part_num += 1;
                    let split = live_lines.len() / 2;
                    let archived_slice: Vec<(String, String)> = live_lines.drain(..split).collect();
                    let last_archived_id = archived_slice.last().unwrap().0.clone();
                    let first_kept_id = live_lines[0].0.clone();

                    let arch_dir = cur_path.with_extension("").join("archive");
                    fs::create_dir_all(&arch_dir).unwrap();
                    let arch_path = arch_dir.join(format!("part-{archive_part_num:04}.jsonl"));
                    write_live(&arch_path, &archived_slice);

                    let seg_id = format!("seg-{archive_part_num}-{next_id}");
                    next_id += 1;
                    let seg_line = format!(
                        r#"{{"type":"custom","id":"{seg_id}","parentId":null,"timestamp":"2026-12-28T01:00:00Z","customType":"session-archive-segment","data":{{"part":{archive_part_num},"reparentedLinks":[{{"entryId":"{first_kept_id}","originalParentId":"{last_archived_id}"}}]}}}}"#
                    );
                    // Reparent first kept line to seg_id.
                    let old_parent_pat = format!(r#""parentId":"{last_archived_id}""#);
                    let new_parent_pat = format!(r#""parentId":"{seg_id}""#);
                    live_lines[0].1 = live_lines[0].1.replace(&old_parent_pat, &new_parent_pat);
                    live_lines.insert(0, (seg_id, seg_line));
                    write_live(&cur_path, &live_lines);
                }
                7 => {
                    // Rewind / full rewrite with brand-new branch IDs.
                    live_lines.clear();
                    let count = (next_rand() % 4) as usize;
                    for _ in 0..count {
                        let id = format!("rw-{next_id}");
                        next_id += 1;
                        let parent = live_lines
                            .last()
                            .map(|(pid, _)| format!("\"{pid}\""))
                            .unwrap_or_else(|| "null".to_string());
                        let file_num = next_rand() % 12;
                        ts += 100;
                        let line = format!(
                            r#"{{"type":"message","id":"{id}","parentId":{parent},"timestamp":"2026-12-28T01:00:00Z","message":{{"role":"assistant","content":[{{"type":"text","text":"Rewind /tmp/r2-f5-diff-{file_num}.txt"}}],"stopReason":"stop","timestamp":{ts}}}}}"#
                        );
                        live_lines.push((id, line));
                    }
                    write_live(&cur_path, &live_lines);
                }
                8 => {
                    // `/clear`: append a reset boundary.
                    let id = format!("clr-{next_id}");
                    next_id += 1;
                    let parent = live_lines
                        .last()
                        .map(|(pid, _)| format!("\"{pid}\""))
                        .unwrap_or_else(|| "null".to_string());
                    let line = format!(
                        r#"{{"type":"reset_boundary","id":"{id}","parentId":{parent},"timestamp":"2026-12-28T01:00:00Z"}}"#
                    );
                    let mut f = fs::OpenOptions::new().append(true).open(&cur_path).unwrap();
                    writeln!(f, "{line}").unwrap();
                    live_lines.push((id, line));
                }
                _ => {
                    // `/move` to a sibling folder under `sessions/`.
                    dir_idx += 1;
                    let next_dir = sessions_root.join(format!("--dir-{dir_idx}--"));
                    fs::create_dir_all(&next_dir).unwrap();
                    let next_path = next_dir.join(file_name);
                    fs::rename(&cur_path, &next_path).unwrap();
                    let old_own = cur_path.with_extension("");
                    if old_own.is_dir() {
                        fs::rename(&old_own, next_path.with_extension("")).unwrap();
                    }
                    cur_path = next_path;
                }
            }

            let resolved =
                super::super::omp_path::resolve_omp_session_path_or_original(&initial_path);
            let cached = list_files_for_omp(&resolved, None, &[], None, None, None).unwrap();

            // A read from an empty cache; the incremental entry goes back afterwards, so an
            // error that builds up over several steps shows too.
            let incremental = OMP_CACHE.lock().unwrap().entries.remove(&resolved);
            let fresh = list_files_for_omp(&resolved, None, &[], None, None, None).unwrap();
            if let Some(entry) = incremental {
                OMP_CACHE.lock().unwrap().insert(resolved.clone(), entry);
            }
            let summary = |page: &AgentFilesPage| -> Vec<(String, String, u64)> {
                page.files
                    .iter()
                    .map(|f| (f.path.clone(), f.title.clone(), f.named_unix_ms))
                    .collect()
            };
            assert_eq!(
                summary(&cached),
                summary(&fresh),
                "step {step} (op={op}): cached list diverged from fresh read"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }
}
