//! The topics of an omp session, read from its session file. omp records each
//! topic it spawns as a `vibe-session-lifecycle` custom entry with
//! `scope: "topics"`, `action: "spawn"`, the topic `id` and its
//! `childSessionFile` (`<id>.jsonl`, in the directory named after the session
//! file, beside the session's subagents); `retitled` entries carry later
//! titles. The listing never asks the agent, so it is the same whether or not
//! the agent can be reached.
//!
//! A session file normally grows, but omp can also rewrite the whole file
//! under the same session header (for example on `/shake`, pruning, or
//! compaction). Each file's scan is therefore remembered with both the offset
//! it reached and a hash of the bytes just before that offset; a file that
//! shrank, whose session header changed, or whose tail hash no longer matches
//! is scanned again from the start.
//!
//! A first scan reads the whole file, and a host's session files add up to
//! gigabytes. So the main loop only asks [`known_topic_sessions`], which reads
//! a bounded amount, and what the scans learned is saved beside the session
//! ([`save_scans`]), so a restarted or updated server continues from there.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead as _, BufReader, Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};

use crate::api::schema::AgentTopicSession;

const LIFECYCLE_TYPE: &str = "vibe-session-lifecycle";
/// Where a session file's header must appear.
const HEADER_BYTES: u64 = 16 * 1024;
/// Session files whose scan is remembered (evicted one-by-one LRU).
const CACHED_SCANS: usize = 256;
/// What the main loop may read of one session file.
#[cfg(unix)]
const MAIN_LOOP_READ_BYTES: u64 = 256 * 1024;
/// Saving again is worth it once this much was read since the last save.
const SAVE_AFTER_BYTES: u64 = 8 * 1024 * 1024;
const SAVE_INTERVAL: Duration = Duration::from_secs(10);
/// Bytes just before `scanned` hashed to detect in-place rewrites under the
/// same session header.
const TAIL_ANCHOR_BYTES: u64 = 4096;
/// Raised when scans saved by an older build must not be continued.
const SAVED_VERSION: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

impl FileStamp {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            dev: meta.dev(),
            #[cfg(unix)]
            ino: meta.ino(),
            #[cfg(unix)]
            ctime: meta.ctime(),
            #[cfg(unix)]
            ctime_nsec: meta.ctime_nsec(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Scan {
    /// The session header line the scan was made under.
    header: Vec<u8>,
    /// Bytes of whole lines read so far.
    scanned: u64,
    /// Hash of the up to `TAIL_ANCHOR_BYTES` bytes ending at `scanned`.
    tail_hash: Option<u64>,
    /// Metadata stamp when the file was fully scanned up to EOF.
    stamp: Option<FileStamp>,
    /// Monotonic recency counter for single-entry LRU eviction.
    last_used: u64,
    /// Topics in spawn order.
    topics: Vec<Topic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Topic {
    id: String,
    title: Option<String>,
    created_unix_ms: Option<u64>,
}

static SCANS: LazyLock<Mutex<HashMap<PathBuf, Scan>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static SCAN_USE_TICK: AtomicU64 = AtomicU64::new(1);

/// Session files being read right now, so concurrent requests for one file
/// share a read instead of each reading it.
static READING: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(|| Mutex::new(HashSet::new()));
static READ_DONE: Condvar = Condvar::new();

struct ReadGuard<'a>(&'a Path);

impl<'a> ReadGuard<'a> {
    fn wait(session: &'a Path) -> Self {
        let mut reading = READING
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while reading.contains(session) {
            reading = READ_DONE
                .wait(reading)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        reading.insert(session.to_path_buf());
        Self(session)
    }

    fn try_now(session: &'a Path) -> Option<Self> {
        let free = READING
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(session.to_path_buf());
        // Never build the guard when the file is taken: dropping it would
        // release the other reader's claim.
        free.then(|| Self(session))
    }
}

impl Drop for ReadGuard<'_> {
    fn drop(&mut self) {
        READING
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(self.0);
        READ_DONE.notify_all();
    }
}

fn next_use_tick() -> u64 {
    SCAN_USE_TICK.fetch_add(1, Ordering::Relaxed)
}

fn evict_lru_if_full(scans: &mut HashMap<PathBuf, Scan>, cap: usize, incoming: &Path) {
    if scans.contains_key(incoming) || scans.len() < cap {
        return;
    }
    if let Some(oldest) = scans
        .iter()
        .min_by_key(|(_, scan)| scan.last_used)
        .map(|(path, _)| path.clone())
    {
        scans.remove(&oldest);
    }
}

/// The topic transcripts of the session in `session`, in spawn order: every
/// topic the session file records whose own session file exists. May read the
/// whole session file, so never call it from the main loop.
pub(crate) fn topic_sessions(session: &Path) -> std::io::Result<Vec<AgentTopicSession>> {
    Ok(with_files(session, scan(session)?))
}

/// [`topic_sessions`] for the main loop: `None` when answering would take
/// reading more than a little of the session file. Only topic control asks,
/// which exists on Unix only.
#[cfg(unix)]
pub(crate) fn known_topic_sessions(
    session: &Path,
) -> std::io::Result<Option<Vec<AgentTopicSession>>> {
    let topics = scan_within(session, &SCANS, CACHED_SCANS, Some(MAIN_LOOP_READ_BYTES))?;
    Ok(topics.map(|topics| with_files(session, topics)))
}

fn with_files(session: &Path, topics: Vec<Topic>) -> Vec<AgentTopicSession> {
    topics
        .into_iter()
        .filter_map(|topic| {
            let path = super::subagents::child_path(session, &topic.id)?;
            path.is_file().then(|| AgentTopicSession {
                topic_id: topic.id,
                path: path.display().to_string(),
                title: topic.title,
                created_unix_ms: topic.created_unix_ms,
            })
        })
        .collect()
}

/// The session file of `session`'s topic `id`, when the session file records
/// that topic.
pub(super) fn topic_session(session: &Path, id: &str) -> Option<PathBuf> {
    scan(session)
        .ok()?
        .iter()
        .any(|topic| topic.id == id)
        .then(|| super::subagents::child_path(session, id))
        .flatten()
}

fn scan(session: &Path) -> std::io::Result<Vec<Topic>> {
    scan_with_capacity(session, &SCANS, CACHED_SCANS)
}

fn scan_with_capacity(
    session: &Path,
    cache: &Mutex<HashMap<PathBuf, Scan>>,
    capacity: usize,
) -> std::io::Result<Vec<Topic>> {
    scan_within(session, cache, capacity, None).map(Option::unwrap_or_default)
}

/// `None` when more than `limit` bytes are unread, or another thread is
/// reading them; never without a limit.
fn scan_within(
    session: &Path,
    cache: &Mutex<HashMap<PathBuf, Scan>>,
    capacity: usize,
    limit: Option<u64>,
) -> std::io::Result<Option<Vec<Topic>>> {
    let meta = match fs::metadata(session) {
        Ok(meta) => meta,
        // omp names a new session's file before its first turn writes it.
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                && session.parent().is_some_and(Path::is_dir) =>
        {
            return Ok(Some(Vec::new()));
        }
        Err(error) => return Err(error),
    };
    let stamp = FileStamp::from_metadata(&meta);
    {
        let mut scans = cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(cached) = scans.get_mut(session) {
            if cached.stamp == Some(stamp) && cached.scanned == stamp.len {
                cached.last_used = next_use_tick();
                return Ok(Some(cached.topics.clone()));
            }
        }
    }

    let _reading = match limit {
        None => ReadGuard::wait(session),
        Some(_) => match ReadGuard::try_now(session) {
            Some(guard) => guard,
            None => return Ok(None),
        },
    };
    let mut file = match File::open(session) {
        Ok(file) => file,
        // omp names a new session's file before its first turn writes it.
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                && session.parent().is_some_and(Path::is_dir) =>
        {
            return Ok(Some(Vec::new()));
        }
        Err(error) => return Err(error),
    };
    let header = session_header(&mut file)?;
    let post_meta = file.metadata()?;
    let len = post_meta.len();
    let post_stamp = FileStamp::from_metadata(&post_meta);
    let previous = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(session)
        .cloned();
    let mut scan = previous
        .filter(|scan| {
            scan.header == header
                && scan.scanned <= len
                && (scan.scanned == 0
                    || scan.tail_hash.is_some_and(|expected| {
                        tail_hash(&mut file, scan.scanned).ok() == Some(expected)
                    }))
        })
        .unwrap_or_else(|| Scan {
            header,
            ..Scan::default()
        });
    let started_at = scan.scanned;
    if limit.is_some_and(|limit| len - started_at > limit) {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(scan.scanned))?;
    let mut reader = BufReader::new(file);
    let lifecycle = memchr::memmem::Finder::new(LIFECYCLE_TYPE);
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = reader.read_until(b'\n', &mut line)?;
        // A last line without its newline is still being written: read it
        // again next time.
        if read == 0 || line.last() != Some(&b'\n') {
            break;
        }
        scan.scanned += read as u64;
        if lifecycle.find(&line).is_some() {
            apply(&mut scan.topics, &line);
        }
    }
    let mut file = reader.into_inner();
    if scan.scanned > 0 && (scan.scanned != started_at || scan.tail_hash.is_none()) {
        scan.tail_hash = Some(tail_hash(&mut file, scan.scanned)?);
    }
    UNSAVED_BYTES.fetch_add(scan.scanned - started_at, Ordering::Relaxed);
    scan.stamp = (scan.scanned == len).then_some(post_stamp);
    scan.last_used = next_use_tick();
    let topics = scan.topics.clone();
    let mut scans = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    evict_lru_if_full(&mut scans, capacity, session);
    scans.insert(session.to_path_buf(), scan);
    Ok(Some(topics))
}

/// One remembered scan as saved. Without its stamp, the file's tail is always
/// looked at again.
#[derive(Debug, Serialize, Deserialize)]
struct SavedScan {
    header: String,
    scanned: u64,
    #[serde(default)]
    tail_hash: Option<u64>,
    topics: Vec<Topic>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SavedScans {
    version: u32,
    files: HashMap<PathBuf, SavedScan>,
}

const SAVED_SCANS_FILE: &str = "topic-scans.json";

/// Where the server keeps its scans; unset outside a server, which then saves
/// nothing.
static SAVED_PATH: OnceLock<PathBuf> = OnceLock::new();
static UNSAVED_BYTES: AtomicU64 = AtomicU64::new(0);
static LAST_SAVE: Mutex<Option<Instant>> = Mutex::new(None);

/// Continue from the scans an earlier server saved, and save to the same file.
pub(crate) fn restore_scans() {
    let path = crate::session::data_dir().join(SAVED_SCANS_FILE);
    if let Some(saved) = load_scans(&path) {
        SCANS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .extend(saved);
    }
    let _ = SAVED_PATH.set(path);
}

fn load_scans(path: &Path) -> Option<HashMap<PathBuf, Scan>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            tracing::warn!(%error, "saved topic scans are unreadable");
            return None;
        }
    };
    // Only a shortcut: whatever cannot be used is read again.
    let saved = serde_json::from_slice::<SavedScans>(&bytes)
        .inspect_err(|error| tracing::warn!(%error, "saved topic scans are damaged"))
        .ok()
        .filter(|saved| saved.version == SAVED_VERSION)?;
    Some(
        saved
            .files
            .into_iter()
            .take(CACHED_SCANS)
            .map(|(session, saved)| {
                let scan = Scan {
                    header: saved.header.into_bytes(),
                    scanned: saved.scanned,
                    tail_hash: saved.tail_hash,
                    topics: saved.topics,
                    ..Scan::default()
                };
                (session, scan)
            })
            .collect(),
    )
}

/// Save the scans once enough was read since the last time. Writes a file, so
/// never call it from the main loop.
pub(crate) fn save_scans() {
    let Some(path) = SAVED_PATH.get() else {
        return;
    };
    if UNSAVED_BYTES.load(Ordering::Relaxed) < SAVE_AFTER_BYTES {
        return;
    }
    // Held through the write, so saves never overlap.
    let Ok(mut last_save) = LAST_SAVE.try_lock() else {
        return;
    };
    if last_save.is_some_and(|at| at.elapsed() < SAVE_INTERVAL) {
        return;
    }
    *last_save = Some(Instant::now());
    UNSAVED_BYTES.store(0, Ordering::Relaxed);
    if let Err(error) = write_scans(path, &SCANS) {
        tracing::warn!(%error, "topic scans were not saved");
    }
}

fn write_scans(path: &Path, cache: &Mutex<HashMap<PathBuf, Scan>>) -> std::io::Result<()> {
    let files = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        // Without a header nothing tells a later server it is the same session.
        .filter(|(_, scan)| !scan.header.is_empty())
        .filter_map(|(session, scan)| {
            let saved = SavedScan {
                header: String::from_utf8(scan.header.clone()).ok()?,
                scanned: scan.scanned,
                tail_hash: scan.tail_hash,
                topics: scan.topics.clone(),
            };
            Some((session.clone(), saved))
        })
        .collect();
    let json = serde_json::to_vec(&SavedScans {
        version: SAVED_VERSION,
        files,
    })?;
    crate::persist::write_private(path, &json)
}

/// Holds `session` as another thread reading it would.
#[cfg(all(test, unix))]
pub(crate) fn hold_reading(session: &Path) -> impl Drop + '_ {
    ReadGuard::wait(session)
}

/// Hash of the up to `TAIL_ANCHOR_BYTES` bytes immediately before `offset`.
fn tail_hash(file: &mut File, offset: u64) -> std::io::Result<u64> {
    use sha2::{Digest as _, Sha256};

    let window = offset.min(TAIL_ANCHOR_BYTES) as usize;
    let start = offset - window as u64;
    file.seek(SeekFrom::Start(start))?;
    let mut buf = [0u8; TAIL_ANCHOR_BYTES as usize];
    file.read_exact(&mut buf[..window])?;
    let digest = Sha256::digest(&buf[..window]);
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    Ok(u64::from_le_bytes(bytes))
}

/// The `"type":"session"` header line in the file's first bytes; empty when
/// there is none yet.
fn session_header(file: &mut File) -> std::io::Result<Vec<u8>> {
    #[derive(Deserialize)]
    struct Header {
        #[serde(rename = "type", default)]
        kind: Option<String>,
    }
    let mut head = Vec::new();
    file.take(HEADER_BYTES).read_to_end(&mut head)?;
    Ok(head
        .split(|&byte| byte == b'\n')
        .find(|line| {
            serde_json::from_slice::<Header>(line)
                .is_ok_and(|header| header.kind.as_deref() == Some("session"))
        })
        .map(<[u8]>::to_vec)
        .unwrap_or_default())
}

/// Apply one session line that may be a topic lifecycle entry.
fn apply(topics: &mut Vec<Topic>, line: &[u8]) {
    #[derive(Deserialize)]
    struct Entry {
        #[serde(rename = "type", default)]
        kind: Option<String>,
        #[serde(rename = "customType", default)]
        custom_type: Option<String>,
        #[serde(default)]
        data: Option<Lifecycle>,
    }
    #[derive(Deserialize)]
    struct Lifecycle {
        #[serde(default)]
        scope: Option<String>,
        #[serde(default)]
        action: Option<String>,
        #[serde(default)]
        id: Option<String>,
        #[serde(rename = "childSessionFile", default)]
        child_session_file: Option<String>,
        #[serde(rename = "createdAt", default)]
        created_at: Option<f64>,
        #[serde(default)]
        title: Option<String>,
    }
    let Ok(entry) = serde_json::from_slice::<Entry>(line) else {
        return;
    };
    if entry.kind.as_deref() != Some("custom")
        || entry.custom_type.as_deref() != Some(LIFECYCLE_TYPE)
    {
        return;
    }
    let Some(Lifecycle {
        scope: Some(scope),
        action: Some(action),
        id: Some(id),
        child_session_file,
        created_at,
        title,
    }) = entry.data
    else {
        return;
    };
    if scope != "topics" {
        return;
    }
    let known = topics.iter().position(|topic| topic.id == id);
    match (action.as_str(), known) {
        ("spawn" | "retitled", Some(index)) => {
            if title.is_some() {
                topics[index].title = title;
            }
        }
        // omp claims a child file for a topic only when it is named after
        // the topic's id, which keeps it in the session's own directory.
        ("spawn", None) if child_session_file == Some(format!("{id}.jsonl")) => {
            topics.push(Topic {
                id,
                title,
                created_unix_ms: created_at
                    .filter(|ms| ms.is_finite() && *ms >= 0.0)
                    .map(|ms| ms as u64),
            });
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::agent_transcript::tests::Fixture;

    fn spawn(id: &str, title: &str, created_at: u64) -> serde_json::Value {
        json!({"type": "custom", "customType": "vibe-session-lifecycle", "data": {
            "version": 1, "id": id, "ownerId": "owner", "parentSessionId": "sess-1",
            "scope": "topics", "action": "spawn", "cli": "good", "agent": "task",
            "childSessionFile": format!("{id}.jsonl"), "createdAt": created_at, "title": title,
        }})
    }

    fn child_file(session: &Fixture, id: &str) -> PathBuf {
        let path = super::super::subagents::child_path(&session.path, id).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "{\"type\":\"session\"}\n").unwrap();
        path
    }

    #[test]
    fn topic_sessions_lists_spawned_topics_with_files_and_their_newest_titles() {
        let mut session = Fixture::new("topics-list");
        session.push(spawn("Plan", "Plan the release", 1_000));
        // A Vibe worker (no topics scope) and a malformed claim are not topics.
        let mut vibe = spawn("Worker", "w", 2_000);
        vibe["data"].as_object_mut().unwrap().remove("scope");
        session.push(vibe);
        let mut stray = spawn("Stray", "s", 3_000);
        stray["data"]["childSessionFile"] = json!("../elsewhere.jsonl");
        session.push(stray);
        session.push(spawn("Docs", "Docs", 4_000));
        let plan = child_file(&session, "Plan");
        child_file(&session, "Worker");
        child_file(&session, "Stray");
        child_file(&session, "Docs");
        session.push(
            json!({"type": "custom", "customType": "vibe-session-lifecycle", "data": {
                "version": 1, "id": "Plan", "ownerId": "owner", "parentSessionId": "sess-1",
                "scope": "topics", "action": "retitled", "title": "Ship it",
            }}),
        );

        let topics = topic_sessions(&session.path).unwrap();
        assert_eq!(
            topics
                .iter()
                .map(|topic| (topic.topic_id.as_str(), topic.title.as_deref()))
                .collect::<Vec<_>>(),
            vec![("Plan", Some("Ship it")), ("Docs", Some("Docs"))]
        );
        assert_eq!(topics[0].path, plan.display().to_string());
        assert_eq!(topics[0].created_unix_ms, Some(1_000));
        assert_eq!(
            topic_session(&session.path, "Docs"),
            super::super::subagents::child_path(&session.path, "Docs")
        );
        assert_eq!(topic_session(&session.path, "Worker"), None);
    }

    #[test]
    fn topic_sessions_continue_an_appended_scan_and_skip_a_partial_line() {
        let mut session = Fixture::new("topics-append");
        session.push(spawn("One", "One", 1));
        child_file(&session, "One");
        assert_eq!(topic_sessions(&session.path).unwrap().len(), 1);

        // Half a line: not read until its newline lands.
        let line = spawn("Two", "Two", 2).to_string();
        let (head, tail) = line.split_at(line.len() / 2);
        session.raw(head);
        child_file(&session, "Two");
        assert_eq!(topic_sessions(&session.path).unwrap().len(), 1);
        session.raw(&format!("{tail}\n"));
        let ids: Vec<_> = topic_sessions(&session.path)
            .unwrap()
            .into_iter()
            .map(|topic| topic.topic_id)
            .collect();
        assert_eq!(ids, ["One", "Two"]);
    }

    #[test]
    fn a_session_not_written_yet_has_no_topics() {
        let session = Fixture::new("topics-fresh");
        std::fs::remove_file(&session.path).unwrap();
        assert_eq!(topic_sessions(&session.path).unwrap(), Vec::new());
    }

    #[cfg(unix)]
    #[test]
    fn the_main_loop_never_reads_a_long_unread_session() {
        let mut session = Fixture::new("topics-known");
        session.push(spawn("One", "One", 1));
        child_file(&session, "One");
        let filler = json!({"type": "message", "text": "x".repeat(1024)});
        for _ in 0..=MAIN_LOOP_READ_BYTES / 1024 {
            session.push(filler.clone());
        }
        assert_eq!(known_topic_sessions(&session.path).unwrap(), None);

        // Once a worker read it, a little more is no reason to refuse.
        assert_eq!(topic_sessions(&session.path).unwrap().len(), 1);
        session.push(spawn("Two", "Two", 2));
        child_file(&session, "Two");
        let known = known_topic_sessions(&session.path).unwrap().unwrap();
        assert_eq!(known.len(), 2);

        // While a worker reads the file, the main loop does not wait for it.
        session.push(filler);
        let reading = ReadGuard::wait(&session.path);
        assert_eq!(known_topic_sessions(&session.path).unwrap(), None);
        drop(reading);
        assert!(known_topic_sessions(&session.path).unwrap().is_some());
    }

    #[test]
    fn saved_scans_continue_where_the_last_server_stopped() {
        let mut session = Fixture::new("topics-saved");
        let mut replaced = Fixture::new("topics-saved-replaced");
        let padding = json!({"type": "message", "text": "p".repeat(1024)});
        for file in [&mut session, &mut replaced] {
            file.push(json!({"type": "session", "id": "first"}));
            file.push(spawn("One", "One", 1));
            // Push past the tail anchor window so an earlier in-place edit
            // proves the scan resumes from `scanned` rather than byte 0.
            for _ in 0..=TAIL_ANCHOR_BYTES / 1024 {
                file.push(padding.clone());
            }
        }
        let cache = Mutex::new(HashMap::new());
        scan_with_capacity(&session.path, &cache, 8).unwrap();
        scan_with_capacity(&replaced.path, &cache, 8).unwrap();
        let scanned = cache.lock().unwrap()[&session.path].scanned;
        let saved = session.path.with_extension("scans.json");
        write_scans(&saved, &cache).unwrap();

        // What was read before the tail anchor is not read again: an earlier
        // spawn line overwritten in place goes unnoticed.
        let text = std::fs::read_to_string(&session.path).unwrap();
        std::fs::write(&session.path, text.replace("\"One\"", "\"Uno\"")).unwrap();
        session.push(spawn("Two", "Two", 2));
        std::fs::write(
            &replaced.path,
            format!(
                "{}\n{}\n{}\n",
                json!({"type": "session", "id": "second"}),
                spawn("Other", "Other", 3),
                spawn("More", "More", 4)
            ),
        )
        .unwrap();

        let restored = Mutex::new(load_scans(&saved).unwrap());
        assert_eq!(restored.lock().unwrap()[&session.path].scanned, scanned);
        let ids = |path: &Path| -> Vec<String> {
            let topics = scan_with_capacity(path, &restored, 8).unwrap();
            topics.into_iter().map(|topic| topic.id).collect()
        };
        assert_eq!(ids(&session.path), ["One", "Two"]);
        assert_eq!(ids(&replaced.path), ["Other", "More"]);

        std::fs::write(&saved, b"{\"version\":2,").unwrap();
        assert!(load_scans(&saved).is_none());
        let _ = std::fs::remove_file(&saved);
    }

    #[test]
    fn rewritten_session_file_rescans_from_start_in_memory_and_after_restore() {
        let mut session = Fixture::new("topics-rewrite");
        let header = json!({"type": "session", "id": "same-header"});
        session.push(header.clone());
        session.push(spawn("Early", "Early", 1));
        for i in 0..8 {
            session
                .push(json!({"type": "message", "text": format!("old-{i}-{}", "a".repeat(1024))}));
        }

        let cache = Mutex::new(HashMap::new());
        let initial = scan_with_capacity(&session.path, &cache, 8).unwrap();
        assert_eq!(
            initial.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(),
            ["Early"]
        );
        let old_scanned = cache.lock().unwrap()[&session.path].scanned;
        let saved = session.path.with_extension("rewrite-scans.json");
        write_scans(&saved, &cache).unwrap();

        // Simulate omp rewriting the session file (e.g. /shake or compaction)
        // under the same header, placing topic "Late" before the old offset,
        // and regrowing past old_scanned.
        let mut rewritten = String::new();
        rewritten.push_str(&header.to_string());
        rewritten.push('\n');
        rewritten.push_str(&spawn("Early", "Early", 1).to_string());
        rewritten.push('\n');
        rewritten.push_str(&spawn("Late", "Late", 2).to_string());
        rewritten.push('\n');
        for i in 0..10 {
            rewritten.push_str(
                &json!({"type": "message", "text": format!("new-{i}-{}", "b".repeat(1024))})
                    .to_string(),
            );
            rewritten.push('\n');
        }
        assert!(
            rewritten.len() as u64 > old_scanned,
            "rewritten file must exceed old_scanned to exercise offset survival"
        );
        std::fs::write(&session.path, &rewritten).unwrap();

        // In-memory cache must detect the rewrite and rescan from byte 0.
        let in_memory = scan_with_capacity(&session.path, &cache, 8).unwrap();
        assert_eq!(
            in_memory.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(),
            ["Early", "Late"]
        );

        // Restored cache from before the rewrite must also detect it and rescan.
        let restored = Mutex::new(load_scans(&saved).unwrap());
        let after_restore = scan_with_capacity(&session.path, &restored, 8).unwrap();
        assert_eq!(
            after_restore
                .iter()
                .map(|t| t.id.as_str())
                .collect::<Vec<_>>(),
            ["Early", "Late"]
        );
        let _ = std::fs::remove_file(&saved);
    }

    #[test]
    fn untrusted_saved_scan_without_tail_hash_stays_off_the_main_loop() {
        let mut session = Fixture::new("topics-untrusted");
        let header = json!({"type": "session", "id": "sess-old"});
        session.push(header.clone());
        session.push(spawn("Hidden", "Hidden", 1));
        for _ in 0..4 {
            session.push(json!({"type": "message", "text": "x".repeat(1024)}));
        }
        let len = std::fs::metadata(&session.path).unwrap().len();
        let saved = session.path.with_extension("old-scans.json");

        // An older version 1 saved file is rejected on load.
        let v1 = json!({
            "version": 1,
            "files": {
                session.path.to_string_lossy().to_string(): {
                    "header": header.to_string(),
                    "scanned": len,
                    "topics": [],
                }
            }
        });
        std::fs::write(&saved, serde_json::to_vec(&v1).unwrap()).unwrap();
        assert!(load_scans(&saved).is_none());

        // Even a current-version entry missing `tail_hash` is untrusted:
        // a bounded main-loop check returns None instead of rescanning,
        // while an unbounded worker scan rescans from byte 0.
        let missing_hash = json!({
            "version": SAVED_VERSION,
            "files": {
                session.path.to_string_lossy().to_string(): {
                    "header": header.to_string(),
                    "scanned": len,
                    "topics": [],
                }
            }
        });
        std::fs::write(&saved, serde_json::to_vec(&missing_hash).unwrap()).unwrap();
        let restored = Mutex::new(load_scans(&saved).unwrap());
        assert_eq!(
            scan_within(&session.path, &restored, 8, Some(1024)).unwrap(),
            None
        );
        let rescanned = scan_within(&session.path, &restored, 8, None)
            .unwrap()
            .unwrap();
        assert_eq!(
            rescanned.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(),
            ["Hidden"]
        );
        let _ = std::fs::remove_file(&saved);
    }

    #[test]
    fn topics_cache_evicts_single_lru_entry_instead_of_clearing_all() {
        let cache: Mutex<HashMap<PathBuf, Scan>> = Mutex::new(HashMap::new());
        let s0 = Fixture::new("topics-lru-0");
        let s1 = Fixture::new("topics-lru-1");
        let s2 = Fixture::new("topics-lru-2");
        let s3 = Fixture::new("topics-lru-3");

        // Fill cache to capacity 3.
        scan_with_capacity(&s0.path, &cache, 3).unwrap();
        scan_with_capacity(&s1.path, &cache, 3).unwrap();
        scan_with_capacity(&s2.path, &cache, 3).unwrap();
        // Touch s0 so s1 becomes the least recently used entry.
        scan_with_capacity(&s0.path, &cache, 3).unwrap();
        // Adding a 4th session must evict ONLY s1, keeping s0, s2, s3 cached.
        scan_with_capacity(&s3.path, &cache, 3).unwrap();

        let scans = cache.lock().unwrap();
        assert_eq!(
            scans.len(),
            3,
            "eviction must drop one LRU entry rather than wiping the entire cache"
        );
        assert!(scans.contains_key(&s0.path));
        assert!(!scans.contains_key(&s1.path));
        assert!(scans.contains_key(&s2.path));
        assert!(scans.contains_key(&s3.path));
    }
}

#[cfg(test)]
mod page_tests {
    use super::super::{read_page, PageRequest, TranscriptError};
    use super::tests_support::spawn_entry;
    use crate::agent_transcript::tests::Fixture;

    #[test]
    fn a_topic_page_reads_the_topics_own_file_and_unknown_topics_are_refused() {
        let mut session = Fixture::new("topic-page-main");
        session.push(spawn_entry("Plan"));
        session.user("main question");
        let mut topic = Fixture::new("topic-page-child");
        topic.user("topic question");
        let child = super::super::subagents::child_path(&session.path, "Plan").unwrap();
        std::fs::create_dir_all(child.parent().unwrap()).unwrap();
        std::fs::copy(&topic.path, &child).unwrap();

        let page = read_page(
            &session.path,
            &PageRequest {
                topic: Some("Plan".into()),
                ..PageRequest::default()
            },
        )
        .unwrap();
        let entries = serde_json::to_value(&page.entries).unwrap();
        assert_eq!(entries[0]["text"], "topic question", "{entries}");

        let unknown = read_page(
            &session.path,
            &PageRequest {
                topic: Some("Nope".into()),
                ..PageRequest::default()
            },
        );
        assert!(matches!(unknown, Err(TranscriptError::TopicNotFound)));
    }

    /// omp's wrappers as a real omp topics session file records them (enyo,
    /// topic InvestordeckwithNicola, entry 16e61ea9, and the Inbox's
    /// `irc:incoming` notes from that topic); the bodies are shortened and
    /// neutral.
    const INBOX_ASK: &str = "<irc>\nAsked by Inbox (`Main`):\n\nFrom enyo (Inbox): The comments on deck v33 arrived in the Inbox. Please take it from here.\n\nHis 2 comments:\n1. Slide 2: align the boxes.\n2. Two scores: Option D only.\nYour answer goes back to `Main` when this turn ends; for an interim note write `agent://Main?progress`.\n\nAnother agent started this turn, so in it you cannot ask other topics.\n</irc>";
    const TOPIC_REPLY: &str =
        "<irc>\nReply from `Review`:\n\nThe numbers on slide 7 check out.\n</irc>";
    const HELPER_ASK: &str = "<irc>\nAsked by `helper`:\n\nWhich file?\n</irc>";

    fn topic_page(session: &Fixture, topic: &str, relay_entries: bool) -> serde_json::Value {
        let page = read_page(
            &session.path,
            &PageRequest {
                topic: Some(topic.into()),
                relay_entries,
                ..PageRequest::default()
            },
        )
        .unwrap();
        serde_json::to_value(&page.entries).unwrap()
    }

    fn inbox_page(session: &Fixture, relay_entries: bool) -> serde_json::Value {
        let page = read_page(
            &session.path,
            &PageRequest {
                relay_entries,
                ..PageRequest::default()
            },
        )
        .unwrap();
        serde_json::to_value(&page.entries).unwrap()
    }

    fn spawned(session: &mut Fixture, id: &str, title: &str, child: &Fixture) {
        let mut spawn = spawn_entry(id);
        spawn["data"]["title"] = serde_json::json!(title);
        session.push(spawn);
        let path = super::super::subagents::child_path(&session.path, id).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::copy(&child.path, &path).unwrap();
    }

    #[test]
    fn handovers_into_a_topic_are_relays_and_other_irc_stays_the_users() {
        let mut session = Fixture::new("relay-main");
        let review = Fixture::new("relay-review");
        spawned(&mut session, "Review", "Review the numbers", &review);
        let mut deck = Fixture::new("relay-deck");
        deck.user(INBOX_ASK);
        deck.user(TOPIC_REPLY);
        deck.user(HELPER_ASK);
        deck.user("plain owner text");
        spawned(&mut session, "Deck", "Investor deck", &deck);

        let entries = topic_page(&session, "Deck", true);
        assert_eq!(
            entries[0],
            serde_json::json!({"kind": "relay", "id": entries[0]["id"], "ts_ms": entries[0]["ts_ms"],
                "from": "Inbox", "direction": "to_topic",
                "text": "The comments on deck v33 arrived in the Inbox. Please take it from here.\n\nHis 2 comments:\n1. Slide 2: align the boxes.\n2. Two scores: Option D only."}),
            "{entries}"
        );
        assert_eq!(entries[1]["kind"], "relay");
        assert_eq!(entries[1]["from"], "Review the numbers");
        assert_eq!(entries[1]["topic_id"], "Review");
        assert_eq!(entries[1]["text"], "The numbers on slide 7 check out.");
        // Not a topic of this session: as before.
        assert_eq!(entries[2]["kind"], "user");
        assert_eq!(entries[2]["text"], HELPER_ASK);
        assert_eq!(entries[3]["kind"], "user");

        // A client that did not ask for relays gets the user entries it always got.
        let entries = topic_page(&session, "Deck", false);
        for (entry, text) in [INBOX_ASK, TOPIC_REPLY, HELPER_ASK].into_iter().enumerate() {
            assert_eq!(entries[entry]["kind"], "user", "{entries}");
            assert_eq!(entries[entry]["text"], text);
        }
    }

    #[test]
    fn what_a_topic_sends_the_inbox_is_a_relay_and_other_agents_stay_notes() {
        let mut session = Fixture::new("relay-inbox");
        let deck = Fixture::new("relay-inbox-deck");
        spawned(&mut session, "Deck", "Investor deck", &deck);
        session.user("start the deck");
        session.note(
            "irc:incoming",
            "<irc>\nIncoming IRC message from agent `Deck` (progress; its reply follows later):\n\nBrief sent; waiting for the build.\n</irc>",
            true,
            serde_json::json!({"id": "15dc457762d6e2ec", "from": "Deck",
                "message": "Brief sent; waiting for the build.", "progress": true}),
        );
        session.note(
            "irc:incoming",
            "<irc>\nIncoming IRC message from agent `GridReview`:\n\nCap verified.\n</irc>",
            true,
            serde_json::json!({"id": "15dc", "from": "GridReview", "message": "Cap verified."}),
        );
        let entries = inbox_page(&session, true);
        assert_eq!(entries[1]["kind"], "relay", "{entries}");
        assert_eq!(entries[1]["from"], "Investor deck");
        assert_eq!(entries[1]["topic_id"], "Deck");
        assert_eq!(entries[1]["direction"], "to_inbox");
        assert_eq!(entries[1]["text"], "Brief sent; waiting for the build.");
        assert_eq!(entries[2]["kind"], "note", "{entries}");

        // A client that did not ask for relays gets the notes it always got.
        let entries = inbox_page(&session, false);
        assert_eq!(entries[1]["kind"], "note", "{entries}");
        assert!(entries[1]["body"]
            .as_str()
            .is_some_and(|body| body.contains("Brief sent; waiting for the build.")));
        assert_eq!(entries[2]["kind"], "note");
    }

    #[test]
    fn a_page_says_whether_it_shows_relays() {
        let mut session = Fixture::new("relay-flag");
        let deck = Fixture::new("relay-flag-deck");
        spawned(&mut session, "Deck", "Investor deck", &deck);
        session.user("start the deck");
        let shows_relays = |relay_entries, topic: Option<&str>| {
            read_page(
                &session.path,
                &PageRequest {
                    relay_entries,
                    topic: topic.map(str::to_owned),
                    ..PageRequest::default()
                },
            )
            .unwrap()
            .relay_entries
        };
        assert!(shows_relays(true, None));
        assert!(shows_relays(true, Some("Deck")));
        assert!(!shows_relays(false, None));
        assert!(!shows_relays(false, Some("Deck")));
        // A session whose topics cannot be read tells no handover apart.
        assert!(super::super::topic_titles(session.path.parent().unwrap()).is_none());
    }

    #[test]
    fn only_omps_exact_instruction_lines_are_dropped() {
        let mut session = Fixture::new("relay-lookalike");
        let mut deck = Fixture::new("relay-lookalike-deck");
        deck.user("<irc>\nAsked by Inbox (`Main`):\n\nCheck slide 4.\nYour answer goes back to `Main` when this turn ends, so be brief.\n</irc>");
        deck.user("<irc>\nAsked by Inbox (`Main`):\n\nCheck slide 5.\nYour answer goes back to `Main` when this turn ends; for an interim note write `agent://Other?progress`.\n</irc>");
        spawned(&mut session, "Deck", "Investor deck", &deck);
        let entries = topic_page(&session, "Deck", true);
        assert_eq!(
            entries[0]["text"],
            "Check slide 4.\nYour answer goes back to `Main` when this turn ends, so be brief.",
            "{entries}"
        );
        assert_eq!(
            entries[1]["text"],
            "Check slide 5.\nYour answer goes back to `Main` when this turn ends; for an interim note write `agent://Other?progress`.",
            "{entries}"
        );
    }

    #[test]
    fn a_batched_turn_is_one_entry_per_message_with_ids_from_its_record() {
        let mut session = Fixture::new("relay-batch");
        let alpha = Fixture::new("relay-batch-alpha");
        let beta = Fixture::new("relay-batch-beta");
        spawned(&mut session, "Alpha", "Alpha work", &alpha);
        spawned(&mut session, "Beta", "Beta work", &beta);
        // omp joins the entries it queued for one turn with a blank line.
        let two_replies = "<irc>\nReply from `Alpha`:\n\nFirst answer.\n</irc>\n\n<irc>\nReply from `Beta`:\n\nSecond answer.\n\nIts second paragraph.\n</irc>";
        let progress_and_owner =
            "<irc>\nProgress from `Alpha`:\n\nHalfway there.\n</irc>\n\nPlease also check the notes.";
        let single = "<irc>\nReply from `Beta`:\n\nDone.\n</irc>";
        let unknown_first = "<irc>\nReply from `helper`:\n\nNot a topic.\n</irc>\n\n<irc>\nReply from `Alpha`:\n\nThird answer.\n</irc>";
        let mut gamma = Fixture::new("relay-batch-gamma");
        let ids =
            [two_replies, progress_and_owner, single, unknown_first].map(|text| gamma.user(text));
        spawned(&mut session, "Gamma", "Gamma work", &gamma);

        let entries = topic_page(&session, "Gamma", true);
        let relay = |id: String, from: &str, topic_id: &str, text: &str| {
            serde_json::json!({"kind": "relay", "id": id, "from": from, "topic_id": topic_id,
                "direction": "to_topic", "text": text})
        };
        let user = |id: String, text: &str| serde_json::json!({"kind": "user", "id": id, "text": text, "author": "owner"});
        let expected = [
            relay(ids[0].clone(), "Alpha work", "Alpha", "First answer."),
            relay(
                format!("{}:1", ids[0]),
                "Beta work",
                "Beta",
                "Second answer.\n\nIts second paragraph.",
            ),
            relay(ids[1].clone(), "Alpha work", "Alpha", "Halfway there."),
            user(format!("{}:1", ids[1]), "Please also check the notes."),
            // A lone message keeps its record's id.
            relay(ids[2].clone(), "Beta work", "Beta", "Done."),
            // Not a topic of this session: its text stays the user's.
            user(
                ids[3].clone(),
                "<irc>\nReply from `helper`:\n\nNot a topic.\n</irc>",
            ),
            relay(
                format!("{}:1", ids[3]),
                "Alpha work",
                "Alpha",
                "Third answer.",
            ),
        ];
        let entries = entries.as_array().unwrap();
        assert_eq!(entries.len(), expected.len(), "{entries:?}");
        for (entry, mut expected) in entries.iter().zip(expected) {
            expected["ts_ms"] = entry["ts_ms"].clone();
            assert_eq!(*entry, expected);
        }

        // A client that did not ask for relays gets one user entry a turn.
        let entries = topic_page(&session, "Gamma", false);
        let expected = [two_replies, progress_and_owner, single, unknown_first]
            .into_iter()
            .zip(&ids)
            .map(|(text, id)| (id.as_str(), "user", text))
            .collect::<Vec<_>>();
        let got = entries
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                (
                    entry["id"].as_str().unwrap(),
                    entry["kind"].as_str().unwrap(),
                    entry["text"].as_str().unwrap(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(got, expected);
    }

    #[test]
    fn irc_sent_to_a_working_topic_is_a_relay_and_other_agents_stay_notes() {
        let mut session = Fixture::new("relay-irc");
        let alpha = Fixture::new("relay-irc-alpha");
        spawned(&mut session, "Alpha", "Alpha work", &alpha);
        let mut beta = Fixture::new("relay-irc-beta");
        beta.user("start");
        // omp's plain IRC to a topic in a turn: a sibling's reply, the
        // Inbox (the topic's parent), and an agent that is neither.
        let reply = beta.note(
            "irc:incoming",
            "<irc>\nIncoming IRC message from agent `Alpha`:\n\nThe check passed.\n</irc>",
            true,
            serde_json::json!({"id": "m1", "from": "Alpha", "message": "The check passed."}),
        );
        let from_inbox = beta.note(
            "irc:incoming",
            "<irc>\nIncoming IRC message from agent `Main`:\n\nOne more thing.\n</irc>",
            true,
            serde_json::json!({"id": "m2", "from": "Main", "message": "One more thing.",
                "fromParent": true}),
        );
        beta.note(
            "irc:incoming",
            "<irc>\nIncoming IRC message from agent `helper`:\n\nUnrelated.\n</irc>",
            true,
            serde_json::json!({"id": "m3", "from": "helper", "message": "Unrelated."}),
        );
        spawned(&mut session, "Beta", "Beta work", &beta);

        let entries = topic_page(&session, "Beta", true);
        assert_eq!(
            entries[1],
            serde_json::json!({"kind": "relay", "id": reply, "ts_ms": entries[1]["ts_ms"],
                "from": "Alpha work", "topic_id": "Alpha", "direction": "to_topic",
                "text": "The check passed."}),
            "{entries}"
        );
        assert_eq!(
            entries[2],
            serde_json::json!({"kind": "relay", "id": from_inbox, "ts_ms": entries[2]["ts_ms"],
                "from": "Inbox", "direction": "to_topic", "text": "One more thing."}),
            "{entries}"
        );
        assert_eq!(entries[3]["kind"], "note", "{entries}");

        // A client that did not ask for relays gets the notes it always got.
        let entries = topic_page(&session, "Beta", false);
        for entry in 1..=3 {
            assert_eq!(entries[entry]["kind"], "note", "{entries}");
        }
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    /// A session line recording that topic `id` was spawned.
    pub(crate) fn spawn_entry(id: &str) -> serde_json::Value {
        serde_json::json!({"type": "custom", "customType": "vibe-session-lifecycle", "data": {
            "version": 1, "id": id, "ownerId": "owner", "parentSessionId": "sess-1",
            "scope": "topics", "action": "spawn", "cli": "good", "agent": "task",
            "childSessionFile": format!("{id}.jsonl"), "createdAt": 1_000, "title": id,
        }})
    }
}
