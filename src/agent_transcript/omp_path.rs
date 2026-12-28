//! Resolves reported omp session paths when `/move` relocates the file to a
//! sibling folder under the same `sessions/` root.
//!
//! Hot path (file exists at the reported path): one `metadata()` call and zero
//! directory scans (records the seen path in the cache).
//!
//! Relocation path (reported path is `NotFound`): bounded single-level scan of
//! sibling directories under `reported.parent().parent()`, matching only the
//! exact same file name, never following symlinks outside the sessions root,
//! and never descending into nested subagent folders. Missing results for files
//! not yet observed to exist back off so repeated polls do not rescan on every
//! tick.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// Maximum number of sibling directories inspected in a single scan.
const MAX_SIBLING_DIRS: usize = 512;

/// Maximum number of cached reported paths (relocated or missing).
const MAX_CACHE_ENTRIES: usize = 512;

/// Initial backoff after a missing scan before scanning again.
const MISSING_BACKOFF_INITIAL: Duration = Duration::from_secs(2);

/// Maximum backoff between rescans of a missing session file.
const MISSING_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Maximum lines read from a candidate file when disambiguating multiple hits
/// by their `"type": "session"` header id.
const MAX_HEADER_LINES: usize = 8;

/// Maximum total bytes read from a candidate file when inspecting its header.
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Outcome of resolving a reported omp session file path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OmpSessionPathResolution {
    /// The file exists at the reported path (or `metadata()` returned a
    /// non-`NotFound` error that the caller should surface directly).
    Existing(PathBuf),
    /// The reported path was missing, and the exact same file name was found in
    /// a sibling directory under the same sessions root.
    Relocated(PathBuf),
    /// The reported path was missing and no matching file was found (or a
    /// recent miss is still within its backoff window).
    Missing,
}

impl OmpSessionPathResolution {
    /// Returns the resolved path when found, or the original reported path when
    /// missing so callers that open directly see the expected `NotFound` error.
    pub(crate) fn into_path_or_original(self, reported: &Path) -> PathBuf {
        match self {
            Self::Existing(path) | Self::Relocated(path) => path,
            Self::Missing => reported.to_path_buf(),
        }
    }
}

#[derive(Debug, Clone)]
enum CacheEntry {
    Relocated {
        path: PathBuf,
        touched_at: Instant,
    },
    Missing {
        scanned_at: Instant,
        backoff: Duration,
    },
}

impl CacheEntry {
    fn timestamp(&self) -> Instant {
        match self {
            Self::Relocated { touched_at, .. } => *touched_at,
            Self::Missing { scanned_at, .. } => *scanned_at,
        }
    }
}

#[derive(Debug, Default)]
struct OmpPathCache {
    entries: HashMap<PathBuf, CacheEntry>,
    known_written: HashMap<PathBuf, Instant>,
}

impl OmpPathCache {
    fn insert(&mut self, key: PathBuf, entry: CacheEntry) {
        if self.entries.len() >= MAX_CACHE_ENTRIES && !self.entries.contains_key(&key) {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.timestamp())
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(key, entry);
    }

    fn mark_known_written(&mut self, key: PathBuf, now: Instant) {
        if matches!(self.entries.get(&key), Some(CacheEntry::Missing { .. })) {
            self.entries.remove(&key);
        }
        if self.known_written.len() >= MAX_CACHE_ENTRIES && !self.known_written.contains_key(&key) {
            if let Some(oldest) = self
                .known_written
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(k, _)| k.clone())
            {
                self.known_written.remove(&oldest);
            }
        }
        self.known_written.insert(key, now);
    }

    fn is_known_written(&self, key: &Path) -> bool {
        if self.known_written.contains_key(key) {
            return true;
        }
        if let Some(CacheEntry::Relocated { path, .. }) = self.entries.get(key) {
            return self.known_written.contains_key(path);
        }
        false
    }
}

static CACHE: LazyLock<Mutex<OmpPathCache>> = LazyLock::new(Default::default);

/// Records that `path` was observed with real session content in this process.
pub(crate) fn remember_session_had_content(path: &Path) {
    let now = Instant::now();
    let mut guard = CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.mark_known_written(path.to_path_buf(), now);
    if let Some(CacheEntry::Relocated {
        path: relocated, ..
    }) = guard.entries.get(path).cloned()
    {
        guard.mark_known_written(relocated, now);
    }
}

/// Returns whether `path` (or its relocated target) was already observed with
/// session content in this process.
pub(crate) fn is_session_known_to_have_content(path: &Path) -> bool {
    let guard = CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.is_known_written(path)
}

/// Resolves a reported omp session path.
///
/// Performs at most one `metadata()` call on the hot path when the file exists.
/// On `NotFound`, consults the relocation/backoff cache and performs a bounded
/// single-level sibling scan under the same `sessions/` root.
pub(crate) fn resolve_omp_session_path(reported: &Path) -> OmpSessionPathResolution {
    resolve_omp_session_path_with(reported, &CACHE, Instant::now())
}

/// Convenience wrapper returning the resolved path if found, or `reported` if
/// missing.
pub(crate) fn resolve_omp_session_path_or_original(reported: &Path) -> PathBuf {
    resolve_omp_session_path(reported).into_path_or_original(reported)
}

/// Zero-I/O cache lookup for main-loop callers (such as `known_topic_sessions`)
/// that must never scan directories on the UI/API loop.
#[cfg(unix)]
pub(crate) fn cached_relocated_omp_session_path(reported: &Path) -> Option<PathBuf> {
    let cache = CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match cache.entries.get(reported) {
        Some(CacheEntry::Relocated { path, .. }) => Some(path.clone()),
        _ => None,
    }
}

fn resolve_omp_session_path_with(
    reported: &Path,
    cache: &Mutex<OmpPathCache>,
    now: Instant,
) -> OmpSessionPathResolution {
    // Hot path: one stat, zero directory scans. A successful stat of the
    // regular file is direct evidence that this path existed, so remember it
    // and clear any prior pre-creation miss backoff.
    match std::fs::metadata(reported) {
        Ok(meta) => {
            if meta.is_file() {
                let mut guard = cache
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.mark_known_written(reported.to_path_buf(), now);
            }
            return OmpSessionPathResolution::Existing(reported.to_path_buf());
        }
        Err(err) if err.kind() != ErrorKind::NotFound => {
            return OmpSessionPathResolution::Existing(reported.to_path_buf());
        }
        Err(_) => {}
    }

    // Check cached relocation or active miss backoff (only for files never
    // observed to exist).
    let (cached_relocated, previous_backoff, known_written) = {
        let mut guard = cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let known = guard.is_known_written(reported);
        match guard.entries.get_mut(reported) {
            Some(CacheEntry::Relocated { path, touched_at }) => {
                *touched_at = now;
                (Some(path.clone()), None, known)
            }
            Some(CacheEntry::Missing {
                scanned_at,
                backoff,
            }) => {
                if !known && now.saturating_duration_since(*scanned_at) < *backoff {
                    return OmpSessionPathResolution::Missing;
                }
                (None, (!known).then_some(*backoff), known)
            }
            None => (None, None, known),
        }
    };

    if let Some(relocated) = cached_relocated {
        if std::fs::metadata(&relocated).is_ok_and(|meta| meta.is_file()) {
            return OmpSessionPathResolution::Relocated(relocated);
        }
    }

    if let Some(found) = scan_sibling_folders(reported) {
        let mut guard = cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(
            reported.to_path_buf(),
            CacheEntry::Relocated {
                path: found.clone(),
                touched_at: now,
            },
        );
        guard.mark_known_written(reported.to_path_buf(), now);
        guard.mark_known_written(found.clone(), now);
        return OmpSessionPathResolution::Relocated(found);
    }

    if !known_written {
        let next_backoff = match previous_backoff {
            Some(prev) => prev.saturating_mul(2).min(MISSING_BACKOFF_MAX),
            None => MISSING_BACKOFF_INITIAL,
        };
        let mut guard = cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(
            reported.to_path_buf(),
            CacheEntry::Missing {
                scanned_at: now,
                backoff: next_backoff,
            },
        );
    }
    OmpSessionPathResolution::Missing
}

struct Candidate {
    path: PathBuf,
    mtime: SystemTime,
}

/// Scans direct sibling folders of `reported.parent()` inside `sessions_root`
/// for the exact same file name.
fn scan_sibling_folders(reported: &Path) -> Option<PathBuf> {
    let file_name = reported.file_name()?;
    if file_name.is_empty() {
        return None;
    }
    let old_parent = reported.parent()?;
    let sessions_root = old_parent.parent()?;
    // Only scan sibling buckets inside an omp `sessions/` root; never scan
    // arbitrary parent directories such as `/tmp` or `$HOME`.
    if sessions_root.file_name() != Some(std::ffi::OsStr::new("sessions")) {
        return None;
    }
    let canonical_root = std::fs::canonicalize(sessions_root).ok()?;
    if !canonical_root.is_dir() {
        return None;
    }
    let canonical_old_parent = std::fs::canonicalize(old_parent).ok();

    let entries = std::fs::read_dir(&canonical_root).ok()?;
    let mut candidates: Vec<Candidate> = Vec::new();

    for entry in entries.take(MAX_SIBLING_DIRS) {
        let Ok(entry) = entry else { continue };
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        // Only inspect direct sibling directories (never follow symlinks out of root).
        if !file_type.is_dir() && !file_type.is_symlink() {
            continue;
        }
        let sibling_dir = if file_type.is_symlink() {
            let Ok(resolved) = std::fs::canonicalize(entry.path()) else {
                continue;
            };
            if !resolved.starts_with(&canonical_root) || !resolved.is_dir() {
                continue;
            }
            resolved
        } else {
            entry.path()
        };

        if canonical_old_parent
            .as_ref()
            .is_some_and(|old| *old == sibling_dir)
        {
            continue;
        }

        // Exact same file name only, one directory level below sessions_root
        // (nested subagent folders under sibling_dir are never descended into).
        let candidate = sibling_dir.join(file_name);
        let Ok(meta) = std::fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Ok(canonical_candidate) = std::fs::canonicalize(&candidate) else {
            continue;
        };
        if !canonical_candidate.starts_with(&canonical_root) {
            continue;
        }
        if candidates.iter().any(|c| c.path == canonical_candidate) {
            continue;
        }
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        candidates.push(Candidate {
            path: canonical_candidate,
            mtime,
        });
    }

    match candidates.len() {
        0 => None,
        1 => Some(candidates.remove(0).path),
        _ => select_best_candidate(reported, candidates),
    }
}

/// When two or more sibling folders contain a file with the same name, pick the
/// newest one whose `"type": "session"` header id matches the session id from
/// `reported`'s file name.
fn select_best_candidate(reported: &Path, candidates: Vec<Candidate>) -> Option<PathBuf> {
    let expected_id = super::file_session_id(reported)?;
    candidates
        .into_iter()
        .filter(|candidate| read_header_session_id(&candidate.path).as_deref() == Some(expected_id))
        .max_by(|a, b| a.mtime.cmp(&b.mtime).then_with(|| a.path.cmp(&b.path)))
        .map(|candidate| candidate.path)
}

/// Reads up to `MAX_HEADER_LINES` / `MAX_HEADER_BYTES` from `path` to find the
/// `"type": "session"` header line and extract its `"id"`.
fn read_header_session_id(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let mut total_bytes = 0usize;

    for _ in 0..MAX_HEADER_LINES {
        line.clear();
        let read = reader.read_line(&mut line).ok()?;
        if read == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(read);
        if total_bytes > MAX_HEADER_BYTES {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        if value.get("type").and_then(serde_json::Value::as_str) == Some("session") {
            return value
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|id| !id.is_empty())
                .map(str::to_owned);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::json;

    use super::*;

    struct TempSessionsRoot {
        root: PathBuf,
    }

    impl TempSessionsRoot {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "herdr-omp-path-test-{}-{tag}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(root.join("sessions")).unwrap();
            Self { root }
        }

        fn sessions(&self) -> PathBuf {
            self.root.join("sessions")
        }

        fn write_session(&self, bucket: &str, name: &str, session_id: &str) -> PathBuf {
            let dir = self.sessions().join(bucket);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join(name);
            let content = format!(
                "{}\n{}\n",
                json!({"type": "title", "v": 1, "title": "Synthetic"}),
                json!({"type": "session", "version": 3, "id": session_id, "cwd": "/tmp/proj"})
            );
            std::fs::write(&path, content).unwrap();
            path
        }
    }

    impl Drop for TempSessionsRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn existing_file_returns_immediately_without_scanning() {
        let tmp = TempSessionsRoot::new("existing");
        let path = tmp.write_session(
            "--tmp-a--",
            "2026-10-23T10-00-00-000Z_sess-1.jsonl",
            "sess-1",
        );
        let cache = Mutex::new(OmpPathCache::default());

        let res = resolve_omp_session_path_with(&path, &cache, Instant::now());
        assert_eq!(res, OmpSessionPathResolution::Existing(path));
        assert!(cache.lock().unwrap().entries.is_empty());
    }

    #[test]
    fn second_same_named_file_picks_matching_header_id_and_newest() {
        let tmp = TempSessionsRoot::new("two-hits");
        let name = "2026-10-23T10-00-00-000Z_sess-match.jsonl";
        let old_dir = tmp.sessions().join("--tmp-old--");
        std::fs::create_dir_all(&old_dir).unwrap();
        let reported = old_dir.join(name);

        // Hit 1: wrong session id in header.
        let wrong_id = tmp.write_session("--tmp-wrong--", name, "sess-other");
        // Hit 2: matching session id (older).
        let older_match = tmp.write_session("--tmp-match-old--", name, "sess-match");
        // Sleep briefly so mtime is strictly newer for the third file.
        std::thread::sleep(Duration::from_millis(20));
        // Hit 3: matching session id (newer).
        let newer_match = tmp.write_session("--tmp-match-new--", name, "sess-match");
        // Touch wrong_id even newer to prove header session id takes priority.
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(
            &wrong_id,
            format!(
                "{}\n",
                json!({"type": "session", "version": 3, "id": "sess-other", "cwd": "/tmp/wrong"})
            ),
        )
        .unwrap();

        let cache = Mutex::new(OmpPathCache::default());
        let res = resolve_omp_session_path_with(&reported, &cache, Instant::now());
        assert_eq!(
            res,
            OmpSessionPathResolution::Relocated(std::fs::canonicalize(&newer_match).unwrap())
        );
        assert_ne!(older_match, newer_match);
    }

    #[test]
    fn nested_subagent_folder_is_not_matched() {
        let tmp = TempSessionsRoot::new("nested");
        let name = "2026-10-23T10-00-00-000Z_sess-nested.jsonl";
        let old_dir = tmp.sessions().join("--tmp-old--");
        std::fs::create_dir_all(&old_dir).unwrap();
        let reported = old_dir.join(name);

        // Place the same file name inside a nested subagent folder two levels down.
        let nested_dir = tmp.sessions().join("--tmp-other--").join("parent-session");
        std::fs::create_dir_all(&nested_dir).unwrap();
        std::fs::write(
            nested_dir.join(name),
            format!(
                "{}\n",
                json!({"type": "session", "version": 3, "id": "sess-nested"})
            ),
        )
        .unwrap();

        let cache = Mutex::new(OmpPathCache::default());
        let res = resolve_omp_session_path_with(&reported, &cache, Instant::now());
        assert_eq!(res, OmpSessionPathResolution::Missing);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_outside_sessions_root_is_refused() {
        use std::os::unix::fs::symlink;

        let tmp = TempSessionsRoot::new("symlink-escape");
        let name = "2026-10-23T10-00-00-000Z_sess-sym.jsonl";
        let old_dir = tmp.sessions().join("--tmp-old--");
        std::fs::create_dir_all(&old_dir).unwrap();
        let reported = old_dir.join(name);

        // Create an outside directory with the same filename.
        let outside_dir = tmp.root.join("outside");
        std::fs::create_dir_all(&outside_dir).unwrap();
        let outside_file = outside_dir.join(name);
        std::fs::write(
            &outside_file,
            format!(
                "{}\n",
                json!({"type": "session", "version": 3, "id": "sess-sym"})
            ),
        )
        .unwrap();

        // Case 1: sibling directory is a symlink pointing outside sessions_root.
        symlink(&outside_dir, tmp.sessions().join("--tmp-escape-dir--")).unwrap();
        // Case 2: real sibling directory contains a symlink file pointing outside sessions_root.
        let real_sibling = tmp.sessions().join("--tmp-real-sibling--");
        std::fs::create_dir_all(&real_sibling).unwrap();
        symlink(&outside_file, real_sibling.join(name)).unwrap();

        let cache = Mutex::new(OmpPathCache::default());
        let res = resolve_omp_session_path_with(&reported, &cache, Instant::now());
        assert_eq!(res, OmpSessionPathResolution::Missing);
    }

    #[test]
    fn missing_file_backs_off_and_does_not_rescan_on_repeated_polls() {
        let tmp = TempSessionsRoot::new("backoff");
        let name = "2026-10-23T10-00-00-000Z_sess-gone.jsonl";
        let old_dir = tmp.sessions().join("--tmp-old--");
        std::fs::create_dir_all(&old_dir).unwrap();
        let reported = old_dir.join(name);

        let cache = Mutex::new(OmpPathCache::default());
        let t0 = Instant::now();

        // First poll scans once and records a miss with initial 2s backoff.
        assert_eq!(
            resolve_omp_session_path_with(&reported, &cache, t0),
            OmpSessionPathResolution::Missing
        );

        // Even if a sibling file appears during the 2s backoff, repeated polls
        // do NOT rescan until the backoff expires.
        let appeared = tmp.write_session("--tmp-late--", name, "sess-gone");
        assert_eq!(
            resolve_omp_session_path_with(&reported, &cache, t0 + Duration::from_millis(500)),
            OmpSessionPathResolution::Missing
        );
        assert_eq!(
            resolve_omp_session_path_with(&reported, &cache, t0 + Duration::from_millis(1500)),
            OmpSessionPathResolution::Missing
        );

        // Remove it before t1 so the expiry scan misses again and doubles backoff to 4s.
        std::fs::remove_file(&appeared).unwrap();
        let t1 = t0 + MISSING_BACKOFF_INITIAL;
        assert_eq!(
            resolve_omp_session_path_with(&reported, &cache, t1),
            OmpSessionPathResolution::Missing
        );

        // A sibling file placed after t1 is not seen at t1 + 3s (inside 4s backoff),
        // then IS found once the 4s backoff expires.
        let appeared_again = tmp.write_session("--tmp-late--", name, "sess-gone");
        assert_eq!(
            resolve_omp_session_path_with(&reported, &cache, t1 + Duration::from_secs(3)),
            OmpSessionPathResolution::Missing
        );
        assert_eq!(
            resolve_omp_session_path_with(&reported, &cache, t1 + Duration::from_secs(4)),
            OmpSessionPathResolution::Relocated(std::fs::canonicalize(&appeared_again).unwrap())
        );
    }

    #[test]
    fn moved_file_found_immediately_after_prior_missing_backoff() {
        let tmp = TempSessionsRoot::new("move-after-backoff");
        let name = "2026-10-23T10-00-00-000Z_sess-move-backoff.jsonl";
        let old_dir = tmp.sessions().join("--tmp-old--");
        std::fs::create_dir_all(&old_dir).unwrap();
        let reported = old_dir.join(name);

        let cache = Mutex::new(OmpPathCache::default());
        let t0 = Instant::now();

        // Client polls the unwritten new chat for ~70s until backoff reaches 30s.
        let mut t = t0;
        for step in [0u64, 2, 4, 8, 16, 30] {
            t += Duration::from_secs(step);
            assert_eq!(
                resolve_omp_session_path_with(&reported, &cache, t),
                OmpSessionPathResolution::Missing
            );
        }

        // First turn writes the file; next poll observes it existing at reported.
        let written = tmp.write_session("--tmp-old--", name, "sess-move-backoff");
        assert_eq!(written, reported);
        t += Duration::from_secs(1);
        assert_eq!(
            resolve_omp_session_path_with(&reported, &cache, t),
            OmpSessionPathResolution::Existing(reported.clone())
        );

        // User runs /move 1s later (well within the old 30s backoff window).
        let new_dir = tmp.sessions().join("--tmp-moved--");
        std::fs::create_dir_all(&new_dir).unwrap();
        let moved = new_dir.join(name);
        std::fs::rename(&reported, &moved).unwrap();

        t += Duration::from_secs(1);
        assert_eq!(
            resolve_omp_session_path_with(&reported, &cache, t),
            OmpSessionPathResolution::Relocated(std::fs::canonicalize(&moved).unwrap()),
            "backoff from before the file existed must not delay relocation scan after /move"
        );
    }
}
