//! Shared SQLite change-detection cache for transcript readers (`agy`
//! conversation `.db` files and `omp` `history.db`).
//!
//! ## Design: zero retained connections + pure `stat` + quiet-window guard
//!
//! - **Never retains an idle `rusqlite::Connection` across polls.** Dropping
//!   the short-lived connection immediately after each read prevents holding an
//!   idle WAL shared lock (which would cause `SQLITE_BUSY` when another
//!   connection runs `PRAGMA journal_mode=DELETE`) and prevents retaining a
//!   stale file handle across an `A -> B -> A` path replacement.
//! - **Never calls raw `File::open`/`close` on `.db`, `-wal`, or `-shm` on
//!   POSIX (`#[cfg(unix)]`).** On POSIX, opening and closing any file
//!   descriptor referencing an inode releases all `fcntl` advisory locks held
//!   by the entire process on that inode (including active locks held by
//!   `libsqlite3` on other connections). Instead, change detection on Unix uses
//!   pure `std::fs::metadata()` (`stat(2)`), and reloads use short-lived
//!   `rusqlite::Connection` handles managed by `libsqlite3`.
//! - **100 ms quiet-window guard.** Coarse OS filesystem timestamp ticks can
//!   assign the same `mtime`/`ctime` to two writes in the same tick. A
//!   `stat`-only `CacheCheck::Unchanged` hit is allowed only when the database
//!   and WAL were already quiet for at least 100 ms before the cached read
//!   snapshot began, at least 100 ms have elapsed since the snapshot completed,
//!   at least 100 ms have elapsed since every timestamp in the pinned stamp,
//!   and no non-empty rollback `-journal` exists.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use rusqlite::{Connection, OpenFlags};

use super::file_identity::FileIdentity;
#[cfg(unix)]
use super::file_identity::UnixTimestamp;

/// Minimum quiet duration before trusting a `stat`-only `Unchanged` hit.
const QUIET_WINDOW: Duration = Duration::from_millis(100);

/// Result of checking a cached SQLite database for updates.
pub(super) enum CacheCheck<T> {
    /// Database file identity and metadata stamp are unchanged and past the
    /// quiet window; callers may reuse their cached value without opening
    /// SQLite.
    Unchanged,
    /// Database changed (or had no quiet cached snapshot yet) and was reloaded
    /// from a short-lived `BEGIN DEFERRED` read transaction.
    Reloaded(T),
}

struct RollbackGuard<'a> {
    conn: &'a Connection,
    active: bool,
}

impl<'a> RollbackGuard<'a> {
    fn begin_deferred(conn: &'a Connection) -> rusqlite::Result<Self> {
        conn.execute_batch("BEGIN DEFERRED;")?;
        Ok(Self { conn, active: true })
    }

    fn finish(mut self) {
        self.active = false;
        let _ = self.conn.execute_batch("ROLLBACK;");
    }
}

impl Drop for RollbackGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = self.conn.execute_batch("ROLLBACK;");
        }
    }
}

fn open_read_only(path: &Path, busy_timeout: Duration) -> rusqlite::Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    let _ = conn.busy_timeout(busy_timeout);
    Ok(conn)
}

fn sidecar_path_for(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    identity: FileIdentity,
    len: u64,
    #[cfg(unix)]
    mtime: UnixTimestamp,
    #[cfg(unix)]
    ctime: UnixTimestamp,
    #[cfg(not(unix))]
    modified: SystemTime,
    #[cfg(not(unix))]
    created: Option<SystemTime>,
}

impl FileStamp {
    #[cfg(unix)]
    fn from_unix_meta(meta: &std::fs::Metadata) -> Self {
        Self {
            identity: FileIdentity::from_metadata(meta),
            len: meta.len(),
            mtime: UnixTimestamp::mtime_from_metadata(meta),
            ctime: UnixTimestamp::ctime_from_metadata(meta),
        }
    }

    #[cfg(not(unix))]
    fn from_path(path: &Path) -> Result<Option<Self>, std::io::Error> {
        #[cfg(windows)]
        {
            let file = std::fs::File::open(path)?;
            let meta = file.metadata()?;
            let Some(identity) = FileIdentity::from_file(&file) else {
                return Ok(None);
            };
            let Ok(modified) = meta.modified() else {
                return Ok(None);
            };
            Ok(Some(Self {
                identity,
                len: meta.len(),
                modified,
                created: meta.created().ok(),
            }))
        }
        #[cfg(not(windows))]
        {
            let _ = std::fs::metadata(path)?;
            Ok(None)
        }
    }

    fn newest_timestamp(&self) -> Option<SystemTime> {
        #[cfg(unix)]
        {
            let m = self.mtime.to_system_time()?;
            let c = self.ctime.to_system_time()?;
            Some(m.max(c))
        }
        #[cfg(not(unix))]
        {
            Some(match self.created {
                Some(c) => self.modified.max(c),
                None => self.modified,
            })
        }
    }

    /// True when `-wal` content metadata is unchanged across a short-lived
    /// `SQLITE_OPEN_READ_ONLY` open. On Unix, SQLite's `unixOpen` may call
    /// `fchown` on `-wal` (advancing only `-wal`'s `ctime` while leaving
    /// `identity`, `len`, and `mtime` untouched).
    fn wal_consistent_across_read(&self, after: &Self) -> bool {
        #[cfg(unix)]
        {
            self.identity == after.identity
                && self.len == after.len
                && self.mtime == after.mtime
                && after.ctime >= self.ctime
        }
        #[cfg(not(unix))]
        {
            self == after
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct JournalStamp {
    len: u64,
    #[cfg(unix)]
    mtime: UnixTimestamp,
    #[cfg(unix)]
    ctime: UnixTimestamp,
    #[cfg(not(unix))]
    modified: SystemTime,
    #[cfg(not(unix))]
    created: Option<SystemTime>,
}

impl JournalStamp {
    #[cfg(unix)]
    fn from_unix_meta(meta: &std::fs::Metadata) -> Self {
        Self {
            len: meta.len(),
            mtime: UnixTimestamp::mtime_from_metadata(meta),
            ctime: UnixTimestamp::ctime_from_metadata(meta),
        }
    }

    #[cfg(not(unix))]
    fn from_meta(meta: &std::fs::Metadata) -> Option<Self> {
        let modified = meta.modified().ok()?;
        Some(Self {
            len: meta.len(),
            modified,
            created: meta.created().ok(),
        })
    }

    fn newest_timestamp(&self) -> Option<SystemTime> {
        #[cfg(unix)]
        {
            let m = self.mtime.to_system_time()?;
            let c = self.ctime.to_system_time()?;
            Some(m.max(c))
        }
        #[cfg(not(unix))]
        {
            Some(match self.created {
                Some(c) => self.modified.max(c),
                None => self.modified,
            })
        }
    }
}

/// Pure metadata stamp covering `.db`, `-wal`, and `-journal`.
///
/// Only constructed when `.db` identity is known and no non-empty `-journal`
/// is present (an active rollback journal always returns `Ok(None)` so callers
/// never serve a stale `Unchanged` hit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SqlitePathStamp {
    db: FileStamp,
    wal: Option<FileStamp>,
    journal: Option<JournalStamp>,
}

impl SqlitePathStamp {
    fn newest_timestamp(&self) -> Option<SystemTime> {
        let mut newest = self.db.newest_timestamp()?;
        if let Some(wal) = &self.wal {
            newest = newest.max(wal.newest_timestamp()?);
        }
        if let Some(journal) = &self.journal {
            newest = newest.max(journal.newest_timestamp()?);
        }
        Some(newest)
    }

    /// Newest pre-open write/change timestamp used to guard against same-tick
    /// writes racing our snapshot. Ignores timestamps created purely by our
    /// own previous `SQLITE_OPEN_READ_ONLY` side effects (an empty 0-byte
    /// `-wal` with no frames, or `-wal.ctime` bumped by SQLite's own `fchown`
    /// when `-wal` still matches our previously pinned `-wal` stamp).
    fn newest_pre_open_timestamp(&self, prev_pinned_wal: Option<FileStamp>) -> Option<SystemTime> {
        let mut newest = self.db.newest_timestamp()?;
        if let Some(wal) = &self.wal {
            if wal.len > 0 {
                let wal_ts = if prev_pinned_wal == Some(*wal) {
                    #[cfg(unix)]
                    {
                        wal.mtime.to_system_time()?
                    }
                    #[cfg(not(unix))]
                    {
                        wal.newest_timestamp()?
                    }
                } else {
                    wal.newest_timestamp()?
                };
                newest = newest.max(wal_ts);
            }
        }
        if let Some(journal) = &self.journal {
            newest = newest.max(journal.newest_timestamp()?);
        }
        Some(newest)
    }

    fn consistent_across_read(&self, after: &Self) -> bool {
        if self.db != after.db || self.journal != after.journal {
            return false;
        }
        match (&self.wal, &after.wal) {
            (None, None) => true,
            // Opening a cleanly-closed WAL database read-only can cause SQLite
            // to materialize an empty 0-byte `-wal` sidecar (no WAL frames).
            (None, Some(after_wal)) => after_wal.len == 0,
            (Some(before_wal), Some(after_wal)) => before_wal.wal_consistent_across_read(after_wal),
            (Some(_), None) => false,
        }
    }
}

/// Capture `SqlitePathStamp` for `db_path`.
///
/// Returns:
/// - `Err(io_err)` when `db_path` itself cannot be stat'd (e.g. missing).
/// - `Ok(None)` when caching must fail closed (active non-empty `-journal`,
///   unexpected sidecar stat error, or unavailable file identity).
/// - `Ok(Some(stamp))` when a complete, quiet-checkable stamp was captured.
fn capture_path_stamp(db_path: &Path) -> Result<Option<SqlitePathStamp>, std::io::Error> {
    #[cfg(unix)]
    let db = {
        let meta = std::fs::metadata(db_path)?;
        FileStamp::from_unix_meta(&meta)
    };
    #[cfg(not(unix))]
    let Some(db) = FileStamp::from_path(db_path)?
    else {
        return Ok(None);
    };

    let journal_path = sidecar_path_for(db_path, "-journal");
    let journal = match std::fs::metadata(&journal_path) {
        Ok(meta) => {
            if meta.len() > 0 {
                // Active rollback journal (or PERSIST journal): treat as
                // volatile and never return a stat-only Unchanged hit.
                return Ok(None);
            }
            #[cfg(unix)]
            {
                Some(JournalStamp::from_unix_meta(&meta))
            }
            #[cfg(not(unix))]
            {
                let Some(stamp) = JournalStamp::from_meta(&meta) else {
                    return Ok(None);
                };
                Some(stamp)
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(_) => return Ok(None),
    };

    let wal_path = sidecar_path_for(db_path, "-wal");
    let wal = {
        #[cfg(unix)]
        {
            match std::fs::metadata(&wal_path) {
                Ok(meta) => Some(FileStamp::from_unix_meta(&meta)),
                Err(err) if err.kind() == ErrorKind::NotFound => None,
                Err(_) => return Ok(None),
            }
        }
        #[cfg(not(unix))]
        {
            match FileStamp::from_path(&wal_path) {
                Ok(Some(stamp)) => Some(stamp),
                Ok(None) => return Ok(None),
                Err(err) if err.kind() == ErrorKind::NotFound => None,
                Err(_) => return Ok(None),
            }
        }
    };

    Ok(Some(SqlitePathStamp { db, wal, journal }))
}

#[derive(Debug, Clone)]
struct PinnedStamp {
    stamp: SqlitePathStamp,
    before_open_sys: SystemTime,
    newest_before_ts: SystemTime,
    observed_at_sys: SystemTime,
    observed_at_mono: Instant,
}

impl PinnedStamp {
    fn is_quiet_at(&self, now_sys: SystemTime) -> bool {
        let Some(newest_pinned_ts) = self.stamp.newest_timestamp() else {
            return false;
        };
        self.before_open_sys
            .duration_since(self.newest_before_ts)
            .is_ok_and(|d| d >= QUIET_WINDOW)
            && now_sys
                .duration_since(self.observed_at_sys)
                .is_ok_and(|d| d >= QUIET_WINDOW)
            && self.observed_at_mono.elapsed() >= QUIET_WINDOW
            && now_sys
                .duration_since(newest_pinned_ts)
                .is_ok_and(|d| d >= QUIET_WINDOW)
    }
}

#[derive(Debug)]
pub(super) struct SqliteReadCache {
    path: PathBuf,
    busy_timeout: Duration,
    last_db_identity: Option<FileIdentity>,
    cached: Option<PinnedStamp>,
}

impl SqliteReadCache {
    pub(super) fn new(path: PathBuf, busy_timeout: Duration) -> Self {
        Self {
            path,
            busy_timeout,
            last_db_identity: None,
            cached: None,
        }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn invalidate(&mut self) {
        self.last_db_identity = None;
        self.cached = None;
    }

    /// Check whether the SQLite DB at `self.path` changed since the last
    /// successful load, and if so run `on_changed(conn, file_replaced)` inside
    /// a short-lived `BEGIN DEFERRED` read transaction.
    ///
    /// Never retains an idle SQLite connection across polls and never calls raw
    /// `File::open` on `.db`, `-wal`, or `-shm` on Unix.
    pub(super) fn read_if_changed<T, E>(
        &mut self,
        has_cached_value: bool,
        on_changed: impl FnOnce(&Connection, bool) -> Result<T, E>,
        map_sqlite_err: impl Fn(rusqlite::Error) -> E,
        map_io_err: impl Fn(std::io::Error) -> E,
    ) -> Result<CacheCheck<T>, E> {
        self.read_if_changed_with_hook(
            has_cached_value,
            || {},
            on_changed,
            map_sqlite_err,
            map_io_err,
        )
    }

    fn read_if_changed_with_hook<T, E>(
        &mut self,
        has_cached_value: bool,
        before_open_hook: impl FnOnce(),
        on_changed: impl FnOnce(&Connection, bool) -> Result<T, E>,
        map_sqlite_err: impl Fn(rusqlite::Error) -> E,
        map_io_err: impl Fn(std::io::Error) -> E,
    ) -> Result<CacheCheck<T>, E> {
        let before_open_sys = SystemTime::now();
        let stamp_before = match capture_path_stamp(&self.path) {
            Ok(stamp) => stamp,
            Err(err) => {
                self.invalidate();
                return Err(map_io_err(err));
            }
        };

        if let (true, Some(pinned), Some(curr)) = (
            has_cached_value,
            self.cached.as_ref(),
            stamp_before.as_ref(),
        ) {
            if &pinned.stamp == curr && pinned.is_quiet_at(before_open_sys) {
                return Ok(CacheCheck::Unchanged);
            }
        }

        let prev_pinned_wal = self.cached.as_ref().and_then(|p| p.stamp.wal);
        let live_identity = stamp_before
            .as_ref()
            .map(|s| s.db.identity)
            .or_else(|| FileIdentity::from_path(&self.path));
        // Fail closed to `file_replaced = true` whenever identity is missing or differs.
        let file_replaced = match (self.last_db_identity, live_identity) {
            (Some(prev), Some(curr)) => prev != curr,
            _ => true,
        };

        before_open_hook();

        let conn = open_read_only(&self.path, self.busy_timeout).map_err(&map_sqlite_err)?;
        let guard = RollbackGuard::begin_deferred(&conn).map_err(&map_sqlite_err)?;
        let result = on_changed(&conn, file_replaced);
        let value = match result {
            Ok(val) => val,
            Err(err) => {
                guard.finish();
                drop(conn);
                // Do not pin a stamp across a failed read (e.g. SQLITE_BUSY).
                self.cached = None;
                return Err(err);
            }
        };
        guard.finish();
        drop(conn);

        let stamp_after = capture_path_stamp(&self.path).ok().flatten();
        let observed_at_sys = SystemTime::now();
        let observed_at_mono = Instant::now();

        match (stamp_before, stamp_after) {
            (Some(before), Some(after)) if before.consistent_across_read(&after) => {
                self.last_db_identity = Some(after.db.identity);
                self.cached =
                    before
                        .newest_pre_open_timestamp(prev_pinned_wal)
                        .map(|newest_before_ts| PinnedStamp {
                            stamp: after,
                            before_open_sys,
                            newest_before_ts,
                            observed_at_sys,
                            observed_at_mono,
                        });
            }
            _ => {
                self.invalidate();
            }
        }

        Ok(CacheCheck::Reloaded(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "herdr-sqlite-cache-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn init_kv_db(path: &Path, journal_mode: &str, value: &str) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(&format!(
            "PRAGMA journal_mode={journal_mode};
             CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);"
        ))
        .unwrap();
        conn.execute("INSERT INTO kv (k, v) VALUES ('x', ?1)", [value])
            .unwrap();
    }

    fn read_kv(conn: &Connection) -> Result<String, String> {
        conn.query_row("SELECT v FROM kv WHERE k = 'x'", [], |row| row.get(0))
            .map_err(|e| e.to_string())
    }

    #[test]
    fn quiet_window_enables_zero_sqlite_open_unchanged_hit_and_reloads_on_write() {
        let dir = temp_dir("quiet-hit");
        let db = dir.join("test.db");
        init_kv_db(&db, "WAL", "v1");

        // Wait past the 100 ms quiet window after creation so the DB is quiet
        // before our first observation.
        std::thread::sleep(Duration::from_millis(120));

        let mut cache = SqliteReadCache::new(db.clone(), Duration::from_millis(100));
        let mut opens = 0usize;
        let first = cache
            .read_if_changed(
                false,
                |conn, replaced| {
                    opens += 1;
                    assert!(replaced);
                    read_kv(conn)
                },
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(first, CacheCheck::Reloaded(ref v) if v == "v1"));
        assert_eq!(opens, 1);

        // Immediately (< 100 ms): quiet-window guard forces re-verification.
        let hot = cache
            .read_if_changed(
                true,
                |conn, replaced| {
                    opens += 1;
                    assert!(!replaced);
                    read_kv(conn)
                },
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(hot, CacheCheck::Reloaded(ref v) if v == "v1"));
        assert_eq!(opens, 2);

        // Wait past the 100 ms quiet window: next poll hits stat-only Unchanged
        // with zero SQLite opens!
        std::thread::sleep(Duration::from_millis(120));
        let unchanged = cache
            .read_if_changed(
                true,
                |_conn, _replaced| -> Result<String, String> {
                    opens += 1;
                    panic!("stat-only quiet hit must not open SQLite");
                },
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(unchanged, CacheCheck::Unchanged));
        assert_eq!(opens, 2);

        // External write invalidates the stamp immediately.
        let writer = Connection::open(&db).unwrap();
        writer
            .execute("UPDATE kv SET v = 'v2' WHERE k = 'x'", [])
            .unwrap();
        drop(writer);

        let updated = cache
            .read_if_changed(
                true,
                |conn, _replaced| {
                    opens += 1;
                    read_kv(conn)
                },
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(updated, CacheCheck::Reloaded(ref v) if v == "v2"));
        assert_eq!(opens, 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_empty_rollback_journal_never_returns_unchanged() {
        let dir = temp_dir("journal-volatile");
        let db = dir.join("test.db");
        // PERSIST mode leaves a real non-empty -journal sidecar on disk that a
        // read-only connection can read cleanly, while our cache treats any
        // non-empty -journal as volatile and never returns stat-only Unchanged.
        init_kv_db(&db, "PERSIST", "v1");
        let journal = sidecar_path_for(&db, "-journal");
        assert!(
            std::fs::metadata(&journal).is_ok_and(|m| m.len() > 0),
            "PERSIST journal mode must leave a non-empty -journal file"
        );
        std::thread::sleep(Duration::from_millis(120));

        let mut cache = SqliteReadCache::new(db.clone(), Duration::from_millis(100));
        let first = cache
            .read_if_changed(
                false,
                |conn, _| read_kv(conn),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(first, CacheCheck::Reloaded(ref v) if v == "v1"));

        std::thread::sleep(Duration::from_millis(120));
        let mut called = false;
        let check = cache
            .read_if_changed(
                true,
                |conn, _| {
                    called = true;
                    read_kv(conn)
                },
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(called, "non-empty -journal must bypass stat-only Unchanged");
        assert!(matches!(check, CacheCheck::Reloaded(ref v) if v == "v1"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn aba_path_swap_around_open_never_pins_b_under_a_stamp() {
        let dir = temp_dir("aba-swap");
        let db_a = dir.join("live.db");
        let db_b = dir.join("other.db");
        let db_tmp = dir.join("saved-a.db");
        init_kv_db(&db_a, "DELETE", "value-A");
        init_kv_db(&db_b, "DELETE", "value-B");

        // Wait past quiet window so A's initial timestamps are old.
        std::thread::sleep(Duration::from_millis(120));

        let mut cache = SqliteReadCache::new(db_a.clone(), Duration::from_millis(100));

        // Simulate A -> B -> A swap straddling stamp_before and Connection::open:
        // 1) stamp_before captures original A.
        // 2) before_open_hook swaps A out and puts B at `db_a`.
        // 3) Connection::open opens B and on_changed reads "value-B".
        // 4) Inside on_changed, original A is renamed back to `db_a` (same dev/ino/len/mtime,
        //    but rename updated A's ctime so stamp_before != stamp_after!).
        let swap_res = cache
            .read_if_changed_with_hook(
                false,
                || {
                    std::fs::rename(&db_a, &db_tmp).unwrap();
                    std::fs::rename(&db_b, &db_a).unwrap();
                },
                |conn, _replaced| {
                    let v = read_kv(conn)?;
                    std::fs::rename(&db_a, &db_b).unwrap();
                    std::fs::rename(&db_tmp, &db_a).unwrap();
                    Ok::<_, String>(v)
                },
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(swap_res, CacheCheck::Reloaded(ref v) if v == "value-B"));
        assert!(
            cache.cached.is_none(),
            "A->B->A swap must leave cached stamp unpinned so B's data is never served for A"
        );

        // Even after sleeping past the quiet window, the next poll MUST reload A's data
        // (never returning Unchanged with B's stale data or retaining B's handle!).
        std::thread::sleep(Duration::from_millis(120));
        let next = cache
            .read_if_changed(
                true,
                |conn, _replaced| read_kv(conn),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(
            matches!(next, CacheCheck::Reloaded(ref v) if v == "value-A"),
            "poll after A->B->A swap must reload and observe value-A"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
