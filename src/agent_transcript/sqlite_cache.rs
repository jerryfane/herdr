//! Shared SQLite change-detection and file-identity helpers for transcript
//! caches (`agy` conversation `.db` files and `omp` `history.db`).
//!
//! ## POSIX locking safety
//!
//! On POSIX systems (`#[cfg(unix)]`), opening and closing *any* file descriptor
//! referencing an inode releases **all** `fcntl` advisory locks held by the
//! entire process on that inode — including active locks held by `libsqlite3`
//! on other connections to the same `.db` or `-shm` file.
//!
//! Therefore, on Unix this module **never** calls `std::fs::File::open` on a
//! SQLite `.db`, `-wal`, or `-shm` file. Instead it checks file replacement via
//! pure `stat` (`std::fs::metadata` `(dev, ino)`) and keeps a read-only
//! `rusqlite::Connection` whose `PRAGMA data_version` advances on every commit
//! by any other connection (WAL, rollback journal, checkpoint, same-process or
//! external) while `libsqlite3` safely reference-counts the underlying fds.
//!
//! On Windows (`#[cfg(windows)]`), file locks are per-handle (not process-wide)
//! and holding an idle SQLite connection open can prevent file deletion or
//! renaming. There we use `GetFileInformationByHandle` (`volume_serial`,
//! `file_index`) together with a short-lived header/WAL/SHM stamp and open
//! short-lived read-only connections only when the stamp changes.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};

/// Platform file identity used to detect atomic file replacement (rename /
/// unlink+recreate) on a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(windows)]
    volume_serial: u32,
    #[cfg(windows)]
    file_index: u64,
}

impl FileIdentity {
    #[cfg(unix)]
    fn of_unix_meta(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
}

/// File identity for `path`.
///
/// On Unix this performs a pure `stat` (no file open/close, safe for POSIX
/// `fcntl` locks). On Windows it queries `GetFileInformationByHandle`. Returns
/// `None` if identity cannot be established; callers must fail closed.
pub(super) fn file_identity_of_path(path: &Path) -> Option<FileIdentity> {
    #[cfg(unix)]
    {
        let meta = std::fs::metadata(path).ok()?;
        Some(FileIdentity::of_unix_meta(&meta))
    }
    #[cfg(windows)]
    {
        let file = File::open(path).ok()?;
        file_identity_of_file(&file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        None
    }
}

/// File identity for an already-open `File` handle.
pub(super) fn file_identity_of_file(file: &File) -> Option<FileIdentity> {
    #[cfg(unix)]
    {
        let meta = file.metadata().ok()?;
        Some(FileIdentity::of_unix_meta(&meta))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle as _;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        };

        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return None;
        }
        let file_index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
        Some(FileIdentity {
            volume_serial: info.dwVolumeSerialNumber,
            file_index,
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        None
    }
}

/// Result of checking a cached SQLite database for updates.
pub(super) enum CacheCheck<T> {
    /// Database file identity and contents have not changed since the last
    /// successful load; callers may reuse their cached value without querying.
    Unchanged,
    /// Database changed (or had no cached snapshot yet) and was reloaded from a
    /// single consistent `BEGIN DEFERRED` read transaction.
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

#[cfg(unix)]
#[derive(Debug)]
pub(super) struct SqliteReadCache {
    path: PathBuf,
    busy_timeout: Duration,
    file_id: Option<FileIdentity>,
    conn: Option<Connection>,
    last_data_version: Option<i64>,
}

#[cfg(unix)]
impl SqliteReadCache {
    pub(super) fn new(path: PathBuf, busy_timeout: Duration) -> Self {
        Self {
            path,
            busy_timeout,
            file_id: None,
            conn: None,
            last_data_version: None,
        }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn invalidate(&mut self) {
        self.conn = None;
        self.file_id = None;
        self.last_data_version = None;
    }

    /// Check whether the SQLite DB at `self.path` changed since the last
    /// successful load, and if so run `on_changed(conn, file_replaced)` inside
    /// a single `BEGIN DEFERRED` read transaction.
    ///
    /// Never calls raw `File::open` on `.db`, `-wal`, or `-shm`.
    pub(super) fn read_if_changed<T, E>(
        &mut self,
        has_cached_value: bool,
        on_changed: impl FnOnce(&Connection, bool) -> Result<T, E>,
        map_sqlite_err: impl Fn(rusqlite::Error) -> E,
        map_io_err: impl Fn(std::io::Error) -> E,
    ) -> Result<CacheCheck<T>, E> {
        let live_id = match std::fs::metadata(&self.path) {
            Ok(meta) => FileIdentity::of_unix_meta(&meta),
            Err(err) => {
                self.invalidate();
                return Err(map_io_err(err));
            }
        };

        let mut file_replaced = false;
        if self.conn.is_none() || self.file_id != Some(live_id) {
            file_replaced = true;
            self.invalidate();
            let conn = open_read_only(&self.path, self.busy_timeout).map_err(&map_sqlite_err)?;
            let after_open_id = file_identity_of_path(&self.path);
            self.conn = Some(conn);
            self.file_id = (after_open_id == Some(live_id)).then_some(live_id);
        }

        if !file_replaced && has_cached_value {
            if let (Some(conn), Some(prev_ver)) = (self.conn.as_ref(), self.last_data_version) {
                let live_ver: i64 = conn
                    .query_row("PRAGMA data_version;", [], |row| row.get(0))
                    .map_err(&map_sqlite_err)?;
                if live_ver == prev_ver {
                    return Ok(CacheCheck::Unchanged);
                }
            }
        }

        let Some(conn) = self.conn.as_ref() else {
            return Err(map_io_err(std::io::Error::other(
                "sqlite cache connection unavailable",
            )));
        };

        let guard = RollbackGuard::begin_deferred(conn).map_err(&map_sqlite_err)?;
        let result = on_changed(conn, file_replaced);
        let value = match result {
            Ok(val) => val,
            Err(err) => {
                guard.finish();
                // Do not pin a version across a failed read (e.g. SQLITE_BUSY).
                self.last_data_version = None;
                return Err(err);
            }
        };

        // Read `PRAGMA data_version` inside the same snapshot transaction so
        // any commit arriving after our snapshot will advance `data_version` on
        // the next check.
        let version_in_tx = conn
            .query_row("PRAGMA data_version;", [], |row| row.get::<_, i64>(0))
            .ok();
        guard.finish();

        // Confirm the path still points at the same inode; if replaced mid-read,
        // drop the cached handle so the next poll opens the replacement.
        if self.file_id.is_some() && file_identity_of_path(&self.path) == self.file_id {
            self.last_data_version = version_in_tx;
        } else {
            self.invalidate();
        }

        Ok(CacheCheck::Reloaded(value))
    }
}

#[cfg(not(unix))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileMetaStamp {
    file_id: Option<FileIdentity>,
    len: u64,
    modified: Option<std::time::SystemTime>,
}

#[cfg(not(unix))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct WalMetaStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    hdr: Option<[u8; 32]>,
}

#[cfg(not(unix))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct SqliteDbStamp {
    db_meta: FileMetaStamp,
    db_hdr: [u8; 12],
    wal: Option<WalMetaStamp>,
    shm: Option<([u8; 48], [u8; 4])>,
}

#[cfg(not(unix))]
fn sidecar_path_for(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

#[cfg(not(unix))]
fn sqlite_db_stamp(db_path: &Path) -> Option<SqliteDbStamp> {
    use std::io::Read as _;

    let journal_path = sidecar_path_for(db_path, "-journal");
    if std::fs::metadata(&journal_path).is_ok_and(|m| m.len() > 0) {
        return None;
    }

    let mut db_file = File::open(db_path).ok()?;
    let meta = db_file.metadata().ok()?;
    if meta.len() < 100 {
        return None;
    }
    let file_id = file_identity_of_file(&db_file);
    let db_meta = FileMetaStamp {
        file_id,
        len: meta.len(),
        modified: meta.modified().ok(),
    };
    let mut hdr_buf = [0u8; 100];
    db_file.read_exact(&mut hdr_buf).ok()?;
    drop(db_file);

    let mut db_hdr = [0u8; 12];
    db_hdr[0..4].copy_from_slice(&hdr_buf[24..28]);
    db_hdr[4..8].copy_from_slice(&hdr_buf[28..32]);
    db_hdr[8..12].copy_from_slice(&hdr_buf[92..96]);

    let wal_path = sidecar_path_for(db_path, "-wal");
    let wal = match std::fs::metadata(&wal_path) {
        Ok(wal_meta) => {
            let wal_len = wal_meta.len();
            let wal_mod = wal_meta.modified().ok();
            let wal_hdr = if wal_len >= 32 {
                let mut buf = [0u8; 32];
                match File::open(&wal_path).and_then(|mut f| f.read_exact(&mut buf)) {
                    Ok(()) => Some(buf),
                    Err(_) => return None,
                }
            } else {
                None
            };
            Some(WalMetaStamp {
                len: wal_len,
                modified: wal_mod,
                hdr: wal_hdr,
            })
        }
        Err(_) => None,
    };

    let shm_path = sidecar_path_for(db_path, "-shm");
    let shm = match File::open(&shm_path) {
        Ok(file) => {
            let mut buf = Vec::new();
            match file.take(100).read_to_end(&mut buf) {
                Ok(_) if buf.len() >= 100 => {
                    if buf[0..48] != buf[48..96] {
                        return None;
                    }
                    let mut wal_hdr = [0u8; 48];
                    wal_hdr.copy_from_slice(&buf[0..48]);
                    let mut n_backfill = [0u8; 4];
                    n_backfill.copy_from_slice(&buf[96..100]);
                    Some((wal_hdr, n_backfill))
                }
                _ => return None,
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return None,
    };

    Some(SqliteDbStamp {
        db_meta,
        db_hdr,
        wal,
        shm,
    })
}

#[cfg(not(unix))]
#[derive(Debug)]
pub(super) struct SqliteReadCache {
    path: PathBuf,
    busy_timeout: Duration,
    last_stamp: Option<SqliteDbStamp>,
    last_file_id: Option<FileIdentity>,
}

#[cfg(not(unix))]
impl SqliteReadCache {
    pub(super) fn new(path: PathBuf, busy_timeout: Duration) -> Self {
        Self {
            path,
            busy_timeout,
            last_stamp: None,
            last_file_id: None,
        }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn invalidate(&mut self) {
        self.last_stamp = None;
        self.last_file_id = None;
    }

    pub(super) fn read_if_changed<T, E>(
        &mut self,
        has_cached_value: bool,
        on_changed: impl FnOnce(&Connection, bool) -> Result<T, E>,
        map_sqlite_err: impl Fn(rusqlite::Error) -> E,
        _map_io_err: impl Fn(std::io::Error) -> E,
    ) -> Result<CacheCheck<T>, E> {
        let stamp_before = sqlite_db_stamp(&self.path);
        if let (true, Some(prev), Some(curr)) = (
            has_cached_value,
            self.last_stamp.as_ref(),
            stamp_before.as_ref(),
        ) {
            // Fail closed if file identity could not be established.
            if curr.db_meta.file_id.is_some() && prev == curr {
                return Ok(CacheCheck::Unchanged);
            }
        }

        let live_file_id = stamp_before
            .as_ref()
            .and_then(|s| s.db_meta.file_id)
            .or_else(|| file_identity_of_path(&self.path));
        // Fail closed to `file_replaced = true` whenever identity is missing or differs.
        let file_replaced = match (self.last_file_id, live_file_id) {
            (Some(prev), Some(curr)) => prev != curr,
            _ => true,
        };

        let conn = open_read_only(&self.path, self.busy_timeout).map_err(&map_sqlite_err)?;
        let guard = RollbackGuard::begin_deferred(&conn).map_err(&map_sqlite_err)?;
        let result = on_changed(&conn, file_replaced);
        let value = match result {
            Ok(val) => val,
            Err(err) => {
                guard.finish();
                self.last_stamp = None;
                return Err(err);
            }
        };
        guard.finish();
        drop(conn);

        let verified_stamp = stamp_before.filter(|before| {
            before.db_meta.file_id.is_some() && sqlite_db_stamp(&self.path).as_ref() == Some(before)
        });
        self.last_stamp = verified_stamp;
        self.last_file_id = live_file_id;

        Ok(CacheCheck::Reloaded(value))
    }
}
