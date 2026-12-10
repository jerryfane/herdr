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
//! - **Platform-matched VFS path resolution.** On Unix, SQLite's
//!   `unixFullPathname` resolves symlinks before deriving `-wal` and
//!   `-journal` sidecars (`std::fs::canonicalize`). On Windows, SQLite's
//!   `winFullPathname` calls `GetFullPathNameW`, preserving symlink aliases, so
//!   an external writer may open either the alias or the physical target;
//!   `resolve_vfs_db_path` adds the extended-length verbatim prefix (`\\?\` /
//!   `\\?\UNC\`) for long paths beyond `MAX_PATH` (and `open_read_only`
//!   selects SQLite's bundled `win32-longpath` VFS above the default `win32`
//!   VFS's 1,040-byte pathname budget), detects symlink/alias paths against
//!   `std::fs::canonicalize`, chooses the spelling with active `-wal`/`-journal`
//!   sidecars when symlinked, and leaves symlinked Windows paths unpinned so
//!   alias-writer and target-writer commits are always observed live. For
//!   pinnable paths, `SqliteReadCache` verifies the actual opened SQLite handle
//!   while the connection is still open (`sqlite3_db_filename` +
//!   `SQLITE_FCNTL_HAS_MOVED` on Unix; `SQLITE_FCNTL_WIN32_GET_HANDLE` +
//!   `GetFileInformationByHandle` on Windows), and re-verifies path resolution
//!   and metadata after close so symlink retargeting or ancestor `A -> B -> A`
//!   swaps never pin one target's data under another target's stamp.
//! - **100 ms quiet-window guard.** Coarse OS filesystem timestamp ticks can
//!   assign the same `mtime`/`ctime` to two writes in the same tick. A
//!   `stat`-only `CacheCheck::Unchanged` hit is allowed only when the database
//!   and WAL were already quiet for at least 100 ms before the cached read
//!   snapshot began, at least 100 ms have elapsed since `(resolved_path, stamp)`
//!   was first observed unchanged (preserved across reloads of the same
//!   generation so fast polling still stabilizes), at least 100 ms have elapsed
//!   since every timestamp in the pinned stamp, and no non-empty rollback
//!   `-journal` exists.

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

/// Conservative UTF-8 byte threshold below SQLite's default `win32` VFS
/// `mxPathname` (`SQLITE_WIN32_MAX_PATH_BYTES = 1040`, minus 8 bytes reserved
/// for `-journal` / `-wal` sidecar suffixes = 1032). Paths exceeding this
/// threshold open via SQLite's bundled `win32-longpath` VFS
/// (`SQLITE_WINNT_MAX_PATH_BYTES`).
#[cfg(windows)]
const WINDOWS_DEFAULT_VFS_MAX_PATH_BYTES: usize = 1000;

fn open_read_only(path: &Path, busy_timeout: Duration) -> rusqlite::Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    #[cfg(windows)]
    let conn = if path.as_os_str().as_encoded_bytes().len() > WINDOWS_DEFAULT_VFS_MAX_PATH_BYTES {
        Connection::open_with_flags_and_vfs(path, flags, "win32-longpath")?
    } else {
        Connection::open_with_flags(path, flags)?
    };
    #[cfg(not(windows))]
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

/// Prefix a `GetFullPathNameW`-normalized absolute Windows UTF-16 path with
/// `\\?\` (drive path) or `\\?\UNC\` (UNC path). Returns `None` when the path
/// already carries a `\\?\` or `\\.\` prefix or is not an absolute drive/UNC
/// path so callers can reuse the input `PathBuf` without reallocating.
#[cfg(any(windows, test))]
fn windows_extended_prefix_wide(units: &[u16]) -> Option<Vec<u16>> {
    const BACKSLASH: u16 = b'\\' as u16;
    const COLON: u16 = b':' as u16;
    const QUESTION: u16 = b'?' as u16;
    const DOT: u16 = b'.' as u16;

    // Already verbatim (`\\?\...`) or Win32 device namespace (`\\.\...`).
    if units.len() >= 3
        && units[0] == BACKSLASH
        && units[1] == BACKSLASH
        && (units[2] == QUESTION || units[2] == DOT)
        && (units.len() == 3 || units[3] == BACKSLASH)
    {
        return None;
    }

    // UNC path: `\\server\share\...` -> `\\?\UNC\server\share\...`.
    if units.len() >= 3 && units[0] == BACKSLASH && units[1] == BACKSLASH && units[2] != BACKSLASH {
        let mut out = Vec::with_capacity(units.len() + 6);
        out.extend_from_slice(&[
            BACKSLASH,
            BACKSLASH,
            QUESTION,
            BACKSLASH,
            b'U' as u16,
            b'N' as u16,
            b'C' as u16,
            BACKSLASH,
        ]);
        out.extend_from_slice(&units[2..]);
        return Some(out);
    }

    // Drive-letter absolute path: `C:\...` -> `\\?\C:\...`.
    if units.len() >= 3
        && u8::try_from(units[0]).is_ok_and(|b| b.is_ascii_alphabetic())
        && units[1] == COLON
        && units[2] == BACKSLASH
    {
        let mut out = Vec::with_capacity(units.len() + 4);
        out.extend_from_slice(&[BACKSLASH, BACKSLASH, QUESTION, BACKSLASH]);
        out.extend_from_slice(units);
        return Some(out);
    }

    None
}

#[cfg(windows)]
fn ensure_windows_extended_prefix(abs: PathBuf) -> PathBuf {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};

    let wide: Vec<u16> = abs.as_os_str().encode_wide().collect();
    match windows_extended_prefix_wide(&wide) {
        Some(extended) => PathBuf::from(OsString::from_wide(&extended)),
        None => abs,
    }
}

#[cfg(test)]
fn ensure_windows_extended_prefix_str(path: &str) -> String {
    let wide: Vec<u16> = path.encode_utf16().collect();
    match windows_extended_prefix_wide(&wide) {
        Some(extended) => String::from_utf16(&extended).expect("valid UTF-16"),
        None => path.to_owned(),
    }
}

#[cfg(windows)]
fn os_str_eq_ignore_ascii_case(a: &std::ffi::OsStr, b: &std::ffi::OsStr) -> bool {
    use std::os::windows::ffi::OsStrExt as _;

    let fold = |u: u16| u8::try_from(u).map_or(u, |byte| u16::from(byte.to_ascii_lowercase()));
    a.encode_wide().map(fold).eq(b.encode_wide().map(fold))
}

#[cfg(windows)]
fn windows_path_is_symlink_or_alias(alias_path: &Path, canonical_path: &Path) -> bool {
    let self_is_symlink = match std::fs::symlink_metadata(alias_path) {
        Ok(meta) => meta.file_type().is_symlink(),
        Err(_) => return true,
    };
    if self_is_symlink {
        return true;
    }
    if os_str_eq_ignore_ascii_case(alias_path.as_os_str(), canonical_path.as_os_str()) {
        return false;
    }
    // `alias_path` and `canonical_path` differ beyond ASCII case (e.g. an 8.3
    // short path component such as `RUNNER~1`, a directory symlink/junction, or
    // an 8.3 short leaf filename). Treat a differing leaf filename or any
    // symlink ancestor as an alias while preserving fast pinning for benign 8.3
    // short directory prefixes whose sidecars resolve to the same NTFS entry.
    match (alias_path.file_name(), canonical_path.file_name()) {
        (Some(alias_name), Some(canon_name))
            if os_str_eq_ignore_ascii_case(alias_name, canon_name) => {}
        _ => return true,
    }
    for ancestor in alias_path.ancestors().skip(1) {
        if ancestor.parent().is_none() {
            break;
        }
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.file_type().is_symlink() => return true,
            Ok(_) => {}
            Err(_) => return true,
        }
    }
    false
}

#[cfg(windows)]
fn windows_has_active_sidecar(db_path: &Path) -> bool {
    // Require `len() > 0` so an empty 0-byte `-wal` materialized by a prior
    // read-only open never masks a live writer's non-empty `-wal` on the
    // other spelling.
    std::fs::metadata(sidecar_path_for(db_path, "-wal")).is_ok_and(|meta| meta.len() > 0)
        || std::fs::metadata(sidecar_path_for(db_path, "-journal")).is_ok_and(|meta| meta.len() > 0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedVfsPath {
    path: PathBuf,
    pin_allowed: bool,
}

/// Resolve `path` using the platform SQLite VFS path semantics so sidecar
/// stamping (`.db`, `-wal`, `-journal`) and `open_read_only` target the exact
/// path that SQLite derives sidecars from.
fn resolve_vfs_db_path(path: &Path) -> std::io::Result<ResolvedVfsPath> {
    #[cfg(unix)]
    {
        Ok(ResolvedVfsPath {
            path: std::fs::canonicalize(path)?,
            pin_allowed: true,
        })
    }
    #[cfg(windows)]
    {
        let alias_path = ensure_windows_extended_prefix(std::path::absolute(path)?);
        let canonical_path = match std::fs::canonicalize(&alias_path) {
            Ok(canonical) => canonical,
            Err(err) if err.kind() == ErrorKind::NotFound => return Err(err),
            Err(_) => {
                return Ok(ResolvedVfsPath {
                    path: alias_path,
                    pin_allowed: false,
                });
            }
        };
        if !windows_path_is_symlink_or_alias(&alias_path, &canonical_path) {
            return Ok(ResolvedVfsPath {
                path: alias_path,
                pin_allowed: true,
            });
        }
        // Prefer the spelling that has a live non-empty WAL/journal sidecar.
        // When neither spelling has an active sidecar yet, default to the
        // canonical target so a read-only open never materializes an empty
        // `alias.db-wal` beside a symlink before a target writer starts.
        let chosen = if windows_has_active_sidecar(&alias_path)
            && !windows_has_active_sidecar(&canonical_path)
        {
            alias_path
        } else {
            canonical_path
        };
        Ok(ResolvedVfsPath {
            path: chosen,
            pin_allowed: false,
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok(ResolvedVfsPath {
            path: std::path::absolute(path)?,
            pin_allowed: true,
        })
    }
}

/// Verify while `conn` is STILL OPEN that the database handle SQLite actually
/// opened matches `(open_path, expected_identity)` and that `configured_path`
/// still resolves to `open_path`.
///
/// Catches `A -> B -> A` swaps around `open_read_only` (including ancestor
/// directory symlink or rename swaps where `A`'s file metadata is completely
/// unchanged before vs. after the read). Fails closed (`false`) on any
/// mismatch or FFI error.
#[cfg(unix)]
fn verify_open_connection_matches(
    conn: &Connection,
    configured_path: &Path,
    open_path: &Path,
    expected_identity: FileIdentity,
) -> bool {
    use std::ffi::{c_int, c_void, CStr, OsStr};
    use std::os::unix::ffi::OsStrExt as _;

    // 1. Verify the exact path SQLite opened (`pFile->zPath`). If `open_path`
    //    or any ancestor component was swapped to a symlink pointing elsewhere
    //    before `open_read_only`, `unixFullPathname` resolved it to that other
    //    target's canonical path, so `sqlite3_db_filename` differs even if the
    //    symlink was already restored back to `A` during `on_changed`.
    let db_filename_ptr =
        unsafe { rusqlite::ffi::sqlite3_db_filename(conn.handle(), c"main".as_ptr()) };
    if db_filename_ptr.is_null() {
        return false;
    }
    let opened_path = Path::new(OsStr::from_bytes(
        unsafe { CStr::from_ptr(db_filename_ptr) }.to_bytes(),
    ));
    if opened_path != open_path {
        return false;
    }

    // 2. While `conn` is open, confirm `configured_path` still resolves to
    //    `open_path` and `open_path` still points to `expected_identity`. This
    //    catches swaps that have not yet been restored before `drop(conn)`.
    if !resolve_vfs_db_path(configured_path).is_ok_and(|resolved| resolved.path == open_path) {
        return false;
    }
    if FileIdentity::from_path(open_path) != Some(expected_identity) {
        return false;
    }

    // 3. Query `SQLITE_FCNTL_HAS_MOVED` (`fileHasMoved` in sqlite3.c), which
    //    compares `stat(pFile->zPath).st_ino` directly against the opened
    //    `unixFile`'s `pInode->fileId.ino` with zero raw `File::open` calls
    //    (preserving POSIX `fcntl` advisory locks). If an `A -> B -> A` swap
    //    restored `A` before step 2, `stat(zPath)` sees `A`'s inode while
    //    `pFile` holds `B`'s inode, returning `has_moved != 0`.
    let mut has_moved: c_int = 1;
    let rc = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            conn.handle(),
            c"main".as_ptr(),
            rusqlite::ffi::SQLITE_FCNTL_HAS_MOVED,
            std::ptr::from_mut(&mut has_moved).cast::<c_void>(),
        )
    };
    if rc != rusqlite::ffi::SQLITE_OK || has_moved != 0 {
        return false;
    }

    // 4. Re-check resolution and identity after `SQLITE_FCNTL_HAS_MOVED`.
    resolve_vfs_db_path(configured_path).is_ok_and(|resolved| resolved.path == open_path)
        && FileIdentity::from_path(open_path) == Some(expected_identity)
}

#[cfg(windows)]
fn verify_open_connection_matches(
    conn: &Connection,
    configured_path: &Path,
    open_path: &Path,
    expected_identity: FileIdentity,
) -> bool {
    use std::ffi::c_void;
    use std::os::windows::io::RawHandle;

    let mut handle: RawHandle = std::ptr::null_mut();
    let rc = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            conn.handle(),
            c"main".as_ptr(),
            rusqlite::ffi::SQLITE_FCNTL_WIN32_GET_HANDLE,
            std::ptr::from_mut(&mut handle).cast::<c_void>(),
        )
    };
    if rc != rusqlite::ffi::SQLITE_OK {
        return false;
    }
    // SAFETY: `conn` remains open for the duration of this call, so the Win32
    // `HANDLE` returned by `SQLITE_FCNTL_WIN32_GET_HANDLE` is valid.
    let opened_identity = unsafe { FileIdentity::from_raw_handle(handle) };
    if opened_identity != Some(expected_identity) {
        return false;
    }
    resolve_vfs_db_path(configured_path)
        .is_ok_and(|resolved| resolved.pin_allowed && resolved.path == open_path)
}

#[cfg(not(any(unix, windows)))]
fn verify_open_connection_matches(
    _conn: &Connection,
    _configured_path: &Path,
    _open_path: &Path,
    _expected_identity: FileIdentity,
) -> bool {
    false
}

#[derive(Debug, Clone)]
struct PinnedStamp {
    stamp: SqlitePathStamp,
    before_open_sys: SystemTime,
    newest_before_ts: SystemTime,
    /// Wall-clock time when `(vfs_path, stamp)` was first observed unchanged.
    /// Preserved across reloads of the same `(vfs_path, stamp)` so polling
    /// faster than `QUIET_WINDOW` still stabilizes to `Unchanged`.
    stable_since_sys: SystemTime,
    /// Monotonic time when `(vfs_path, stamp)` was first observed unchanged.
    stable_since_mono: Instant,
}

impl PinnedStamp {
    fn is_quiet_at(&self, now_sys: SystemTime) -> bool {
        self.before_open_sys
            .duration_since(self.newest_before_ts)
            .is_ok_and(|d| d >= QUIET_WINDOW)
            && now_sys
                .duration_since(self.stable_since_sys)
                .is_ok_and(|d| d >= QUIET_WINDOW)
            && self.stable_since_mono.elapsed() >= QUIET_WINDOW
            && now_sys
                .duration_since(self.newest_before_ts)
                .is_ok_and(|d| d >= QUIET_WINDOW)
    }
}

/// Last verified SQLite target observed on `SqliteReadCache::path`, owning the
/// resolved VFS path once and optionally carrying a quiet-checkable
/// `PinnedStamp` for that exact path.
#[derive(Debug)]
struct VerifiedTarget {
    vfs_path: PathBuf,
    db_identity: FileIdentity,
    pinned: Option<PinnedStamp>,
}

#[derive(Debug)]
pub(super) struct SqliteReadCache {
    path: PathBuf,
    busy_timeout: Duration,
    target: Option<VerifiedTarget>,
}

impl SqliteReadCache {
    pub(super) fn new(path: PathBuf, busy_timeout: Duration) -> Self {
        Self {
            path,
            busy_timeout,
            target: None,
        }
    }

    #[cfg(test)]
    fn has_pinned_stamp(&self) -> bool {
        self.target.as_ref().is_some_and(|t| t.pinned.is_some())
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn invalidate(&mut self) {
        self.target = None;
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
        self.read_if_changed_with_hooks(
            has_cached_value,
            || {},
            || {},
            on_changed,
            map_sqlite_err,
            map_io_err,
        )
    }

    #[cfg(all(test, unix))]
    fn read_if_changed_with_hook<T, E>(
        &mut self,
        has_cached_value: bool,
        before_open_hook: impl FnOnce(),
        on_changed: impl FnOnce(&Connection, bool) -> Result<T, E>,
        map_sqlite_err: impl Fn(rusqlite::Error) -> E,
        map_io_err: impl Fn(std::io::Error) -> E,
    ) -> Result<CacheCheck<T>, E> {
        self.read_if_changed_with_hooks(
            has_cached_value,
            before_open_hook,
            || {},
            on_changed,
            map_sqlite_err,
            map_io_err,
        )
    }

    fn read_if_changed_with_hooks<T, E>(
        &mut self,
        has_cached_value: bool,
        before_open_hook: impl FnOnce(),
        after_verify_before_close_hook: impl FnOnce(),
        on_changed: impl FnOnce(&Connection, bool) -> Result<T, E>,
        map_sqlite_err: impl Fn(rusqlite::Error) -> E,
        map_io_err: impl Fn(std::io::Error) -> E,
    ) -> Result<CacheCheck<T>, E> {
        let before_open_sys = SystemTime::now();
        // Resolve the configured path using the platform VFS semantics once so
        // stamping (`.db`, `-wal`, `-journal`) and `Connection::open_with_flags`
        // target the exact same path that SQLite derives sidecars from. If
        // resolution fails with anything other than `NotFound`, fail closed on
        // caching and read `&self.path` directly without pinning a stamp.
        let resolved_before = match resolve_vfs_db_path(&self.path) {
            Ok(resolved) => Some(resolved),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                self.invalidate();
                return Err(map_io_err(err));
            }
            Err(_) => None,
        };
        let stamp_before = match resolved_before.as_ref() {
            Some(resolved) => match capture_path_stamp(&resolved.path) {
                Ok(stamp) => stamp,
                Err(err) => {
                    self.invalidate();
                    return Err(map_io_err(err));
                }
            },
            None => None,
        };

        if let (true, Some(target), Some(resolved), Some(curr)) = (
            has_cached_value,
            self.target.as_ref(),
            resolved_before.as_ref(),
            stamp_before.as_ref(),
        ) {
            if let Some(pinned) = target.pinned.as_ref() {
                if resolved.pin_allowed
                    && target.vfs_path == resolved.path
                    && &pinned.stamp == curr
                    && pinned.is_quiet_at(before_open_sys)
                {
                    return Ok(CacheCheck::Unchanged);
                }
            }
        }

        let prev_pinned_wal = self.target.as_ref().and_then(|target| {
            (resolved_before.as_ref().map(|r| r.path.as_path()) == Some(target.vfs_path.as_path()))
                .then_some(target.pinned.as_ref()?.stamp.wal)?
        });
        let open_path = resolved_before
            .as_ref()
            .map_or(self.path.as_path(), |r| r.path.as_path());
        let live_identity = stamp_before
            .as_ref()
            .map(|s| s.db.identity)
            .or_else(|| FileIdentity::from_path(open_path));
        // Fail closed to `file_replaced = true` whenever the resolved VFS path
        // or file identity is missing or differs.
        let file_replaced = match (
            self.target.as_ref(),
            resolved_before.as_ref(),
            live_identity,
        ) {
            (Some(prev), Some(curr), Some(curr_id)) => {
                prev.vfs_path != curr.path || prev.db_identity != curr_id
            }
            _ => true,
        };

        before_open_hook();

        let conn = open_read_only(open_path, self.busy_timeout).map_err(&map_sqlite_err)?;
        let guard = RollbackGuard::begin_deferred(&conn).map_err(&map_sqlite_err)?;
        let result = on_changed(&conn, file_replaced);
        let value = match result {
            Ok(val) => val,
            Err(err) => {
                guard.finish();
                drop(conn);
                // Do not pin a stamp across a failed read (e.g. SQLITE_BUSY).
                if let Some(target) = self.target.as_mut() {
                    target.pinned = None;
                }
                return Err(err);
            }
        };

        // Verify the actual opened SQLite handle while `conn` is STILL OPEN so
        // an `A -> B -> A` swap around `open_read_only` (including ancestor
        // component swaps that leave `A`'s file metadata untouched) can never
        // pin `B`'s data under `A`'s stamp. Skip verification and pinning when
        // the resolved path disallows pinning (e.g. Windows symlink alias).
        let opened_matches_before = match (resolved_before.as_ref(), stamp_before.as_ref()) {
            (Some(resolved), Some(before)) if resolved.pin_allowed => {
                verify_open_connection_matches(
                    &conn,
                    &self.path,
                    &resolved.path,
                    before.db.identity,
                )
            }
            _ => false,
        };

        after_verify_before_close_hook();

        guard.finish();
        drop(conn);

        // Re-verify that `self.path` still resolves to `resolved_before` and
        // that the target's stamp remained consistent across the read;
        // otherwise leave the read unpinned.
        let resolved_after = if opened_matches_before {
            resolve_vfs_db_path(&self.path).ok()
        } else {
            None
        };
        let stamp_after = match (resolved_before.as_ref(), resolved_after.as_ref()) {
            (Some(before), Some(after)) if after.pin_allowed && before.path == after.path => {
                capture_path_stamp(&before.path).ok().flatten()
            }
            _ => None,
        };
        let observed_at_sys = SystemTime::now();
        let observed_at_mono = Instant::now();

        match (
            opened_matches_before,
            resolved_before,
            stamp_before,
            stamp_after,
        ) {
            (true, Some(resolved), Some(before), Some(after))
                if resolved.pin_allowed && before.consistent_across_read(&after) =>
            {
                // Compare `before` (captured prior to our own `open_read_only`,
                // which may invoke `fchown` on `-wal` and advance `after.wal.ctime`
                // on Unix when running as root) against the previously pinned
                // stamp. If nothing changed externally between the previous read
                // and this one, preserve `stable_since` so fast polling still
                // completes the quiet window instead of resetting it every poll.
                let (stable_since_sys, stable_since_mono) = match self
                    .target
                    .as_ref()
                    .filter(|prev| prev.vfs_path == resolved.path)
                    .and_then(|prev| prev.pinned.as_ref())
                {
                    Some(prev_pinned)
                        if prev_pinned.stamp == before
                            && observed_at_sys >= prev_pinned.stable_since_sys =>
                    {
                        (prev_pinned.stable_since_sys, prev_pinned.stable_since_mono)
                    }
                    _ => (observed_at_sys, observed_at_mono),
                };
                let pinned =
                    before
                        .newest_pre_open_timestamp(prev_pinned_wal)
                        .map(|newest_before_ts| PinnedStamp {
                            stamp: after,
                            before_open_sys,
                            newest_before_ts,
                            stable_since_sys,
                            stable_since_mono,
                        });
                self.target = Some(VerifiedTarget {
                    vfs_path: resolved.path,
                    db_identity: after.db.identity,
                    pinned,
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
            !cache.has_pinned_stamp(),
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

    #[cfg(unix)]
    #[test]
    fn aba_at_canonical_parent_component_never_pins_b_under_a_stamp() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("aba-parent-component");
        let dir_a = dir.join("live");
        let dir_b = dir.join("other");
        let dir_saved = dir.join("saved-live");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        let db_live = dir_a.join("history.db");
        let db_b = dir_b.join("history.db");
        init_kv_db(&db_live, "DELETE", "value-A");
        init_kv_db(&db_b, "DELETE", "value-B");

        // Wait past quiet window so A's initial timestamps are old.
        std::thread::sleep(Duration::from_millis(120));

        // 1) Ancestor symlink swap: dir_a -> symlink(dir_b) before open,
        //    restored back to real dir_a inside on_changed while conn is open.
        //    Because `live/history.db` itself is untouched, its dev/ino/len/mtime/ctime
        //    are bit-for-bit identical before and after the read.
        let mut cache = SqliteReadCache::new(db_live.clone(), Duration::from_millis(100));
        let mut cached_val = String::new();
        let swap_res = cache
            .read_if_changed_with_hook(
                false,
                || {
                    std::fs::rename(&dir_a, &dir_saved).unwrap();
                    symlink(&dir_b, &dir_a).unwrap();
                },
                |conn, _replaced| {
                    let v = read_kv(conn)?;
                    std::fs::remove_file(&dir_a).unwrap();
                    std::fs::rename(&dir_saved, &dir_a).unwrap();
                    Ok::<_, String>(v)
                },
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(swap_res, CacheCheck::Reloaded(ref v) if v == "value-B"));
        if let CacheCheck::Reloaded(v) = swap_res {
            cached_val = v;
        }

        // Next quiet poll MUST reload A ("value-A"), never returning Unchanged("value-B")!
        std::thread::sleep(Duration::from_millis(120));
        let next = cache
            .read_if_changed(
                true,
                |conn, _replaced| read_kv(conn),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        let observed = match next {
            CacheCheck::Unchanged => cached_val.clone(),
            CacheCheck::Reloaded(v) => v,
        };
        assert_eq!(
            observed, "value-A",
            "ancestor symlink A->B->A swap must never pin B's data under A's stamp"
        );

        // 2) Ancestor real-directory rename swap: dir_a <-> dir_b before open,
        //    restored inside on_changed while conn is open.
        cache.invalidate();
        let mut cached_val2 = String::new();
        let swap_res2 = cache
            .read_if_changed_with_hook(
                false,
                || {
                    std::fs::rename(&dir_a, &dir_saved).unwrap();
                    std::fs::rename(&dir_b, &dir_a).unwrap();
                },
                |conn, _replaced| {
                    let v = read_kv(conn)?;
                    std::fs::rename(&dir_a, &dir_b).unwrap();
                    std::fs::rename(&dir_saved, &dir_a).unwrap();
                    Ok::<_, String>(v)
                },
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(swap_res2, CacheCheck::Reloaded(ref v) if v == "value-B"));
        if let CacheCheck::Reloaded(v) = swap_res2 {
            cached_val2 = v;
        }

        std::thread::sleep(Duration::from_millis(120));
        let next2 = cache
            .read_if_changed(
                true,
                |conn, _replaced| read_kv(conn),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        let observed2 = match next2 {
            CacheCheck::Unchanged => cached_val2,
            CacheCheck::Reloaded(v) => v,
        };
        assert_eq!(
            observed2, "value-A",
            "ancestor directory rename A->B->A swap must never pin B's data under A's stamp"
        );
        assert!(
            cache.has_pinned_stamp(),
            "clean reload of A should pin normally"
        );

        // 3) Ancestor symlink swap restored AFTER on_changed / before close:
        //    swap is still active during handle verification, then restored
        //    before drop(conn) & stamp_after so before/after stamps match.
        cache.invalidate();
        let mut cached_val3 = String::new();
        let swap_res3 = cache
            .read_if_changed_with_hooks(
                false,
                || {
                    std::fs::rename(&dir_a, &dir_saved).unwrap();
                    symlink(&dir_b, &dir_a).unwrap();
                },
                || {
                    std::fs::remove_file(&dir_a).unwrap();
                    std::fs::rename(&dir_saved, &dir_a).unwrap();
                },
                |conn, _replaced| read_kv(conn),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(swap_res3, CacheCheck::Reloaded(ref v) if v == "value-B"));
        assert!(
            !cache.has_pinned_stamp(),
            "ancestor symlink swap restored after on_changed/before close must stay unpinned"
        );
        if let CacheCheck::Reloaded(v) = swap_res3 {
            cached_val3 = v;
        }
        std::thread::sleep(Duration::from_millis(120));
        let next3 = cache
            .read_if_changed(
                true,
                |conn, _replaced| read_kv(conn),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        let observed3 = match next3 {
            CacheCheck::Unchanged => cached_val3,
            CacheCheck::Reloaded(v) => v,
        };
        assert_eq!(
            observed3, "value-A",
            "ancestor symlink swap restored before close must reload A on next poll"
        );

        // 4) Ancestor real-directory rename swap restored AFTER on_changed / before close.
        cache.invalidate();
        let mut cached_val4 = String::new();
        let swap_res4 = cache
            .read_if_changed_with_hooks(
                false,
                || {
                    std::fs::rename(&dir_a, &dir_saved).unwrap();
                    std::fs::rename(&dir_b, &dir_a).unwrap();
                },
                || {
                    std::fs::rename(&dir_a, &dir_b).unwrap();
                    std::fs::rename(&dir_saved, &dir_a).unwrap();
                },
                |conn, _replaced| read_kv(conn),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(swap_res4, CacheCheck::Reloaded(ref v) if v == "value-B"));
        assert!(
            !cache.has_pinned_stamp(),
            "ancestor rename swap restored after on_changed/before close must stay unpinned"
        );
        if let CacheCheck::Reloaded(v) = swap_res4 {
            cached_val4 = v;
        }
        std::thread::sleep(Duration::from_millis(120));
        let next4 = cache
            .read_if_changed(
                true,
                |conn, _replaced| read_kv(conn),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        let observed4 = match next4 {
            CacheCheck::Unchanged => cached_val4,
            CacheCheck::Reloaded(v) => v,
        };
        assert_eq!(
            observed4, "value-A",
            "ancestor rename swap restored before close must reload A on next poll"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_db_invalidates_and_returns_not_found() {
        let dir = temp_dir("missing-db");
        let missing = dir.join("does-not-exist.db");
        let mut cache = SqliteReadCache::new(missing, Duration::from_millis(100));
        let err = cache
            .read_if_changed(
                false,
                |c, _| read_kv(c),
                |e| e.to_string(),
                |e| format!("io:{:?}", e.kind()),
            )
            .err()
            .unwrap();
        assert_eq!(err, "io:NotFound");
        assert!(!cache.has_pinned_stamp());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_extended_length_path_formatter_handles_all_path_shapes() {
        assert_eq!(
            ensure_windows_extended_prefix_str(r"C:\Users\alice\db.sqlite"),
            r"\\?\C:\Users\alice\db.sqlite"
        );
        assert_eq!(
            ensure_windows_extended_prefix_str(r"c:\lower\case.db"),
            r"\\?\c:\lower\case.db"
        );
        assert_eq!(ensure_windows_extended_prefix_str(r"C:\"), r"\\?\C:\");
        assert_eq!(
            ensure_windows_extended_prefix_str(r"C:\dir\sub\"),
            r"\\?\C:\dir\sub\"
        );

        let long_path = format!(
            r"C:\deep\{}\db.sqlite",
            (0..8)
                .map(|i| format!("segment_{i:02}_0123456789abcdef0123456789"))
                .collect::<Vec<_>>()
                .join(r"\")
        );
        assert!(long_path.len() > 300);
        assert_eq!(
            ensure_windows_extended_prefix_str(&long_path),
            format!(r"\\?\{long_path}")
        );

        assert_eq!(
            ensure_windows_extended_prefix_str(r"\\server\share\dir\db.sqlite"),
            r"\\?\UNC\server\share\dir\db.sqlite"
        );
        assert_eq!(
            ensure_windows_extended_prefix_str(r"\\server\share\"),
            r"\\?\UNC\server\share\"
        );

        // Already-prefixed verbatim and device-namespace paths stay untouched.
        assert_eq!(
            ensure_windows_extended_prefix_str(r"\\?\C:\already\verbatim.db"),
            r"\\?\C:\already\verbatim.db"
        );
        assert_eq!(
            ensure_windows_extended_prefix_str(r"\\?\UNC\server\share\db.sqlite"),
            r"\\?\UNC\server\share\db.sqlite"
        );
        assert_eq!(
            ensure_windows_extended_prefix_str(r"\\.\device\path"),
            r"\\.\device\path"
        );
        assert_eq!(
            ensure_windows_extended_prefix_str(r"\\.\pipe\herdr-test"),
            r"\\.\pipe\herdr-test"
        );

        // Unrecognized non-absolute paths are returned unchanged.
        assert_eq!(
            ensure_windows_extended_prefix_str(r"relative\db.sqlite"),
            r"relative\db.sqlite"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_sqlite_cache_reads_unprefixed_long_path_beyond_max_path() {
        use std::os::windows::ffi::OsStrExt as _;

        let dir = temp_dir("win-long-path");
        let mut deep_dir = dir.clone();
        for i in 0..10 {
            deep_dir.push(format!("seg_{i:02}_0123456789abcdef0123456789"));
            if deep_dir.join("test.db").as_os_str().encode_wide().count() > 300 {
                break;
            }
        }
        let long_db = deep_dir.join("test.db");
        let long_db_utf16_len = long_db.as_os_str().encode_wide().count();
        assert!(
            long_db_utf16_len > 260,
            "expected test DB path longer than MAX_PATH (260 UTF-16 code units), got {long_db_utf16_len}: {}",
            long_db.display()
        );
        assert!(
            !long_db.to_string_lossy().starts_with(r"\\?\"),
            "test input must be unprefixed so SqliteReadCache proves it adds extended-length prefix: {}",
            long_db.display()
        );

        // Use the extended-length verbatim path for setup, live writer, and
        // cleanup so this test works even on Windows hosts without
        // LongPathsEnabled.
        let verbatim_dir = ensure_windows_extended_prefix(std::path::absolute(&dir).unwrap());
        let verbatim_deep_dir =
            ensure_windows_extended_prefix(std::path::absolute(&deep_dir).unwrap());
        let verbatim_db = ensure_windows_extended_prefix(std::path::absolute(&long_db).unwrap());
        assert!(
            verbatim_db.to_string_lossy().starts_with(r"\\?\"),
            "ensure_windows_extended_prefix must emit an extended-length verbatim path: {}",
            verbatim_db.display()
        );

        std::fs::create_dir_all(&verbatim_deep_dir).unwrap();
        init_kv_db(&verbatim_db, "WAL", "v1");

        let resolved_long = resolve_vfs_db_path(&long_db).unwrap();
        assert!(
            resolved_long.pin_allowed,
            "non-symlink long path must allow pinning"
        );
        assert!(
            resolved_long.path.to_string_lossy().starts_with(r"\\?\"),
            "resolve_vfs_db_path must emit an extended-length verbatim path: {}",
            resolved_long.path.display()
        );

        // Keep a live WAL writer open so commits land in `-wal`.
        let writer = Connection::open(&verbatim_db).unwrap();
        writer
            .execute("UPDATE kv SET v = 'v1b' WHERE k = 'x'", [])
            .unwrap();
        assert!(
            sidecar_path_for(&verbatim_db, "-wal").exists(),
            "live WAL writer must create -wal sidecar at extended-length path"
        );

        std::thread::sleep(Duration::from_millis(120));

        // Pass the unprefixed >260-char path directly to SqliteReadCache::new.
        let mut cache = SqliteReadCache::new(long_db, Duration::from_millis(100));
        let first = cache
            .read_if_changed(
                false,
                |c, replaced| {
                    assert!(replaced);
                    read_kv(c)
                },
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(first, CacheCheck::Reloaded(ref v) if v == "v1b"));
        assert!(
            cache.has_pinned_stamp(),
            "long-path read must verify handle and pin stamp"
        );

        std::thread::sleep(Duration::from_millis(120));
        let unchanged = cache
            .read_if_changed(
                true,
                |_c, _| -> Result<String, String> {
                    panic!("expected quiet Unchanged hit on long-path cache")
                },
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(unchanged, CacheCheck::Unchanged));

        // Live WAL commit must invalidate and reload immediately.
        writer
            .execute("UPDATE kv SET v = 'v2' WHERE k = 'x'", [])
            .unwrap();
        let after_commit = cache
            .read_if_changed(
                true,
                |c, _| read_kv(c),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(
            matches!(after_commit, CacheCheck::Reloaded(ref v) if v == "v2"),
            "long-path cache must reload after live WAL commit"
        );

        drop(writer);
        let _ = std::fs::remove_dir_all(&verbatim_dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_sqlite_cache_symlink_alias_reloads_after_live_wal_commit() {
        const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;

        let dir = temp_dir("win-symlink-wal");
        let real_dir = dir.join("real");
        std::fs::create_dir_all(&real_dir).unwrap();
        let target_db = real_dir.join("target.db");
        init_kv_db(&target_db, "WAL", "v1");

        let alias_db = dir.join("alias.db");
        match std::os::windows::fs::symlink_file(&target_db, &alias_db) {
            Ok(()) => {}
            Err(err) if err.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {
                eprintln!(
                    "skipping Windows symlink test: Windows denied SeCreateSymbolicLinkPrivilege"
                );
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            Err(err) => panic!("create symlink {}: {err}", alias_db.display()),
        }

        // Open a live WAL writer through `alias.db`: Windows SQLite's
        // `winFullPathname` derives `alias.db-wal` (not `target.db-wal`).
        let writer = Connection::open(&alias_db).unwrap();
        writer
            .execute("UPDATE kv SET v = 'v1b' WHERE k = 'x'", [])
            .unwrap();
        assert!(
            sidecar_path_for(&alias_db, "-wal").exists(),
            "Windows WAL writer opened through alias.db must create alias.db-wal"
        );

        // Verify resolve_vfs_db_path selects the alias spelling when alias-wal
        // exists and disallows pinning on Windows symlinks.
        let resolved_alias = resolve_vfs_db_path(&alias_db).unwrap();
        let canonical_target = std::fs::canonicalize(&alias_db).unwrap();
        assert!(
            !resolved_alias.pin_allowed,
            "Windows symlink alias must never allow stamp pinning"
        );
        assert_ne!(
            resolved_alias.path, canonical_target,
            "Windows VFS path resolution must keep symlink alias when alias.db-wal is active"
        );
        assert!(
            resolved_alias
                .path
                .to_string_lossy()
                .ends_with(r"\alias.db"),
            "resolved alias path must keep alias filename: {}",
            resolved_alias.path.display()
        );

        std::thread::sleep(Duration::from_millis(120));

        let mut cache = SqliteReadCache::new(alias_db, Duration::from_millis(100));
        let first = cache
            .read_if_changed(
                false,
                |c, replaced| {
                    assert!(replaced);
                    read_kv(c)
                },
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(first, CacheCheck::Reloaded(ref v) if v == "v1b"));
        assert!(
            !cache.has_pinned_stamp(),
            "Windows symlink alias read must remain unpinned"
        );

        // Even after the quiet window elapses, symlinked Windows reads stay
        // unpinned so sidecar spelling switches cannot serve stale data.
        std::thread::sleep(Duration::from_millis(120));
        let second = cache
            .read_if_changed(
                true,
                |c, _| read_kv(c),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(second, CacheCheck::Reloaded(ref v) if v == "v1b"));
        assert!(!cache.has_pinned_stamp());

        // Commit through the live alias writer (updates alias.db-wal while
        // target.db itself stays unchanged).
        writer
            .execute("UPDATE kv SET v = 'v2' WHERE k = 'x'", [])
            .unwrap();
        let after_commit = cache
            .read_if_changed(
                true,
                |c, _| read_kv(c),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(
            matches!(after_commit, CacheCheck::Reloaded(ref v) if v == "v2"),
            "Windows symlink alias cache must observe live WAL commit through alias.db-wal"
        );
        assert!(!cache.has_pinned_stamp());

        drop(writer);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_sqlite_cache_symlink_target_writer_sees_live_wal_commit() {
        const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;

        let dir = temp_dir("win-symlink-target-wal");
        let real_dir = dir.join("real");
        std::fs::create_dir_all(&real_dir).unwrap();
        let target_db = real_dir.join("target.db");
        init_kv_db(&target_db, "WAL", "v1");

        let alias_db = dir.join("alias.db");
        match std::os::windows::fs::symlink_file(&target_db, &alias_db) {
            Ok(()) => {}
            Err(err) if err.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {
                eprintln!(
                    "skipping Windows symlink target-writer test: Windows denied SeCreateSymbolicLinkPrivilege"
                );
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            Err(err) => panic!("create symlink {}: {err}", alias_db.display()),
        }

        // First poll before any WAL writer opens `target.db` must succeed and
        // stay unpinned so a subsequent writer on `target.db` is never masked.
        let mut cache = SqliteReadCache::new(alias_db.clone(), Duration::from_millis(100));
        let initial = cache
            .read_if_changed(
                false,
                |c, replaced| {
                    assert!(replaced);
                    read_kv(c)
                },
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(initial, CacheCheck::Reloaded(ref v) if v == "v1"));
        assert!(
            !cache.has_pinned_stamp(),
            "Windows symlink read must stay unpinned"
        );

        // Open a live WAL writer directly on the physical `real/target.db`
        // (creating `target.db-wal` while `alias.db-wal` does not exist).
        let writer = Connection::open(&target_db).unwrap();
        writer
            .execute("UPDATE kv SET v = 'v1b' WHERE k = 'x'", [])
            .unwrap();
        assert!(
            sidecar_path_for(&target_db, "-wal").exists(),
            "Windows WAL writer opened on target.db must create target.db-wal"
        );
        assert!(
            !sidecar_path_for(&alias_db, "-wal").exists(),
            "alias.db-wal must not exist when writer opened target.db directly"
        );

        let resolved = resolve_vfs_db_path(&alias_db).unwrap();
        let canonical_target = std::fs::canonicalize(&target_db).unwrap();
        assert!(
            !resolved.pin_allowed,
            "Windows symlink target-writer resolution must remain unpinned"
        );
        assert_eq!(
            resolved.path, canonical_target,
            "resolve_vfs_db_path must switch to canonical target when only target.db-wal exists"
        );

        std::thread::sleep(Duration::from_millis(120));

        let after_open = cache
            .read_if_changed(
                true,
                |c, _| read_kv(c),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(
            matches!(after_open, CacheCheck::Reloaded(ref v) if v == "v1b"),
            "symlink cache must observe live WAL commit written via real/target.db"
        );
        assert!(!cache.has_pinned_stamp());

        // Commit another WAL update directly on `real/target.db` and confirm
        // the next poll on `alias.db` sees it immediately.
        writer
            .execute("UPDATE kv SET v = 'v2' WHERE k = 'x'", [])
            .unwrap();
        let after_commit = cache
            .read_if_changed(
                true,
                |c, _| read_kv(c),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(
            matches!(after_commit, CacheCheck::Reloaded(ref v) if v == "v2"),
            "symlink cache must observe subsequent live WAL commit on real/target.db"
        );
        assert!(!cache.has_pinned_stamp());

        drop(writer);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_db_reloads_after_live_wal_commit() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("symlink-wal");
        let real_dir = dir.join("real");
        std::fs::create_dir_all(&real_dir).unwrap();
        let target_db = real_dir.join("history.db");
        init_kv_db(&target_db, "WAL", "v1");

        // Keep an ordinary WAL writer open so subsequent commits stay in
        // `target.db-wal` instead of checkpointing back into `target.db`.
        let writer = Connection::open(&target_db).unwrap();
        writer
            .execute("UPDATE kv SET v = 'v1b' WHERE k = 'x'", [])
            .unwrap();

        let link_db = dir.join("history-link.db");
        symlink(&target_db, &link_db).unwrap();

        let real_dir2 = dir.join("real2");
        std::fs::create_dir_all(&real_dir2).unwrap();
        let target_db2 = real_dir2.join("history.db");
        init_kv_db(&target_db2, "WAL", "v1");
        let writer2 = Connection::open(&target_db2).unwrap();
        writer2
            .execute("UPDATE kv SET v = 'v1b' WHERE k = 'x'", [])
            .unwrap();
        let dir_link = dir.join("dir-link");
        symlink(&real_dir2, &dir_link).unwrap();
        let dir_link_db = dir_link.join("history.db");

        std::thread::sleep(Duration::from_millis(120));

        let mut file_cache = SqliteReadCache::new(link_db.clone(), Duration::from_millis(100));
        let mut dir_cache = SqliteReadCache::new(dir_link_db.clone(), Duration::from_millis(100));

        let first = file_cache
            .read_if_changed(
                false,
                |c, _| read_kv(c),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(first, CacheCheck::Reloaded(ref v) if v == "v1b"));
        let first_dir = dir_cache
            .read_if_changed(
                false,
                |c, _| read_kv(c),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(first_dir, CacheCheck::Reloaded(ref v) if v == "v1b"));

        // Wait past quiet window so both caches are warm and hit Unchanged.
        std::thread::sleep(Duration::from_millis(120));
        assert!(matches!(
            file_cache
                .read_if_changed(
                    true,
                    |_c, _| -> Result<String, String> { panic!("expected warm hit") },
                    |e| e.to_string(),
                    |e| e.to_string(),
                )
                .unwrap(),
            CacheCheck::Unchanged
        ));
        assert!(matches!(
            dir_cache
                .read_if_changed(
                    true,
                    |_c, _| -> Result<String, String> { panic!("expected warm dir-link hit") },
                    |e| e.to_string(),
                    |e| e.to_string(),
                )
                .unwrap(),
            CacheCheck::Unchanged
        ));

        // Commit a new row while the WAL writer remains open (only `real/history.db-wal` changes).
        writer
            .execute("UPDATE kv SET v = 'v2' WHERE k = 'x'", [])
            .unwrap();
        writer2
            .execute("UPDATE kv SET v = 'v2' WHERE k = 'x'", [])
            .unwrap();

        let after_commit = file_cache
            .read_if_changed(
                true,
                |c, _| read_kv(c),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(
            matches!(after_commit, CacheCheck::Reloaded(ref v) if v == "v2"),
            "symlinked DB must observe WAL commit instead of returning stale Unchanged"
        );
        let after_commit_dir = dir_cache
            .read_if_changed(
                true,
                |c, _| read_kv(c),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(
            matches!(after_commit_dir, CacheCheck::Reloaded(ref v) if v == "v2"),
            "DB under symlinked parent dir must observe WAL commit"
        );

        drop(writer);
        drop(writer2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_aba_retargeting_around_open_never_pins_b_under_a_stamp() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("symlink-aba");
        let db_a = dir.join("a.db");
        let db_b = dir.join("b.db");
        let link = dir.join("live.db");
        let tmp_link = dir.join("live.db.tmp");
        init_kv_db(&db_a, "DELETE", "value-A");
        init_kv_db(&db_b, "DELETE", "value-B");
        symlink(&db_a, &link).unwrap();

        let repoint = |target: &Path| {
            let _ = std::fs::remove_file(&tmp_link);
            symlink(target, &tmp_link).unwrap();
            std::fs::rename(&tmp_link, &link).unwrap();
        };

        std::thread::sleep(Duration::from_millis(120));

        let mut cache = SqliteReadCache::new(link.clone(), Duration::from_millis(100));
        let mut cached_value = String::new();

        // Repoint symlink live.db: A -> B before open, then B -> A during read.
        let swap_res = cache
            .read_if_changed_with_hook(
                false,
                || repoint(&db_b),
                |conn, _replaced| {
                    let v = read_kv(conn)?;
                    repoint(&db_a);
                    Ok::<_, String>(v)
                },
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        if let CacheCheck::Reloaded(v) = swap_res {
            cached_value = v;
        }

        // Wait past the quiet window; a warm poll must agree on A ("value-A"),
        // NEVER returning Unchanged with "value-B" pinned under A's stamp!
        std::thread::sleep(Duration::from_millis(120));
        let next = cache
            .read_if_changed(
                true,
                |c, _| read_kv(c),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        let observed = match next {
            CacheCheck::Unchanged => cached_value.clone(),
            CacheCheck::Reloaded(v) => v,
        };
        assert_eq!(
            observed, "value-A",
            "symlink A->B->A retargeting must never pin B's value under A's stamp"
        );

        // Also test one-way retargeting A -> B during open (without swapping back):
        // post-read canonicalize differs, so cache must stay unpinned and next poll reads B.
        cache.invalidate();
        let one_way = cache
            .read_if_changed_with_hook(
                false,
                || repoint(&db_b),
                |conn, _replaced| read_kv(conn),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(one_way, CacheCheck::Reloaded(ref v) if v == "value-A"));
        assert!(
            !cache.has_pinned_stamp(),
            "one-way symlink retargeting A->B during read must leave cache unpinned"
        );
        std::thread::sleep(Duration::from_millis(120));
        let after_one_way = cache
            .read_if_changed(
                true,
                |c, _| read_kv(c),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(after_one_way, CacheCheck::Reloaded(ref v) if v == "value-B"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fast_polling_cadence_on_idle_db_stabilizes_to_unchanged() {
        let dir = temp_dir("fast-poll");
        let db = dir.join("test.db");
        init_kv_db(&db, "WAL", "v1");

        // Let the DB settle past the quiet window before polling starts.
        std::thread::sleep(Duration::from_millis(120));

        let mut cache = SqliteReadCache::new(db.clone(), Duration::from_millis(100));
        let first = cache
            .read_if_changed(
                false,
                |c, _| read_kv(c),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(first, CacheCheck::Reloaded(ref v) if v == "v1"));

        let mut reloads = 0usize;
        let mut unchanged_hits = 0usize;
        for _ in 0..20 {
            std::thread::sleep(Duration::from_millis(20));
            match cache
                .read_if_changed(
                    true,
                    |c, _| read_kv(c),
                    |e| e.to_string(),
                    |e| e.to_string(),
                )
                .unwrap()
            {
                CacheCheck::Unchanged => unchanged_hits += 1,
                CacheCheck::Reloaded(v) => {
                    assert_eq!(v, "v1");
                    reloads += 1;
                }
            }
        }
        assert!(
            unchanged_hits >= 10,
            "20 ms polling on an idle DB must stabilize to Unchanged after the 100 ms quiet window (got reloads={reloads}, unchanged={unchanged_hits})"
        );

        // Once stabilized, a real write from a live WAL writer must still
        // reload immediately, and continued 20 ms polling while the WAL writer
        // stays open (non-empty `-wal`) must also stabilize to Unchanged.
        let writer = Connection::open(&db).unwrap();
        writer
            .execute("UPDATE kv SET v = 'v2' WHERE k = 'x'", [])
            .unwrap();

        let updated = cache
            .read_if_changed(
                true,
                |c, _| read_kv(c),
                |e| e.to_string(),
                |e| e.to_string(),
            )
            .unwrap();
        assert!(matches!(updated, CacheCheck::Reloaded(ref v) if v == "v2"));

        let mut wal_reloads = 0usize;
        let mut wal_unchanged = 0usize;
        for _ in 0..20 {
            std::thread::sleep(Duration::from_millis(20));
            match cache
                .read_if_changed(
                    true,
                    |c, _| read_kv(c),
                    |e| e.to_string(),
                    |e| e.to_string(),
                )
                .unwrap()
            {
                CacheCheck::Unchanged => wal_unchanged += 1,
                CacheCheck::Reloaded(v) => {
                    assert_eq!(v, "v2");
                    wal_reloads += 1;
                }
            }
        }
        assert!(
            wal_unchanged >= 10,
            "20 ms polling with an open WAL writer must also stabilize to Unchanged (got reloads={wal_reloads}, unchanged={wal_unchanged})"
        );
        drop(writer);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
