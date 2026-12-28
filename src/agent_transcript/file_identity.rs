//! Platform file-identity and metadata timestamp helpers shared by transcript
//! caches (`SessionIndex` for JSONL files and `SqliteReadCache` for SQLite DBs).
//!
//! On Unix (`#[cfg(unix)]`), identity and timestamps are read purely from
//! `std::fs::Metadata` (`stat`/`fstat`) so callers reuse already-fetched
//! metadata with zero redundant syscalls and never open/close raw file
//! descriptors on SQLite files (preserving POSIX `fcntl` advisory locks).
//!
//! On Windows (`#[cfg(windows)]`), file identity uses
//! `GetFileInformationByHandle` (`volume_serial`, `file_index`), failing closed
//! (`None`) if unavailable.

use std::fs::{File, Metadata};
use std::path::Path;
#[cfg(unix)]
use std::time::{Duration, SystemTime};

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
    /// Feed platform identity fields into a SHA-256 hasher.
    pub(super) fn update_sha256(&self, hasher: &mut sha2::Sha256) {
        use sha2::Digest as _;
        #[cfg(unix)]
        {
            hasher.update(self.dev.to_le_bytes());
            hasher.update(self.ino.to_le_bytes());
        }
        #[cfg(windows)]
        {
            hasher.update(self.volume_serial.to_le_bytes());
            hasher.update(self.file_index.to_le_bytes());
        }
    }

    /// Extract file identity directly from already-fetched Unix `Metadata`
    /// without issuing an extra `fstat` or opening a file descriptor.
    #[cfg(unix)]
    pub(super) fn from_metadata(meta: &Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }

    /// File identity for `path`.
    ///
    /// On Unix this performs a pure `stat` (no file open/close, safe for POSIX
    /// `fcntl` locks). On Windows it queries `GetFileInformationByHandle`.
    /// Returns `None` if identity cannot be established; callers must fail closed.
    pub(super) fn from_path(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            let meta = std::fs::metadata(path).ok()?;
            Some(Self::from_metadata(&meta))
        }
        #[cfg(windows)]
        {
            let file = File::open(path).ok()?;
            Self::from_file(&file)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = path;
            None
        }
    }

    /// File identity for an already-open `File` handle, reusing `meta` on Unix
    /// to avoid a redundant `fstat`.
    pub(super) fn from_metadata_or_file(meta: &Metadata, file: &File) -> Option<Self> {
        #[cfg(unix)]
        {
            let _ = file;
            Some(Self::from_metadata(meta))
        }
        #[cfg(windows)]
        {
            let _ = meta;
            Self::from_file(file)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (meta, file);
            None
        }
    }

    /// File identity for an already-open `File` handle.
    #[cfg(windows)]
    pub(super) fn from_file(file: &File) -> Option<Self> {
        use std::os::windows::io::AsRawHandle as _;
        // SAFETY: `file` remains open for the duration of this call.
        unsafe { Self::from_raw_handle(file.as_raw_handle()) }
    }

    /// File identity for a raw Win32 file `HANDLE`.
    ///
    /// # Safety
    ///
    /// `handle` must be a valid, open Win32 file handle for the duration of
    /// this call (or null / `INVALID_HANDLE_VALUE`, which returns `None`).
    #[cfg(windows)]
    pub(super) unsafe fn from_raw_handle(handle: std::os::windows::io::RawHandle) -> Option<Self> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        };

        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if GetFileInformationByHandle(handle, &mut info) == 0 {
            return None;
        }
        let file_index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
        Some(Self {
            volume_serial: info.dwVolumeSerialNumber,
            file_index,
        })
    }
}

/// Nanosecond-precision Unix timestamp `(sec, nsec)` from `stat` metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct UnixTimestamp {
    pub(super) sec: i64,
    pub(super) nsec: i64,
}

#[cfg(unix)]
impl UnixTimestamp {
    pub(super) fn mtime_from_metadata(meta: &Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self {
            sec: meta.mtime(),
            nsec: meta.mtime_nsec(),
        }
    }

    pub(super) fn ctime_from_metadata(meta: &Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self {
            sec: meta.ctime(),
            nsec: meta.ctime_nsec(),
        }
    }

    pub(super) fn to_system_time(self) -> Option<SystemTime> {
        let nsec = u32::try_from(self.nsec).ok()?;
        if nsec >= 1_000_000_000 {
            return None;
        }
        if self.sec >= 0 {
            SystemTime::UNIX_EPOCH.checked_add(Duration::new(self.sec as u64, nsec))
        } else {
            let abs_sec = self.sec.unsigned_abs();
            SystemTime::UNIX_EPOCH
                .checked_sub(Duration::from_secs(abs_sec))?
                .checked_add(Duration::from_nanos(u64::from(nsec)))
        }
    }
}

/// Extract `ctime` from `Metadata` on Unix (returns `None` on non-Unix).
pub(super) fn ctime_of_metadata(meta: &Metadata) -> Option<UnixTimestamp> {
    #[cfg(unix)]
    {
        Some(UnixTimestamp::ctime_from_metadata(meta))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}
