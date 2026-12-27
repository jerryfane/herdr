use std::collections::HashMap;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Mutex, OnceLock};

use base64::Engine as _;

use super::responses::{encode_error, encode_error_body, encode_success};
use super::{resolve_list_dir_path, App};
use crate::api::schema::{
    ErrorBody, FsReadRangeParams, FsStatFileParams, Method, Request, ResponseResult,
};

/// Hard cap for a single `fs.read_range` piece (1 MiB).
pub(crate) const MAX_RANGE_BYTES: u64 = 1024 * 1024;

/// Maximum prefix bytes read by `fs.stat_file` to sniff MIME type.
const MIME_SNIFF_BYTES: usize = 4096;

/// Maximum concurrent deferred `fs.stat_file` / `fs.read_range` worker threads
/// across the whole server process.
const MAX_IN_FLIGHT_FS_RANGE: usize = 16;

/// Maximum concurrent deferred `fs.stat_file` / `fs.read_range` worker threads
/// held by any single guest or owner-browser principal at once.
const MAX_IN_FLIGHT_FS_RANGE_PER_PRINCIPAL: usize = 4;

#[derive(Default)]
struct FsRangeSlots {
    total: usize,
    by_principal: HashMap<String, usize>,
}

fn fs_range_slots() -> &'static Mutex<FsRangeSlots> {
    static SLOTS: OnceLock<Mutex<FsRangeSlots>> = OnceLock::new();
    SLOTS.get_or_init(|| Mutex::new(FsRangeSlots::default()))
}

struct InFlightFsRangeGuard {
    principal: Option<String>,
}

impl InFlightFsRangeGuard {
    fn try_acquire(principal: Option<String>) -> Option<Self> {
        let mut slots = fs_range_slots()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slots.total >= MAX_IN_FLIGHT_FS_RANGE {
            return None;
        }
        if let Some(ref key) = principal {
            let count = slots.by_principal.get(key).copied().unwrap_or(0);
            if count >= MAX_IN_FLIGHT_FS_RANGE_PER_PRINCIPAL {
                return None;
            }
            *slots.by_principal.entry(key.clone()).or_insert(0) += 1;
        }
        slots.total += 1;
        Some(Self { principal })
    }
}

impl Drop for InFlightFsRangeGuard {
    fn drop(&mut self) {
        let mut slots = fs_range_slots()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        slots.total = slots.total.saturating_sub(1);
        if let Some(ref key) = self.principal {
            if let Some(count) = slots.by_principal.get_mut(key) {
                if *count <= 1 {
                    slots.by_principal.remove(key);
                } else {
                    *count -= 1;
                }
            }
        }
    }
}

impl App {
    /// Resolve a filesystem request path using the exact same `path` and
    /// `target` rules as `fs.read_file`. Pure in-memory lookup: performs no
    /// filesystem I/O so it is safe on the main loop.
    pub(super) fn resolve_fs_request_path(
        &self,
        raw_path: &str,
        target: Option<&str>,
    ) -> Result<PathBuf, ErrorBody> {
        let raw = raw_path.trim();
        if raw.is_empty() || raw.contains('\0') {
            return Err(ErrorBody {
                code: "invalid_params".into(),
                message: "path must be non-empty".into(),
            });
        }

        if !Path::new(raw).is_absolute() && !raw.starts_with('~') && target.is_some() {
            let target = target.unwrap_or_default();
            let resolved_target = self
                .resolve_agent_target(target)
                .map_err(|err| self.agent_target_error_body(err))?;
            let cwd = self
                .lookup_runtime(resolved_target.ws_idx, resolved_target.pane_id)
                .and_then(|(rt, _)| rt.cwd())
                .or_else(|| {
                    self.state
                        .workspaces
                        .get(resolved_target.ws_idx)
                        .and_then(|ws| ws.terminal_id(resolved_target.pane_id))
                        .and_then(|tid| self.state.terminals.get(tid))
                        .filter(|t| !t.cwd.as_os_str().is_empty())
                        .map(|t| t.cwd.clone())
                });
            let Some(cwd) = cwd else {
                return Err(ErrorBody {
                    code: "invalid_params".into(),
                    message: "target agent has no working directory".into(),
                });
            };
            Ok(cwd.join(raw))
        } else {
            Ok(resolve_list_dir_path(Some(raw)))
        }
    }

    /// Answer `fs.stat_file` and `fs.read_range` off the main loop. Target
    /// lookup runs here from in-memory state; all disk I/O, MIME sniffing,
    /// seeking, reading, and base64 encoding run on a worker thread.
    pub(crate) fn handle_deferred_fs_range_request(
        &self,
        request: Request,
        respond_to: Sender<String>,
    ) -> bool {
        match request.method {
            Method::FsStatFile(params) => {
                let id = request.id;
                let resolved =
                    match self.resolve_fs_request_path(&params.path, params.target.as_deref()) {
                        Ok(path) => path,
                        Err(error) => {
                            let _ = respond_to.send(encode_error_body(id, error));
                            return true;
                        }
                    };
                let Some(guard) = InFlightFsRangeGuard::try_acquire(params.principal_key) else {
                    let _ = respond_to.send(encode_error(
                        id,
                        "busy",
                        "too many file range requests in progress; retry shortly",
                    ));
                    return true;
                };
                let reply = respond_to.clone();
                let reply_id = id.clone();
                let root_bound = params.root_bound;
                let spawned = crate::thread_spawn::spawn_named("herdr-fs-range", move || {
                    let _guard = guard;
                    let _ = reply.send(stat_file_response(
                        reply_id,
                        &resolved,
                        root_bound.as_deref(),
                    ));
                });
                if let Err(err) = spawned {
                    tracing::warn!(err = %err, "failed to spawn fs.stat_file worker");
                    let _ = respond_to.send(encode_error(
                        id,
                        "read_failed",
                        format!("could not start the file reader: {err}"),
                    ));
                }
                true
            }
            Method::FsReadRange(params) => {
                let id = request.id;
                let resolved =
                    match self.resolve_fs_request_path(&params.path, params.target.as_deref()) {
                        Ok(path) => path,
                        Err(error) => {
                            let _ = respond_to.send(encode_error_body(id, error));
                            return true;
                        }
                    };
                let Some(guard) = InFlightFsRangeGuard::try_acquire(params.principal_key.clone())
                else {
                    let _ = respond_to.send(encode_error(
                        id,
                        "busy",
                        "too many file range requests in progress; retry shortly",
                    ));
                    return true;
                };
                let reply = respond_to.clone();
                let reply_id = id.clone();
                let spawned = crate::thread_spawn::spawn_named("herdr-fs-range", move || {
                    let _guard = guard;
                    let _ = reply.send(read_range_response(reply_id, &resolved, params));
                });
                if let Err(err) = spawned {
                    tracing::warn!(err = %err, "failed to spawn fs.read_range worker");
                    let _ = respond_to.send(encode_error(
                        id,
                        "read_failed",
                        format!("could not start the file reader: {err}"),
                    ));
                }
                true
            }
            _ => false,
        }
    }

    /// Synchronous fallback for `fs.stat_file` (used by direct `App` tests).
    pub(super) fn handle_fs_stat_file(&self, id: String, params: FsStatFileParams) -> String {
        let resolved = match self.resolve_fs_request_path(&params.path, params.target.as_deref()) {
            Ok(path) => path,
            Err(error) => return encode_error_body(id, error),
        };
        stat_file_response(id, &resolved, params.root_bound.as_deref())
    }

    /// Synchronous fallback for `fs.read_range` (used by direct `App` tests).
    pub(super) fn handle_fs_read_range(&self, id: String, params: FsReadRangeParams) -> String {
        let resolved = match self.resolve_fs_request_path(&params.path, params.target.as_deref()) {
            Ok(path) => path,
            Err(error) => return encode_error_body(id, error),
        };
        read_range_response(id, &resolved, params)
    }
}

struct OpenedRegularFile {
    canonical: PathBuf,
    file: File,
    metadata: std::fs::Metadata,
}

/// Open `resolved` as a verified regular file, re-checking regular-file type,
/// path identity, and any guest `root_bound` on the opened file handle (on Unix
/// `fstat`, `O_NOFOLLOW` and the kernel's fd path or `(dev, ino)`) rather than
/// trusting the path string alone.
fn open_verified_regular_file(
    resolved: &Path,
    root_bound: Option<&Path>,
) -> Result<OpenedRegularFile, ErrorBody> {
    let canon_root = match root_bound {
        Some(root) => Some(std::fs::canonicalize(root).map_err(|_| ErrorBody {
            code: "guest_forbidden".into(),
            message: "guest access denied".into(),
        })?),
        None => None,
    };

    let canonical = match std::fs::canonicalize(resolved) {
        Ok(path) => path,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(ErrorBody {
                code: "not_found".into(),
                message: format!("{} not found", resolved.display()),
            });
        }
        Err(err) => {
            return Err(ErrorBody {
                code: "read_failed".into(),
                message: format!("failed to resolve {}: {err}", resolved.display()),
            });
        }
    };

    if let Some(root) = canon_root.as_deref() {
        if !canonical.starts_with(root) {
            return Err(ErrorBody {
                code: "guest_forbidden".into(),
                message: "guest access denied".into(),
            });
        }
    }

    let file = match open_canonical_file(&canonical) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(ErrorBody {
                code: "not_found".into(),
                message: format!("{} not found", canonical.display()),
            });
        }
        Err(err) => {
            #[cfg(unix)]
            if canon_root.is_some() && err.raw_os_error() == Some(libc::ELOOP) {
                return Err(ErrorBody {
                    code: "guest_forbidden".into(),
                    message: "guest access denied".into(),
                });
            }
            return Err(ErrorBody {
                code: "read_failed".into(),
                message: format!("failed to open {}: {err}", canonical.display()),
            });
        }
    };

    let metadata = file.metadata().map_err(|err| ErrorBody {
        code: "read_failed".into(),
        message: format!("failed to stat {}: {err}", canonical.display()),
    })?;
    if !metadata.is_file() {
        return Err(ErrorBody {
            code: "not_a_file".into(),
            message: format!("{} is not a regular file", canonical.display()),
        });
    }

    if let Some(root) = canon_root.as_deref() {
        verify_opened_handle_in_root(&file, root)?;
    }
    verify_opened_handle_matches_canonical(&canonical, &metadata, canon_root.as_deref())?;

    Ok(OpenedRegularFile {
        canonical,
        file,
        metadata,
    })
}

/// Verify that the already-opened file handle itself lives inside `canon_root`,
/// defeating symlink-swap TOCTOU races between path validation and `open()`.
#[cfg(target_os = "linux")]
fn verify_opened_handle_in_root(file: &File, canon_root: &Path) -> Result<(), ErrorBody> {
    use std::os::unix::io::AsRawFd as _;

    let fd_link = format!("/proc/self/fd/{}", file.as_raw_fd());
    let fd_path = std::fs::read_link(&fd_link).map_err(|_| ErrorBody {
        code: "guest_forbidden".into(),
        message: "guest access denied".into(),
    })?;
    if !fd_path.starts_with(canon_root) {
        return Err(ErrorBody {
            code: "guest_forbidden".into(),
            message: "guest access denied".into(),
        });
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn verify_opened_handle_in_root(file: &File, canon_root: &Path) -> Result<(), ErrorBody> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::AsRawFd as _;

    let mut buf = [0u8; libc::PATH_MAX as usize];
    // SAFETY: `fcntl(F_GETPATH)` writes a NUL-terminated path into a buffer of
    // at least `MAXPATHLEN` (`PATH_MAX`) bytes.
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) };
    if rc < 0 {
        return Err(ErrorBody {
            code: "guest_forbidden".into(),
            message: "guest access denied".into(),
        });
    }
    let cstr = CStr::from_bytes_until_nul(&buf).map_err(|_| ErrorBody {
        code: "guest_forbidden".into(),
        message: "guest access denied".into(),
    })?;
    let fd_path = Path::new(std::ffi::OsStr::from_bytes(cstr.to_bytes()));
    if !fd_path.starts_with(canon_root) {
        return Err(ErrorBody {
            code: "guest_forbidden".into(),
            message: "guest access denied".into(),
        });
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn verify_opened_handle_in_root(_file: &File, _canon_root: &Path) -> Result<(), ErrorBody> {
    // Non-Linux/macOS targets enforce `canon_root` via canonicalize +
    // `verify_opened_handle_matches_canonical`.
    Ok(())
}

#[cfg(unix)]
fn open_canonical_file(canonical: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    // `canonical` is already canonicalized, so the final component must not be
    // a symlink. `O_NOFOLLOW` fails closed if the leaf was swapped to a symlink
    // between `canonicalize` and `open`, and `O_NONBLOCK` ensures opening a
    // FIFO (with no writer) or blocking special file never hangs a worker
    // thread before `fstat` rejects `!metadata.is_file()`.
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(canonical)
}

#[cfg(not(unix))]
fn open_canonical_file(canonical: &Path) -> std::io::Result<File> {
    File::open(canonical)
}

#[cfg(unix)]
fn verify_opened_handle_matches_canonical(
    canonical: &Path,
    opened_meta: &std::fs::Metadata,
    canon_root: Option<&Path>,
) -> Result<(), ErrorBody> {
    use std::os::unix::fs::MetadataExt as _;

    let recheck_path = std::fs::canonicalize(canonical).map_err(|err| ErrorBody {
        code: "read_failed".into(),
        message: format!("failed to verify {}: {err}", canonical.display()),
    })?;
    if let Some(root) = canon_root {
        if !recheck_path.starts_with(root) {
            return Err(ErrorBody {
                code: "guest_forbidden".into(),
                message: "guest access denied".into(),
            });
        }
    }
    if recheck_path != canonical {
        return Err(ErrorBody {
            code: "file_changed".into(),
            message: "file path changed while opening".into(),
        });
    }
    let recheck_meta = std::fs::metadata(&recheck_path).map_err(|err| ErrorBody {
        code: "read_failed".into(),
        message: format!("failed to verify {}: {err}", canonical.display()),
    })?;
    if recheck_meta.dev() != opened_meta.dev() || recheck_meta.ino() != opened_meta.ino() {
        return Err(ErrorBody {
            code: "file_changed".into(),
            message: "file changed while opening".into(),
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_opened_handle_matches_canonical(
    canonical: &Path,
    _opened_meta: &std::fs::Metadata,
    canon_root: Option<&Path>,
) -> Result<(), ErrorBody> {
    if let Some(root) = canon_root {
        let recheck_path = std::fs::canonicalize(canonical).map_err(|_| ErrorBody {
            code: "guest_forbidden".into(),
            message: "guest access denied".into(),
        })?;
        if !recheck_path.starts_with(root) {
            return Err(ErrorBody {
                code: "guest_forbidden".into(),
                message: "guest access denied".into(),
            });
        }
    }
    Ok(())
}

fn file_version(metadata: &std::fs::Metadata) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        format!(
            "v1:{:x}:{:x}:{:x}:{:x}:{:x}",
            metadata.dev(),
            metadata.ino(),
            metadata.len(),
            metadata.mtime(),
            metadata.mtime_nsec(),
        )
    }
    #[cfg(not(unix))]
    {
        let (secs, nanos) = metadata
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| (d.as_secs(), d.subsec_nanos()))
            .unwrap_or((0, 0));
        format!("v1:0:0:{:x}:{:x}:{:x}", metadata.len(), secs, nanos)
    }
}

fn modified_unix_ms(metadata: &std::fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

fn read_up_to(file: &mut File, max_bytes: usize) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::with_capacity(max_bytes);
    let mut scratch = [0u8; 64 * 1024];
    let mut reached_eof = false;
    while buf.len() < max_bytes {
        let want = (max_bytes - buf.len()).min(scratch.len());
        match file.read(&mut scratch[..want]) {
            Ok(0) => {
                reached_eof = true;
                break;
            }
            Ok(n) => buf.extend_from_slice(&scratch[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok((buf, reached_eof))
}

fn stat_file_response(id: String, resolved: &Path, root_bound: Option<&Path>) -> String {
    let mut opened = match open_verified_regular_file(resolved, root_bound) {
        Ok(opened) => opened,
        Err(error) => return encode_error_body(id, error),
    };
    let size = opened.metadata.len();
    let modified = modified_unix_ms(&opened.metadata);
    let version = file_version(&opened.metadata);

    let sniff_len = (size as usize).min(MIME_SNIFF_BYTES);
    let header = if sniff_len == 0 {
        Vec::new()
    } else {
        match read_up_to(&mut opened.file, sniff_len) {
            Ok((bytes, _)) => bytes,
            Err(err) => {
                return encode_error(
                    id,
                    "read_failed",
                    format!("failed to read {}: {err}", opened.canonical.display()),
                );
            }
        }
    };

    let mime = detect_mime(&opened.canonical, &header).to_string();
    let name = opened
        .canonical
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();

    encode_success(
        id,
        ResponseResult::FileStat {
            path: opened.canonical.to_string_lossy().into_owned(),
            name,
            mime,
            size,
            modified_unix_ms: modified,
            version,
        },
    )
}

fn read_range_response(id: String, resolved: &Path, params: FsReadRangeParams) -> String {
    let mut opened = match open_verified_regular_file(resolved, params.root_bound.as_deref()) {
        Ok(opened) => opened,
        Err(error) => return encode_error_body(id, error),
    };

    let size = opened.metadata.len();
    let version = file_version(&opened.metadata);
    if let Some(expected) = params.version.as_deref() {
        if expected != version {
            return encode_error(
                id,
                "file_changed",
                "file changed since version was observed",
            );
        }
    }

    let clamped_len = params.length.min(MAX_RANGE_BYTES);
    if params.offset >= size {
        return encode_success(
            id,
            ResponseResult::FileRange {
                offset: params.offset,
                bytes_base64: String::new(),
                eof: true,
                size,
                version,
            },
        );
    }

    if clamped_len == 0 {
        return encode_success(
            id,
            ResponseResult::FileRange {
                offset: params.offset,
                bytes_base64: String::new(),
                eof: false,
                size,
                version,
            },
        );
    }

    if let Err(err) = opened.file.seek(SeekFrom::Start(params.offset)) {
        return encode_error(
            id,
            "read_failed",
            format!("failed to seek {}: {err}", opened.canonical.display()),
        );
    }

    let to_read = (size - params.offset).min(clamped_len) as usize;
    let (bytes, reached_eof) = match read_up_to(&mut opened.file, to_read) {
        Ok(result) => result,
        Err(err) => {
            return encode_error(
                id,
                "read_failed",
                format!("failed to read {}: {err}", opened.canonical.display()),
            );
        }
    };

    // Re-check the opened file handle after reading so an in-place edit or
    // truncation during the read is detected when the caller pinned a version.
    let after_meta = match opened.file.metadata() {
        Ok(meta) => meta,
        Err(err) => {
            return encode_error(
                id,
                "read_failed",
                format!("failed to stat {}: {err}", opened.canonical.display()),
            );
        }
    };
    let after_version = file_version(&after_meta);
    if let Some(expected) = params.version.as_deref() {
        if expected != after_version {
            return encode_error(id, "file_changed", "file changed while reading range");
        }
    }

    let final_size = after_meta.len();
    let eof = reached_eof || params.offset.saturating_add(bytes.len() as u64) >= final_size;
    let bytes_base64 = base64::engine::general_purpose::STANDARD.encode(&bytes);

    encode_success(
        id,
        ResponseResult::FileRange {
            offset: params.offset,
            bytes_base64,
            eof,
            size: final_size,
            version: after_version,
        },
    )
}

/// Detect MIME type from the file's extension and leading bytes, returning one
/// of a closed list or `"application/octet-stream"`.
pub(crate) fn detect_mime(path: &Path, header: &[u8]) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    let ext = ext.as_deref();

    // 1. Unambiguous binary magic bytes first.
    if header.starts_with(b"%PDF-") {
        return "application/pdf";
    }
    if header.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "image/png";
    }
    if header.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return "image/jpeg";
    }
    if header.starts_with(b"GIF87a") || header.starts_with(b"GIF89a") {
        return "image/gif";
    }
    if header.len() >= 12 && &header[0..4] == b"RIFF" {
        if &header[8..12] == b"WEBP" {
            return "image/webp";
        }
        if &header[8..12] == b"WAVE" {
            return "audio/wav";
        }
    }
    if header.len() >= 12 && &header[4..8] == b"ftyp" {
        let brand = &header[8..12];
        if brand == b"avif" || brand == b"avis" {
            return "image/avif";
        }
        if brand == b"heic" || brand == b"heix" || brand == b"mif1" || brand == b"msf1" {
            return "image/heic";
        }
        if brand == b"qt  " || ext == Some("mov") {
            return "video/quicktime";
        }
        if brand == b"M4A " || ext == Some("m4a") {
            return "audio/mp4";
        }
        return "video/mp4";
    }
    if header.starts_with(b"fLaC") {
        return "audio/flac";
    }
    if header.starts_with(b"OggS") {
        return match ext {
            Some("opus") => "audio/opus",
            Some("ogv") => "video/ogg",
            _ => "audio/ogg",
        };
    }
    if header.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        if ext == Some("mkv") {
            return "video/x-matroska";
        }
        return "video/webm";
    }
    if header.starts_with(b"ID3")
        || (ext == Some("mp3")
            && header.len() >= 2
            && header[0] == 0xFF
            && (header[1] & 0xE0) == 0xE0)
    {
        return "audio/mpeg";
    }
    if header.starts_with(b"PK\x03\x04")
        || header.starts_with(b"PK\x05\x06")
        || header.starts_with(b"PK\x07\x08")
    {
        return match ext {
            Some("docx") => {
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            }
            Some("xlsx") => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            Some("pptx") => {
                "application/vnd.openxmlformats-officedocument.presentationml.presentation"
            }
            Some("odt") => "application/vnd.oasis.opendocument.text",
            Some("ods") => "application/vnd.oasis.opendocument.spreadsheet",
            Some("odp") => "application/vnd.oasis.opendocument.presentation",
            _ => "application/zip",
        };
    }
    if header.starts_with(&[0x1F, 0x8B]) {
        return "application/gzip";
    }
    if header.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return "application/x-7z-compressed";
    }
    if header.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return "application/zstd";
    }
    if header.len() >= 262 && &header[257..262] == b"ustar" {
        return "application/x-tar";
    }
    if header.starts_with(b"BM") && ext == Some("bmp") {
        return "image/bmp";
    }
    if header.starts_with(&[0x00, 0x00, 0x01, 0x00]) && ext == Some("ico") {
        return "image/x-icon";
    }
    if header.starts_with(b"{\\rtf") {
        return "application/rtf";
    }

    // 2. Text / markup / structured formats (refuse if header has NUL bytes).
    let looks_binary = header.contains(&0);
    if !looks_binary {
        if ext == Some("svg") {
            return "image/svg+xml";
        }
        if let Some(mime) = match ext {
            Some("html" | "htm") => Some("text/html"),
            Some("css") => Some("text/css"),
            Some("js" | "mjs" | "cjs") => Some("text/javascript"),
            Some("ts" | "tsx") => Some("text/typescript"),
            Some("json" | "jsonl" | "ndjson") => Some("application/json"),
            Some("xml") => Some("application/xml"),
            Some("csv") => Some("text/csv"),
            Some("tsv") => Some("text/tab-separated-values"),
            Some("md" | "markdown") => Some("text/markdown"),
            Some("yaml" | "yml") => Some("application/yaml"),
            Some("toml") => Some("application/toml"),
            Some(
                "txt" | "log" | "rs" | "py" | "go" | "swift" | "c" | "h" | "cpp" | "hpp" | "cc"
                | "java" | "kt" | "rb" | "sh" | "bash" | "zsh" | "sql" | "ini" | "cfg" | "conf"
                | "env" | "diff" | "patch" | "dockerfile" | "makefile",
            ) => Some("text/plain"),
            _ => None,
        } {
            return mime;
        }
    }

    // 3. Fallback extension hints for empty or partial media/archive files
    // where magic bytes were absent (e.g. 0-byte placeholder).
    if header.is_empty() {
        if let Some(mime) = match ext {
            Some("pdf") => Some("application/pdf"),
            Some("png") => Some("image/png"),
            Some("jpg" | "jpeg") => Some("image/jpeg"),
            Some("gif") => Some("image/gif"),
            Some("webp") => Some("image/webp"),
            Some("mp4" | "m4v") => Some("video/mp4"),
            Some("mov") => Some("video/quicktime"),
            Some("webm") => Some("video/webm"),
            Some("mp3") => Some("audio/mpeg"),
            Some("wav") => Some("audio/wav"),
            Some("m4a") => Some("audio/mp4"),
            Some("aac") => Some("audio/aac"),
            Some("flac") => Some("audio/flac"),
            Some("ogg") => Some("audio/ogg"),
            Some("opus") => Some("audio/opus"),
            Some("zip") => Some("application/zip"),
            Some("tar") => Some("application/x-tar"),
            Some("gz") => Some("application/gzip"),
            Some("docx") => {
                Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
            }
            Some("xlsx") => {
                Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
            }
            Some("pptx") => {
                Some("application/vnd.openxmlformats-officedocument.presentationml.presentation")
            }
            _ => None,
        } {
            return mime;
        }
    }

    "application/octet-stream"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::schema::{FsReadFileParams, Request};
    use crate::app::App;
    use serde_json::Value;

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "herdr-fs-range-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_app() -> App {
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        App::new(
            &crate::config::Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        )
    }

    fn call(app: &mut App, method: Method) -> Value {
        let raw = app.handle_api_request(Request {
            id: "req-1".into(),
            method,
        });
        serde_json::from_str(&raw).unwrap()
    }

    #[test]
    fn sparse_100mb_file_reads_in_pieces_without_loading_whole_file() {
        let dir = temp_dir("sparse-100mb");
        let path = dir.join("video.mp4");
        let total_size: u64 = 100 * 1024 * 1024;

        // Invented 100 MiB sparse file with MP4 ftyp header + sentinel blocks at
        // 0, 50 MiB, and near 100 MiB.
        let mut f = File::create(&path).unwrap();
        f.set_len(total_size).unwrap();
        let head_sentinel = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp41HEAD";
        let mid_offset: u64 = 50 * 1024 * 1024 + 123;
        let mid_sentinel = b"MIDDLE-SENTINEL-BLOCK-50MB";
        let tail_sentinel = b"TAIL-END-100MB!";
        let tail_offset: u64 = total_size - tail_sentinel.len() as u64;

        f.seek(SeekFrom::Start(0)).unwrap();
        std::io::Write::write_all(&mut f, head_sentinel).unwrap();
        f.seek(SeekFrom::Start(mid_offset)).unwrap();
        std::io::Write::write_all(&mut f, mid_sentinel).unwrap();
        f.seek(SeekFrom::Start(tail_offset)).unwrap();
        std::io::Write::write_all(&mut f, tail_sentinel).unwrap();
        f.sync_all().unwrap();
        drop(f);

        let mut app = test_app();
        let path_str = path.to_string_lossy().into_owned();

        // 1. stat_file reports exact 100 MiB size, video/mp4 MIME, and version.
        let stat = call(
            &mut app,
            Method::FsStatFile(FsStatFileParams {
                path: path_str.clone(),
                target: None,
                root_bound: None,
                principal_key: None,
            }),
        );
        assert_eq!(stat["result"]["type"], "file_stat", "{stat}");
        assert_eq!(stat["result"]["name"], "video.mp4");
        assert_eq!(stat["result"]["mime"], "video/mp4");
        assert_eq!(stat["result"]["size"], total_size);
        let version = stat["result"]["version"].as_str().unwrap().to_string();
        assert!(!version.is_empty());

        // 2. Requesting 5 MiB is clamped to 1 MiB.
        let piece_head = call(
            &mut app,
            Method::FsReadRange(FsReadRangeParams {
                path: path_str.clone(),
                target: None,
                offset: 0,
                length: 5 * 1024 * 1024,
                version: Some(version.clone()),
                root_bound: None,
                principal_key: None,
            }),
        );
        assert_eq!(piece_head["result"]["type"], "file_range", "{piece_head}");
        assert_eq!(piece_head["result"]["offset"], 0);
        assert_eq!(piece_head["result"]["eof"], false);
        assert_eq!(piece_head["result"]["size"], total_size);
        assert_eq!(piece_head["result"]["version"], version);
        let head_bytes = base64::engine::general_purpose::STANDARD
            .decode(piece_head["result"]["bytes_base64"].as_str().unwrap())
            .unwrap();
        assert_eq!(head_bytes.len() as u64, MAX_RANGE_BYTES);
        assert_eq!(&head_bytes[..head_sentinel.len()], head_sentinel);
        assert!(head_bytes[head_sentinel.len()..].iter().all(|&b| b == 0));

        // 3. Random-access middle read across two adjacent pieces joins to the exact sentinel.
        let split = 10usize;
        let p1 = call(
            &mut app,
            Method::FsReadRange(FsReadRangeParams {
                path: path_str.clone(),
                target: None,
                offset: mid_offset,
                length: split as u64,
                version: Some(version.clone()),
                root_bound: None,
                principal_key: None,
            }),
        );
        let p2 = call(
            &mut app,
            Method::FsReadRange(FsReadRangeParams {
                path: path_str.clone(),
                target: None,
                offset: mid_offset + split as u64,
                length: (mid_sentinel.len() - split) as u64,
                version: Some(version.clone()),
                root_bound: None,
                principal_key: None,
            }),
        );
        let mut joined = base64::engine::general_purpose::STANDARD
            .decode(p1["result"]["bytes_base64"].as_str().unwrap())
            .unwrap();
        joined.extend_from_slice(
            &base64::engine::general_purpose::STANDARD
                .decode(p2["result"]["bytes_base64"].as_str().unwrap())
                .unwrap(),
        );
        assert_eq!(joined, mid_sentinel);
        assert_eq!(p1["result"]["eof"], false);
        assert_eq!(p2["result"]["eof"], false);

        // 4. Tail read reaches EOF cleanly.
        let tail = call(
            &mut app,
            Method::FsReadRange(FsReadRangeParams {
                path: path_str.clone(),
                target: None,
                offset: tail_offset,
                length: 1024,
                version: Some(version.clone()),
                root_bound: None,
                principal_key: None,
            }),
        );
        let tail_bytes = base64::engine::general_purpose::STANDARD
            .decode(tail["result"]["bytes_base64"].as_str().unwrap())
            .unwrap();
        assert_eq!(tail_bytes, tail_sentinel);
        assert_eq!(tail["result"]["eof"], true);

        // 5. Offset at or past EOF returns empty piece with eof: true.
        for past in [total_size, total_size + 4096] {
            let at_end = call(
                &mut app,
                Method::FsReadRange(FsReadRangeParams {
                    path: path_str.clone(),
                    target: None,
                    offset: past,
                    length: 64,
                    version: Some(version.clone()),
                    root_bound: None,
                    principal_key: None,
                }),
            );
            assert_eq!(at_end["result"]["offset"], past);
            assert_eq!(at_end["result"]["bytes_base64"], "");
            assert_eq!(at_end["result"]["eof"], true);
            assert_eq!(at_end["result"]["size"], total_size);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_swapped_or_modified_between_pieces_returns_file_changed() {
        let dir = temp_dir("changed");
        let path = dir.join("report.pdf");
        std::fs::write(&path, b"%PDF-1.7\nfirst-version-body").unwrap();

        let mut app = test_app();
        let path_str = path.to_string_lossy().into_owned();

        let stat = call(
            &mut app,
            Method::FsStatFile(FsStatFileParams {
                path: path_str.clone(),
                target: None,
                root_bound: None,
                principal_key: None,
            }),
        );
        assert_eq!(stat["result"]["mime"], "application/pdf");
        let v1 = stat["result"]["version"].as_str().unwrap().to_string();

        // First piece with v1 succeeds.
        let p1 = call(
            &mut app,
            Method::FsReadRange(FsReadRangeParams {
                path: path_str.clone(),
                target: None,
                offset: 0,
                length: 9,
                version: Some(v1.clone()),
                root_bound: None,
                principal_key: None,
            }),
        );
        assert_eq!(p1["result"]["type"], "file_range", "{p1}");

        // Case A: File modified in-place (different length).
        std::fs::write(&path, b"%PDF-1.7\nmodified-longer-body").unwrap();
        let err_mod = call(
            &mut app,
            Method::FsReadRange(FsReadRangeParams {
                path: path_str.clone(),
                target: None,
                offset: 9,
                length: 16,
                version: Some(v1.clone()),
                root_bound: None,
                principal_key: None,
            }),
        );
        assert_eq!(err_mod["error"]["code"], "file_changed", "{err_mod}");

        // Re-stat to get v2, then Case B: atomic swap with identical byte length.
        let stat2 = call(
            &mut app,
            Method::FsStatFile(FsStatFileParams {
                path: path_str.clone(),
                target: None,
                root_bound: None,
                principal_key: None,
            }),
        );
        let v2 = stat2["result"]["version"].as_str().unwrap().to_string();
        assert_ne!(v1, v2);

        let replacement = dir.join("report.pdf.tmp");
        std::fs::write(&replacement, b"%PDF-1.7\nswapped-same-len-xyz").unwrap();
        assert_eq!(
            std::fs::metadata(&replacement).unwrap().len(),
            std::fs::metadata(&path).unwrap().len()
        );
        std::fs::rename(&replacement, &path).unwrap();

        let err_swap = call(
            &mut app,
            Method::FsReadRange(FsReadRangeParams {
                path: path_str,
                target: None,
                offset: 9,
                length: 16,
                version: Some(v2),
                root_bound: None,
                principal_key: None,
            }),
        );
        assert_eq!(err_swap["error"]["code"], "file_changed", "{err_swap}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn owner_refusal_table_matches_fs_read_file_identically() {
        let dir = temp_dir("owner-table");
        let outside = temp_dir("owner-outside");
        let work = dir.join("work");
        std::fs::create_dir_all(work.join("subdir")).unwrap();
        std::fs::write(work.join("ok.txt"), b"hello").unwrap();
        std::fs::write(work.join(".hidden"), b"dotfile-content").unwrap();
        std::fs::write(work.join(".env"), b"SECRET=placeholder").unwrap();
        std::fs::write(outside.join("ext.txt"), b"outside").unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.join("ext.txt"), work.join("link-outside")).unwrap();
            std::os::unix::fs::symlink(outside.join("missing.txt"), work.join("dangling")).unwrap();
        }

        let mut app = test_app();
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut cases: Vec<(&str, String, Option<String>)> = vec![
            ("empty", "".into(), None),
            ("nul", "bad\0path".into(), None),
            (
                "missing",
                work.join("missing.txt").to_string_lossy().into(),
                None,
            ),
            (
                "directory",
                work.join("subdir").to_string_lossy().into(),
                None,
            ),
            (
                "regular",
                work.join("ok.txt").to_string_lossy().into(),
                None,
            ),
            (
                "dotfile",
                work.join(".hidden").to_string_lossy().into(),
                None,
            ),
            (
                "secret_file",
                work.join(".env").to_string_lossy().into(),
                None,
            ),
            (
                "missing_target",
                "ok.txt".into(),
                Some("nonexistent-agent".into()),
            ),
        ];
        #[cfg(unix)]
        {
            cases.push((
                "symlink_outside",
                work.join("link-outside").to_string_lossy().into(),
                None,
            ));
            cases.push((
                "dangling_symlink",
                work.join("dangling").to_string_lossy().into(),
                None,
            ));
            cases.push(("system_path", "/etc/hosts".into(), None));
            cases.push(("system_non_regular", "/dev/null".into(), None));
        }

        for (label, path, target) in cases {
            let read_res = call(
                &mut app,
                Method::FsReadFile(FsReadFileParams {
                    path: path.clone(),
                    target: target.clone(),
                    max_bytes: None,
                }),
            );
            let stat_res = call(
                &mut app,
                Method::FsStatFile(FsStatFileParams {
                    path: path.clone(),
                    target: target.clone(),
                    root_bound: None,
                    principal_key: None,
                }),
            );
            let range_res = call(
                &mut app,
                Method::FsReadRange(FsReadRangeParams {
                    path: path.clone(),
                    target: target.clone(),
                    offset: 0,
                    length: 64,
                    version: None,
                    root_bound: None,
                    principal_key: None,
                }),
            );

            let read_err = read_res.get("error").and_then(|e| e.get("code")).cloned();
            let stat_err = stat_res.get("error").and_then(|e| e.get("code")).cloned();
            let range_err = range_res.get("error").and_then(|e| e.get("code")).cloned();

            assert_eq!(
                stat_err, read_err,
                "case {label}: fs.stat_file error ({stat_res}) diverged from fs.read_file ({read_res})"
            );
            assert_eq!(
                range_err, read_err,
                "case {label}: fs.read_range error ({range_res}) diverged from fs.read_file ({read_res})"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn mime_detection_uses_magic_and_extension_closed_list() {
        assert_eq!(
            detect_mime(Path::new("a.pdf"), b"%PDF-1.7"),
            "application/pdf"
        );
        assert_eq!(
            detect_mime(Path::new("renamed.txt"), b"%PDF-1.7"),
            "application/pdf"
        );
        assert_eq!(
            detect_mime(Path::new("pic.png"), b"\x89PNG\r\n\x1a\n"),
            "image/png"
        );
        assert_eq!(
            detect_mime(Path::new("book.xlsx"), b"PK\x03\x04rest"),
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        );
        assert_eq!(
            detect_mime(Path::new("doc.docx"), b"PK\x03\x04rest"),
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        );
        assert_eq!(
            detect_mime(Path::new("deck.pptx"), b"PK\x03\x04rest"),
            "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        );
        assert_eq!(
            detect_mime(Path::new("arch.zip"), b"PK\x03\x04rest"),
            "application/zip"
        );
        assert_eq!(
            detect_mime(Path::new("clip.mp4"), b"\x00\x00\x00\x18ftypisom"),
            "video/mp4"
        );
        assert_eq!(
            detect_mime(Path::new("song.wav"), b"RIFF\x24\x00\x00\x00WAVE"),
            "audio/wav"
        );
        assert_eq!(
            detect_mime(Path::new("data.csv"), b"a,b,c\n1,2,3\n"),
            "text/csv"
        );
        assert_eq!(
            detect_mime(Path::new("fake.txt"), b"\x00\x01\x02\x03"),
            "application/octet-stream"
        );
        assert_eq!(
            detect_mime(Path::new("blob.unknown"), b"random bytes"),
            "application/octet-stream"
        );
    }

    #[cfg(unix)]
    #[test]
    fn guest_root_bound_blocks_symlink_swap_between_check_and_open() {
        let dir = temp_dir("toctou-root-bound");
        let root = dir.join("root");
        let sub = root.join("sub");
        let outside = dir.join("outside");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let target_in_root = root.join("doc.txt");
        let nested_in_root = sub.join("note.txt");
        let secret_outside = outside.join("secret.txt");
        let secret_nested = outside.join("note.txt");
        std::fs::write(&target_in_root, b"safe-root-content").unwrap();
        std::fs::write(&nested_in_root, b"safe-nested-content").unwrap();
        std::fs::write(&secret_outside, b"OUTSIDE-SECRET-DATA").unwrap();
        std::fs::write(&secret_nested, b"OUTSIDE-NESTED-SECRET").unwrap();

        let canon_root = std::fs::canonicalize(&root).unwrap();
        // Pretend guest_gate already validated both paths while they were safe:
        let checked_leaf = std::fs::canonicalize(&target_in_root).unwrap();
        let checked_nested = std::fs::canonicalize(&nested_in_root).unwrap();
        assert!(checked_leaf.starts_with(&canon_root));
        assert!(checked_nested.starts_with(&canon_root));

        // 1. Leaf swapped to symlink pointing outside root between check and open.
        std::fs::remove_file(&target_in_root).unwrap();
        std::os::unix::fs::symlink(&secret_outside, &target_in_root).unwrap();

        let stat_swap: Value = serde_json::from_str(&stat_file_response(
            "s1".into(),
            &checked_leaf,
            Some(&canon_root),
        ))
        .unwrap();
        assert_eq!(
            stat_swap["error"]["code"], "guest_forbidden",
            "leaf symlink swap must be refused: {stat_swap}"
        );

        let range_swap: Value = serde_json::from_str(&read_range_response(
            "r1".into(),
            &checked_leaf,
            FsReadRangeParams {
                path: checked_leaf.to_string_lossy().into_owned(),
                target: None,
                offset: 0,
                length: 64,
                version: None,
                root_bound: Some(canon_root.clone()),
                principal_key: None,
            },
        ))
        .unwrap();
        assert_eq!(
            range_swap["error"]["code"], "guest_forbidden",
            "leaf symlink swap on read_range must be refused: {range_swap}"
        );

        // 2. Intermediate directory swapped to symlink pointing outside root between check and open.
        std::fs::remove_dir_all(&sub).unwrap();
        std::os::unix::fs::symlink(&outside, &sub).unwrap();

        let dir_swap: Value = serde_json::from_str(&read_range_response(
            "r2".into(),
            &checked_nested,
            FsReadRangeParams {
                path: checked_nested.to_string_lossy().into_owned(),
                target: None,
                offset: 0,
                length: 64,
                version: None,
                root_bound: Some(canon_root.clone()),
                principal_key: None,
            },
        ))
        .unwrap();
        assert_eq!(
            dir_swap["error"]["code"], "guest_forbidden",
            "parent dir symlink swap must be refused: {dir_swap}"
        );

        // 3. Opened-handle check itself rejects a handle opened outside root and accepts one inside root.
        let outside_handle = File::open(&secret_outside).unwrap();
        let err = verify_opened_handle_in_root(&outside_handle, &canon_root).unwrap_err();
        assert_eq!(err.code, "guest_forbidden");

        let safe_file = root.join("ok.txt");
        std::fs::write(&safe_file, b"ok").unwrap();
        let inside_handle = File::open(&safe_file).unwrap();
        assert!(verify_opened_handle_in_root(&inside_handle, &canon_root).is_ok());

        // 4. Wire deserialization cannot inject or override `root_bound` or `principal_key`.
        let wire: FsReadRangeParams = serde_json::from_value(serde_json::json!({
            "path": "ok.txt",
            "offset": 0,
            "length": 16,
            "root_bound": "/tmp",
            "principal_key": "guest:forged"
        }))
        .unwrap();
        assert!(wire.root_bound.is_none());
        assert!(wire.principal_key.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn attack_fifo_does_not_block_fs_stat_or_read_range() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;
        use std::time::Duration;

        let dir = temp_dir("fifo-nonblock");
        let fifo = dir.join("hang.fifo");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

        let app = test_app();
        let fifo_str = fifo.to_string_lossy().into_owned();

        let (stat_tx, stat_rx) = std::sync::mpsc::channel();
        assert!(app.handle_deferred_fs_range_request(
            Request {
                id: "fifo-stat".into(),
                method: Method::FsStatFile(FsStatFileParams {
                    path: fifo_str.clone(),
                    target: None,
                    root_bound: None,
                    principal_key: Some("guest:fifo-test".into()),
                }),
            },
            stat_tx,
        ));
        let stat_raw = stat_rx
            .recv_timeout(Duration::from_millis(500))
            .expect("fs.stat_file must not block on a FIFO without a writer");
        let stat: Value = serde_json::from_str(&stat_raw).unwrap();
        assert_eq!(stat["error"]["code"], "not_a_file", "{stat}");

        let (range_tx, range_rx) = std::sync::mpsc::channel();
        assert!(app.handle_deferred_fs_range_request(
            Request {
                id: "fifo-range".into(),
                method: Method::FsReadRange(FsReadRangeParams {
                    path: fifo_str,
                    target: None,
                    offset: 0,
                    length: 64,
                    version: None,
                    root_bound: None,
                    principal_key: Some("guest:fifo-test".into()),
                }),
            },
            range_tx,
        ));
        let range_raw = range_rx
            .recv_timeout(Duration::from_millis(500))
            .expect("fs.read_range must not block on a FIFO without a writer");
        let range: Value = serde_json::from_str(&range_raw).unwrap();
        assert_eq!(range["error"]["code"], "not_a_file", "{range}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attack_fs_range_per_principal_cap_is_four_while_other_principals_proceed() {
        let dir = temp_dir("principal-cap");
        let file = dir.join("sample.txt");
        std::fs::write(&file, b"hello").unwrap();

        let principal_a = format!("guest:cap-a-{}", std::process::id());
        let principal_b = format!("owner:cap-b-{}", std::process::id());

        let mut held_a = Vec::new();
        for _ in 0..MAX_IN_FLIGHT_FS_RANGE_PER_PRINCIPAL {
            held_a.push(
                InFlightFsRangeGuard::try_acquire(Some(principal_a.clone()))
                    .expect("principal A should acquire up to 4 slots"),
            );
        }

        // 5th concurrent request from principal A is refused with `busy`.
        assert!(
            InFlightFsRangeGuard::try_acquire(Some(principal_a.clone())).is_none(),
            "principal A must be capped at 4 concurrent slots"
        );
        let app = test_app();
        let (tx, rx) = std::sync::mpsc::channel();
        assert!(app.handle_deferred_fs_range_request(
            Request {
                id: "cap-busy".into(),
                method: Method::FsStatFile(FsStatFileParams {
                    path: file.to_string_lossy().into_owned(),
                    target: None,
                    root_bound: None,
                    principal_key: Some(principal_a.clone()),
                }),
            },
            tx,
        ));
        let busy: Value = serde_json::from_str(&rx.recv().unwrap()).unwrap();
        assert_eq!(busy["error"]["code"], "busy", "{busy}");

        // Another principal and a direct owner caller can still acquire slots.
        let other = InFlightFsRangeGuard::try_acquire(Some(principal_b))
            .expect("another principal must not be blocked by principal A");
        let direct = InFlightFsRangeGuard::try_acquire(None)
            .expect("direct owner caller must not be blocked by principal A");
        drop(other);
        drop(direct);

        // Dropping one of principal A's guards frees a slot for principal A.
        held_a.pop();
        let freed = InFlightFsRangeGuard::try_acquire(Some(principal_a))
            .expect("dropping a guard must free a slot for principal A");
        drop(freed);
        drop(held_a);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
