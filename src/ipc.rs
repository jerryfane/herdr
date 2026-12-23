use std::fs;
use std::io::{self, Read};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

#[cfg(unix)]
use interprocess::local_socket::traits::Stream as _;

pub(crate) type LocalListener = interprocess::local_socket::Listener;
pub(crate) type LocalStream = interprocess::local_socket::Stream;
#[cfg(unix)]
type PrivateLocalListener = LocalListener;
#[cfg(windows)]
type PrivateLocalListener = crate::platform::PrivateLocalListener;

pub(crate) enum LocalStreamReadCount {
    Data(usize),
    Pending,
    Closed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SocketFileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(windows)]
    marker: Vec<u8>,
}

pub(crate) fn connect_local_stream(path: &Path) -> io::Result<LocalStream> {
    #[cfg(unix)]
    {
        use interprocess::local_socket::{prelude::*, GenericFilePath};

        let name = path.to_fs_name::<GenericFilePath>()?;
        LocalStream::connect(name)
    }

    #[cfg(windows)]
    {
        use interprocess::local_socket::{prelude::*, GenericNamespaced};

        let name = path.to_string_lossy().to_string();
        let name = name.to_ns_name::<GenericNamespaced>()?;
        LocalStream::connect(name).map_err(crate::platform::local_server_connection_error)
    }
}

pub(crate) fn connect_local_stream_cancellable(
    path: &Path,
    stopped: &std::sync::atomic::AtomicBool,
    deadline: std::time::Instant,
) -> io::Result<LocalStream> {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    loop {
        if stopped.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection attempt cancelled",
            ));
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "endpoint connection timed out")
            })?;
        let timeout = remaining.min(Duration::from_millis(100));
        #[cfg(unix)]
        let result = {
            use interprocess::local_socket::{ConnectOptions, GenericFilePath, ToFsName as _};
            ConnectOptions::new()
                .name(path.to_fs_name::<GenericFilePath>()?)
                .wait_mode(interprocess::ConnectWaitMode::Timeout(timeout))
                .connect_sync()
        };
        #[cfg(windows)]
        let result = crate::platform::connect_local_stream_with_timeout(path, timeout);
        match result {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) => {}
            result => return result,
        }
    }
}

/// Connect to a local API socket bounded by an absolute wall-clock `deadline`
/// (and optional `running` shutdown flag). On Unix, uses non-blocking
/// `AF_UNIX` connect + `poll`/retry so a saturated accept queue (`EAGAIN` on
/// Linux or `EINPROGRESS` on BSD/macOS) never blocks past `deadline`.
pub(crate) fn connect_local_stream_with_deadline(
    path: &Path,
    running: Option<&std::sync::atomic::AtomicBool>,
    deadline: std::time::Instant,
) -> io::Result<LocalStream> {
    #[cfg(unix)]
    {
        connect_unix_stream_with_deadline(path, running, deadline)
    }

    #[cfg(windows)]
    {
        use std::sync::atomic::Ordering;
        use std::time::{Duration, Instant};
        loop {
            if running.is_some_and(|flag| !flag.load(Ordering::Relaxed)) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "local socket connect interrupted by shutdown",
                ));
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|rem| !rem.is_zero())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "local socket connect timed out")
                })?;
            let timeout = remaining.min(Duration::from_millis(50));
            match crate::platform::connect_local_stream_with_timeout(path, timeout) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) => {}
                result => return result,
            }
        }
    }
}

#[cfg(unix)]
fn connect_unix_stream_with_deadline(
    path: &Path,
    running: Option<&std::sync::atomic::AtomicBool>,
    deadline: std::time::Instant,
) -> io::Result<LocalStream> {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    let path_bytes = path.as_os_str().as_bytes();
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if path_bytes.is_empty() || path_bytes.contains(&0) || path_bytes.len() >= addr.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid unix socket path",
        ));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, &src) in addr.sun_path.iter_mut().zip(path_bytes.iter()) {
        *dst = src as libc::c_char;
    }
    let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + path_bytes.len() + 1)
        as libc::socklen_t;

    #[cfg(target_os = "linux")]
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    #[cfg(not(target_os = "linux"))]
    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    #[cfg(not(target_os = "linux"))]
    {
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        if flags < 0
            || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let fl = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if fl < 0
            || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK) } < 0
        {
            return Err(io::Error::last_os_error());
        }
    }

    loop {
        if running.is_some_and(|flag| !flag.load(Ordering::Relaxed)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "local socket connect interrupted by shutdown",
            ));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "local socket connect timed out",
            ));
        }
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        if rc == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        let errno = err.raw_os_error().unwrap_or(0);
        if errno == libc::EINTR {
            continue;
        }
        if errno == libc::EINPROGRESS {
            loop {
                if running.is_some_and(|flag| !flag.load(Ordering::Relaxed)) {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "local socket connect interrupted by shutdown",
                    ));
                }
                let Some(remaining) = deadline
                    .checked_duration_since(Instant::now())
                    .filter(|rem| !rem.is_zero())
                else {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "local socket connect timed out",
                    ));
                };
                let wait_ms = remaining
                    .min(Duration::from_millis(20))
                    .as_millis()
                    .clamp(1, i32::MAX as u128) as libc::c_int;
                let mut pfd = libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let prc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
                if prc < 0 {
                    let perr = io::Error::last_os_error();
                    if perr.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(perr);
                }
                if prc > 0 {
                    let mut so_err: libc::c_int = 0;
                    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                    if unsafe {
                        libc::getsockopt(
                            fd.as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_ERROR,
                            (&mut so_err as *mut libc::c_int).cast::<libc::c_void>(),
                            &mut len,
                        )
                    } < 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    if so_err != 0 {
                        return Err(io::Error::from_raw_os_error(so_err));
                    }
                    break;
                }
            }
            break;
        }
        if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK {
            let Some(remaining) = deadline
                .checked_duration_since(Instant::now())
                .filter(|rem| !rem.is_zero())
            else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "local socket connect timed out",
                ));
            };
            std::thread::sleep(remaining.min(Duration::from_millis(10)));
            continue;
        }
        return Err(err);
    }

    // Restore blocking mode so callers match `connect_local_stream`; bounded
    // callers immediately enable non-blocking polling via `set_polling(true)`.
    let fl = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if fl >= 0 {
        let _ = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, fl & !libc::O_NONBLOCK) };
    }
    let unix_stream = UnixStream::from(fd);
    let stream = interprocess::os::unix::uds_local_socket::Stream::from(unix_stream);
    Ok(LocalStream::from(stream))
}

pub(crate) fn bind_local_listener(path: &Path) -> io::Result<LocalListener> {
    #[cfg(unix)]
    {
        use interprocess::local_socket::{prelude::*, GenericFilePath, ListenerOptions};

        let name = path.to_fs_name::<GenericFilePath>()?;
        ListenerOptions::new()
            .name(name)
            .reclaim_name(false)
            .create_sync()
    }

    #[cfg(windows)]
    {
        use interprocess::local_socket::{prelude::*, GenericNamespaced, ListenerOptions};
        use interprocess::os::windows::local_socket::ListenerOptionsExt as _;

        let name = path.to_string_lossy().to_string();
        let name = name.to_ns_name::<GenericNamespaced>()?;
        let listener = ListenerOptions::new()
            .name(name)
            .reclaim_name(false)
            .security_descriptor(crate::platform::local_server_security_descriptor()?)
            .create_sync()?;
        fs::write(path, windows_socket_marker())?;
        Ok(listener)
    }
}

pub(crate) fn prepare_socket_path(
    path: &Path,
    busy_message: impl FnOnce(&Path) -> String,
) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    if !path.exists() {
        return Ok(());
    }

    match connect_local_stream(path) {
        Ok(_) => {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, busy_message(path)));
        }
        Err(err) if stale_socket_connect_error(err.kind()) => {}
        Err(err) => return Err(err),
    }

    if let Err(err) = fs::remove_file(path) {
        if err.kind() != io::ErrorKind::NotFound {
            return Err(err);
        }
    }

    Ok(())
}

fn stale_socket_connect_error(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
    ) || (cfg!(windows) && matches!(kind, io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock))
}

pub(crate) fn local_stream_peer_closed(stream: &mut LocalStream) -> io::Result<bool> {
    probe_stream_closed(stream)
}

pub(crate) fn set_local_stream_polling(stream: &mut LocalStream, enabled: bool) -> io::Result<()> {
    #[cfg(unix)]
    {
        stream.set_nonblocking(enabled)
    }

    #[cfg(windows)]
    {
        let _ = (stream, enabled);
        Ok(())
    }
}

/// Write all of `bytes` to `stream`, bounded by an absolute wall-clock
/// `deadline` and an optional `running` shutdown flag.
///
/// On Unix, enables non-blocking mode and loops on `WouldBlock` until
/// `deadline`. On Windows named pipes (`set_polling` is a no-op and `write`
/// runs overlapped I/O in `interprocess`), enforces `deadline` and shutdown
/// cancellation via a watchdog calling `CancelIoEx` on the pipe handle and
/// marks the pipe flushed on abort so `Drop` never hangs waiting for a
/// stalled server to drain it.
pub(crate) fn write_local_stream_all_with_deadline(
    stream: &mut LocalStream,
    bytes: &[u8],
    deadline: std::time::Instant,
    running: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::sync::atomic::Ordering;
        use std::time::{Duration, Instant};

        stream.set_nonblocking(true)?;
        let mut written = 0usize;
        while written < bytes.len() {
            if running.is_some_and(|flag| !flag.load(Ordering::Relaxed)) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "request write interrupted by shutdown",
                ));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out writing request",
                ));
            }
            match stream.write(&bytes[written..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write request bytes",
                    ));
                }
                Ok(count) => written += count,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "timed out writing request",
                        ));
                    }
                    let wait =
                        Duration::from_millis(5).min(deadline.saturating_duration_since(now));
                    std::thread::sleep(wait);
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        use std::io::Write as _;
        use std::os::windows::io::{AsHandle as _, AsRawHandle as _};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Condvar, Mutex, PoisonError};
        use std::time::{Duration, Instant};
        use windows_sys::Win32::System::IO::CancelIoEx;

        if running.is_some_and(|flag| !flag.load(Ordering::Relaxed)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "request write interrupted by shutdown",
            ));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out writing request",
            ));
        }

        let LocalStream::NamedPipe(pipe) = stream;
        let raw_handle = pipe.inner().as_handle().as_raw_handle() as usize;
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let cancelled_by_timeout = Arc::new(AtomicBool::new(false));
        let cancelled_by_shutdown = Arc::new(AtomicBool::new(false));

        let watchdog_done = Arc::clone(&done);
        let watchdog_timeout = Arc::clone(&cancelled_by_timeout);
        let watchdog_shutdown = Arc::clone(&cancelled_by_shutdown);
        let watchdog_running = running.cloned();
        let watchdog = crate::thread_spawn::spawn(move || {
            let (lock, cvar) = &*watchdog_done;
            let mut finished = lock.lock().unwrap_or_else(PoisonError::into_inner);
            while !*finished {
                let shutdown = watchdog_running
                    .as_ref()
                    .is_some_and(|flag| !flag.load(Ordering::Relaxed));
                let timed_out = Instant::now() >= deadline;
                if shutdown || timed_out {
                    if shutdown {
                        watchdog_shutdown.store(true, Ordering::Release);
                    } else {
                        watchdog_timeout.store(true, Ordering::Release);
                    }
                    // Repeatedly cancel pending overlapped I/O until the write
                    // thread finishes (handles multi-chunk `write_all` as well
                    // as the brief window before the first `WriteFile` enters
                    // overlapped wait). The main thread sets `*finished = true`
                    // and joins this watchdog before returning or dropping
                    // `stream`, so `raw_handle` stays valid for every call.
                    while !*finished {
                        let _ = unsafe { CancelIoEx(raw_handle as _, std::ptr::null()) };
                        let (guard, _) = cvar
                            .wait_timeout(finished, Duration::from_millis(1))
                            .unwrap_or_else(PoisonError::into_inner);
                        finished = guard;
                    }
                    break;
                }
                let wait = Duration::from_millis(5)
                    .min(deadline.saturating_duration_since(Instant::now()));
                let (guard, _) = cvar
                    .wait_timeout(finished, wait)
                    .unwrap_or_else(PoisonError::into_inner);
                finished = guard;
            }
        });

        let write_result = stream.write_all(bytes);
        {
            let (lock, cvar) = &*done;
            let mut finished = lock.lock().unwrap_or_else(PoisonError::into_inner);
            *finished = true;
            cvar.notify_all();
        }
        let _ = watchdog.join();

        match write_result {
            Ok(()) => Ok(()),
            Err(_) if cancelled_by_shutdown.load(Ordering::Acquire) => {
                let LocalStream::NamedPipe(pipe) = stream;
                pipe.inner().assume_flushed();
                Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "request write interrupted by shutdown",
                ))
            }
            Err(_) if cancelled_by_timeout.load(Ordering::Acquire) => {
                let LocalStream::NamedPipe(pipe) = stream;
                pipe.inner().assume_flushed();
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out writing request",
                ))
            }
            Err(err) => Err(err),
        }
    }
}

/// Binds a listener for private terminal traffic. Unix callers restrict the
/// socket file after binding; Windows must set the named-pipe DACL at creation.
pub(crate) fn bind_private_local_listener(path: &Path) -> io::Result<PrivateLocalListener> {
    #[cfg(unix)]
    {
        bind_local_listener(path)
    }

    #[cfg(windows)]
    {
        let listener = PrivateLocalListener::bind(path)?;
        fs::write(path, windows_socket_marker())?;
        Ok(listener)
    }
}

pub(crate) fn poll_local_stream_read_count(
    stream: &mut LocalStream,
    buf: &mut [u8],
) -> io::Result<LocalStreamReadCount> {
    #[cfg(unix)]
    {
        match stream.read(buf) {
            Ok(0) => Ok(LocalStreamReadCount::Closed),
            Ok(read) => Ok(LocalStreamReadCount::Data(read)),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                Ok(LocalStreamReadCount::Pending)
            }
            Err(err) => Err(err),
        }
    }

    #[cfg(windows)]
    {
        match windows_named_pipe_available(stream)? {
            None => Ok(LocalStreamReadCount::Closed),
            Some(0) => Ok(LocalStreamReadCount::Pending),
            Some(_) => match stream.read(buf) {
                Ok(0) => Ok(LocalStreamReadCount::Closed),
                Ok(read) => Ok(LocalStreamReadCount::Data(read)),
                Err(err) if is_connection_closed_error(&err) => Ok(LocalStreamReadCount::Closed),
                Err(err) => Err(err),
            },
        }
    }
}

#[cfg(unix)]
fn probe_stream_closed(stream: &mut LocalStream) -> io::Result<bool> {
    stream.set_nonblocking(true)?;
    let mut probe = [0u8; 1];
    let status = match stream.read(&mut probe) {
        Ok(0) => Ok(true),
        Ok(_) => Ok(true),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(false)
        }
        Err(err) if is_connection_closed_error(&err) => Ok(true),
        Err(err) => Err(err),
    };
    stream.set_nonblocking(false)?;
    status
}

#[cfg(windows)]
fn probe_stream_closed(stream: &mut LocalStream) -> io::Result<bool> {
    Ok(windows_named_pipe_available(stream)?.is_none())
}

#[cfg(windows)]
fn windows_named_pipe_available(stream: &mut LocalStream) -> io::Result<Option<u32>> {
    use std::os::windows::io::{AsHandle, AsRawHandle};

    let LocalStream::NamedPipe(pipe) = stream;
    let mut available = 0;
    let ok = unsafe {
        windows_sys::Win32::System::Pipes::PeekNamedPipe(
            pipe.as_handle().as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            &mut available,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        return Ok(Some(available));
    }

    let err = io::Error::last_os_error();
    if is_connection_closed_error(&err) || windows_named_pipe_closed_error(&err) {
        return Ok(None);
    }
    Err(err)
}

pub(crate) fn is_connection_closed_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::NotConnected
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::WriteZero
    )
}

#[cfg(windows)]
fn windows_named_pipe_closed_error(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(6 | 109 | 232 | 233))
}

pub(crate) fn socket_file_identity(path: &Path) -> io::Result<SocketFileIdentity> {
    #[cfg(windows)]
    {
        Ok(SocketFileIdentity {
            marker: fs::read(path)?,
        })
    }

    #[cfg(unix)]
    {
        let metadata = fs::metadata(path)?;
        Ok(SocketFileIdentity {
            dev: metadata.dev(),
            ino: metadata.ino(),
        })
    }
}

/// What [`remove_socket_file_if_owned`] found at its path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SocketFileRemoval {
    /// The socket file was ours and is gone now.
    Removed,
    /// No file was at the path.
    Missing,
    /// Another socket file holds the path; it was left in place.
    NotOwned,
}

pub(crate) fn remove_socket_file_if_owned(
    path: &Path,
    identity: &SocketFileIdentity,
) -> io::Result<SocketFileRemoval> {
    let current = match socket_file_identity(path) {
        Ok(current) => current,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(SocketFileRemoval::Missing),
        Err(err) => return Err(err),
    };

    if current != *identity {
        return Ok(SocketFileRemoval::NotOwned);
    }

    match fs::remove_file(path) {
        Ok(()) => Ok(SocketFileRemoval::Removed),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(SocketFileRemoval::Missing),
        Err(err) => Err(err),
    }
}

#[cfg(windows)]
fn windows_socket_marker() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!("{}:{now}", std::process::id())
}

#[cfg(unix)]
pub(crate) fn restrict_socket_permissions(path: &Path, mode: u32) -> io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_mode(mode);
    fs::set_permissions(path, permissions)
}

#[cfg(windows)]
pub(crate) fn restrict_socket_permissions(_path: &Path, _mode: u32) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use interprocess::local_socket::traits::Listener as _;
    #[cfg(windows)]
    use std::path::PathBuf;

    #[test]
    fn stale_socket_connect_errors_keep_unix_would_block_strict() {
        assert!(stale_socket_connect_error(io::ErrorKind::ConnectionRefused));
        assert!(stale_socket_connect_error(io::ErrorKind::NotFound));
        assert_eq!(
            stale_socket_connect_error(io::ErrorKind::TimedOut),
            cfg!(windows)
        );
        assert_eq!(
            stale_socket_connect_error(io::ErrorKind::WouldBlock),
            cfg!(windows)
        );
    }

    #[cfg(windows)]
    #[test]
    fn private_named_pipe_transfers_surface_bursts_without_waiting_for_peer() {
        use interprocess::local_socket::traits::Stream as _;
        use std::io::Write as _;

        let path = temp_socket_marker_path("private-pipe");
        let _ = fs::remove_file(&path);
        let listener = bind_private_local_listener(&path).unwrap();
        listener
            .set_nonblocking(interprocess::local_socket::ListenerNonblockingMode::Accept)
            .unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let mut client = connect_local_stream(&path).unwrap();
        let mut server = listener.accept().unwrap();
        server.set_nonblocking(true).unwrap();
        client.set_nonblocking(true).unwrap();

        // A screen update must fit before the peer's next poll in either direction.
        let payload = vec![b'x'; 48 * 1024];
        let mut received = vec![0; payload.len()];
        assert_eq!(server.write(&payload).unwrap(), payload.len());
        client.read_exact(&mut received).unwrap();
        assert_eq!(received, payload);
        assert_eq!(client.write(&payload).unwrap(), payload.len());
        server.read_exact(&mut received).unwrap();
        assert_eq!(received, payload);

        drop(client);
        drop(server);
        drop(listener);
        let _ = fs::remove_file(path);
    }

    #[cfg(windows)]
    #[test]
    fn remove_socket_file_if_owned_compares_windows_marker_contents() {
        let path = temp_socket_marker_path("same-len-marker");
        let _ = fs::remove_file(&path);

        fs::write(&path, b"marker-aa").expect("write first marker");
        let identity = socket_file_identity(&path).expect("read first identity");
        fs::write(&path, b"marker-bb").expect("replace with same-length marker");

        remove_socket_file_if_owned(&path, &identity).expect("remove owned marker");

        assert!(path.exists(), "same-length replacement marker must survive");

        let _ = fs::remove_file(&path);
    }

    #[cfg(windows)]
    #[test]
    fn idle_named_pipe_peer_is_not_treated_as_closed() {
        let path = temp_socket_marker_path("idle-pipe");
        let listener = bind_local_listener(&path).unwrap();
        let _client = connect_local_stream(&path).unwrap();
        let mut server = listener.accept().unwrap();

        assert!(!local_stream_peer_closed(&mut server).unwrap());

        let _ = fs::remove_file(path);
    }

    #[cfg(windows)]
    #[test]
    fn disconnected_named_pipe_peer_is_treated_as_closed() {
        let path = temp_socket_marker_path("disconnected-pipe");
        let listener = bind_local_listener(&path).unwrap();
        let client = connect_local_stream(&path).unwrap();
        let mut server = listener.accept().unwrap();

        drop(client);

        assert!(local_stream_peer_closed(&mut server).unwrap());

        let _ = fs::remove_file(path);
    }

    #[cfg(windows)]
    #[test]
    fn windows_write_local_stream_all_with_deadline_times_out_when_named_pipe_server_stalls() {
        use std::time::{Duration, Instant};

        let path = temp_socket_marker_path("bounded-write-timeout");
        let _ = fs::remove_file(&path);
        let listener = bind_local_listener(&path).unwrap();
        let mut client = connect_local_stream(&path).unwrap();
        let _server = listener.accept().unwrap();

        // Payload larger than the named pipe buffer while `_server` never reads.
        let payload = vec![b'a'; 512 * 1024];
        let started = Instant::now();
        let err = write_local_stream_all_with_deadline(
            &mut client,
            &payload,
            Instant::now() + Duration::from_millis(150),
            None,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "named pipe bounded write must abort near deadline, took {:?}",
            started.elapsed()
        );

        drop(client);
        drop(_server);
        drop(listener);
        let _ = fs::remove_file(path);
    }

    #[cfg(windows)]
    fn temp_socket_marker_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("herdr-{name}-{}.sock", std::process::id()))
    }
}
