//! Platform-specific process and filesystem operations.
//!
//! Centralizes OS-dependent behavior behind a clean boundary so core
//! modules don't scatter `#[cfg]` branches through product logic.

#[cfg(unix)]
pub(crate) mod ssh_agent;

/// One live loopback TCP listener discovered for a pane (`site.list`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoopbackListener {
    pub(crate) pid: u32,
    pub(crate) start_time_token: u64,
    pub(crate) addr: std::net::IpAddr,
    pub(crate) port: u16,
    pub(crate) process_name: Option<String>,
    pub(crate) source: crate::api::schema::SiteSource,
}

/// Inputs used to match loopback listeners to one pane.
#[derive(Debug, Clone, Default)]
pub(crate) struct PaneSiteQuery<'a> {
    pub(crate) pane_root_pid: Option<u32>,
    // Windows does not read another process's environment.
    #[cfg_attr(windows, allow(dead_code))]
    pub(crate) site_token: Option<&'a str>,
    #[cfg_attr(windows, allow(dead_code))]
    pub(crate) socket_path: Option<&'a str>,
}

/// Walks parent pointers from `pid` toward `root_pid`, rejecting any hop where
/// the parent process was created *after* the child (PID reuse after parent exit)
/// or where either process's creation time cannot be read.
// Called by Linux, macOS, and Windows listener verification and unit tests.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows, test)),
    allow(dead_code)
)]
pub(crate) fn walk_process_tree_checked<F>(
    pid: u32,
    root_pid: u32,
    exclude_pid: u32,
    max_hops: usize,
    mut info_of: F,
) -> bool
where
    F: FnMut(u32) -> Option<(u32, u64)>,
{
    if pid == 0 || root_pid == 0 || pid == exclude_pid || root_pid == exclude_pid {
        return false;
    }
    let Some((mut next_ppid, mut child_time)) = info_of(pid) else {
        return false;
    };
    let mut current = pid;
    for _ in 0..max_hops {
        if current == root_pid {
            return true;
        }
        if current == 0 || current == exclude_pid {
            return false;
        }
        let ppid = next_ppid;
        if ppid == 0 || ppid == current || ppid == exclude_pid {
            return false;
        }
        let Some((parent_ppid, parent_time)) = info_of(ppid) else {
            return false;
        };
        if parent_time > child_time {
            return false;
        }
        current = ppid;
        next_ppid = parent_ppid;
        child_time = parent_time;
    }
    false
}

/// Checks whether NUL-separated `KEY=VALUE` environment entries carry BOTH
/// `HERDR_PANE_SITE_TOKEN=<token>` and `HERDR_SOCKET_PATH=<socket_path>`.
/// `HERDR_PANE_ID` alone is never sufficient.
// Called by Linux and macOS detached-listener matching and unit tests.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", test)),
    allow(dead_code)
)]
pub(crate) fn env_entries_match_pane<'a>(
    entries: impl IntoIterator<Item = &'a [u8]>,
    token: &str,
    socket_path: &str,
) -> bool {
    if token.is_empty() || socket_path.is_empty() {
        return false;
    }
    let mut has_token = false;
    let mut has_socket = false;
    for entry in entries {
        let Ok(text) = std::str::from_utf8(entry) else {
            continue;
        };
        let Some((key, value)) = text.split_once('=') else {
            continue;
        };
        if key == crate::integration::HERDR_PANE_SITE_TOKEN_ENV_VAR && value == token {
            has_token = true;
        } else if key == crate::api::SOCKET_PATH_ENV_VAR && value == socket_path {
            has_socket = true;
        }
        if has_token && has_socket {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// Native adapters construct only the event classifications their OS can report.
#[allow(dead_code)]
pub(crate) enum HostPowerEvent {
    Suspend,
    AutomaticResume,
    InteractiveResume,
    UnclassifiedResume,
}

pub(crate) struct HostPowerMonitor {
    events: tokio::sync::mpsc::UnboundedReceiver<HostPowerEvent>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl HostPowerMonitor {
    pub(crate) fn start(enabled: bool) -> Self {
        let (sender, events) = tokio::sync::mpsc::unbounded_channel();
        let task = if enabled {
            monitor_host_power(sender)
        } else {
            None
        };
        Self { events, task }
    }

    pub(crate) fn try_recv(&mut self) -> Option<HostPowerEvent> {
        self.events.try_recv().ok()
    }

    pub(crate) async fn recv(&mut self) -> HostPowerEvent {
        match self.events.recv().await {
            Some(event) => event,
            None => std::future::pending().await,
        }
    }
}

impl Drop for HostPowerMonitor {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn monitor_host_power(
    _sender: tokio::sync::mpsc::UnboundedSender<HostPowerEvent>,
) -> Option<tokio::task::JoinHandle<()>> {
    None
}

// systemd stubs for the other Unix targets. Their only caller,
// `server::supervision`, is Unix-only, so Windows has neither.

/// Why querying this process' systemd unit via `systemctl show` failed.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SystemdUnitQueryError {
    pub(crate) reason: String,
    pub(crate) transient: bool,
}

#[cfg(unix)]
impl SystemdUnitQueryError {
    pub(crate) fn permanent(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            transient: false,
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn transient(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            transient: true,
        }
    }
}

#[cfg(unix)]
impl std::fmt::Display for SystemdUnitQueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

#[cfg(unix)]
impl std::error::Error for SystemdUnitQueryError {}

/// Only Linux runs under systemd: a started program already outlives this one.
#[cfg(not(target_os = "linux"))]
pub(crate) fn outside_own_service() -> Option<Vec<String>> {
    None
}

/// Only Linux runs under systemd: no unit to describe.
#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn show_own_systemd_unit(
    _properties: &[&str],
    _deadline: std::time::Instant,
) -> Result<String, SystemdUnitQueryError> {
    Err(SystemdUnitQueryError::permanent(
        "systemd unit queries are only supported on Linux",
    ))
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn systemd_notify(
    _socket: &str,
    _message: &str,
    _deadline: std::time::Instant,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "systemd notifications are only supported on Linux",
    ))
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn systemd_notify_barrier(
    socket: &str,
    deadline: std::time::Instant,
) -> std::io::Result<()> {
    systemd_notify(socket, "BARRIER=1", deadline)
}

pub(crate) struct HostShutdownMonitor {
    task: Option<tokio::task::JoinHandle<()>>,
}

impl HostShutdownMonitor {
    pub(crate) fn start(
        requested: std::sync::Arc<std::sync::atomic::AtomicBool>,
        intent: HostShutdownIntentCell,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        let task = monitor_host_shutdown(requested, intent, wake);
        Self { task }
    }
}

impl Drop for HostShutdownMonitor {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// A restart or shutdown the host announced but has not committed to yet.
///
/// Live handoff carries it so a replacement server still recognizes the
/// commit point. The value is captured when the old server builds its handoff
/// manifest; announcements or cancellations that arrive after that and before
/// the replacement starts its monitor reach only the old server. Each handoff
/// phase may take up to 30 seconds, so that window can last tens of seconds.
/// Only macOS reports an intent; the timestamp is in its boot-wide monotonic
/// clock, which is shared by the old and new server processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct HostShutdownIntent {
    announced_at_ns: u64,
}

/// The pending host shutdown intent shared by the server and its monitor.
// Windows has no live handoff and no announcement to record, so nothing reads it there.
#[cfg_attr(windows, allow(dead_code))]
#[derive(Debug, Clone, Default)]
pub(crate) struct HostShutdownIntentCell(
    std::sync::Arc<std::sync::Mutex<Option<HostShutdownIntent>>>,
);

// Windows has no live handoff and no announcement to record, so nothing reads it there.
#[cfg_attr(windows, allow(dead_code))]
impl HostShutdownIntentCell {
    pub(crate) fn get(&self) -> Option<HostShutdownIntent> {
        *self.lock()
    }

    pub(crate) fn set(&self, intent: Option<HostShutdownIntent>) {
        *self.lock() = intent;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<HostShutdownIntent>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn monitor_host_shutdown(
    _requested: std::sync::Arc<std::sync::atomic::AtomicBool>,
    _intent: HostShutdownIntentCell,
    _wake: impl Fn() + Send + Sync + 'static,
) -> Option<tokio::task::JoinHandle<()>> {
    None
}

#[cfg(not(windows))]
pub(crate) fn host_shutdown_in_progress() -> bool {
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForegroundProcess {
    pub pid: u32,
    pub name: String,
    pub argv0: Option<String>,
    pub argv: Option<Vec<String>>,
    pub cmdline: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForegroundJob {
    pub process_group_id: u32,
    pub processes: Vec<ForegroundProcess>,
}

/// One process of a pane's session, as `session_process_commands` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub command: String,
}

/// A request from outside the process to stop the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServerQuitSignal {
    #[cfg(unix)]
    Interrupt,
    #[cfg(unix)]
    Terminate,
    #[cfg(not(unix))]
    ConsoleControl,
}

impl std::fmt::Display for ServerQuitSignal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            #[cfg(unix)]
            Self::Interrupt => "SIGINT",
            #[cfg(unix)]
            Self::Terminate => "SIGTERM",
            #[cfg(not(unix))]
            Self::ConsoleControl => "console control event",
        })
    }
}

#[cfg(not(unix))]
pub(crate) fn spawn_server_signal_monitor(
    on_quit: impl Fn(ServerQuitSignal) + Send + Sync + 'static,
) {
    if let Err(err) = ctrlc::set_handler(move || on_quit(ServerQuitSignal::ConsoleControl)) {
        tracing::warn!(%err, "failed to install server stop handler");
    }
}

#[cfg(not(unix))]
pub(crate) fn ignore_server_hangup() {}

#[cfg(not(unix))]
pub(crate) fn local_stream_peer_description(_stream: &crate::ipc::LocalStream) -> Option<String> {
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    Hangup,
    Terminate,
    Kill,
}

/// Why a pane runtime ended, before application persistence policy is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildExitReason {
    Exited,
    Interrupted,
    /// Imported runtimes have no child wait handle in the replacement server.
    #[cfg(unix)]
    Handoff,
    WaitFailed,
}

impl ChildExitReason {
    pub(crate) fn requires_session_checkpoint(self) -> bool {
        match self {
            Self::Interrupted => true,
            #[cfg(unix)]
            Self::Handoff => true,
            _ => false,
        }
    }
}

#[cfg(unix)]
pub(crate) use unix_common::{
    classify_child_exit, poll_fd_readable, process_alive, read_fd, shared_ssh_control_path,
};

// Tests inject their own probe because the recorded hangup is process-global.
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn server_hangup_is_recent() -> bool {
    #[cfg(unix)]
    {
        unix_common::server_hangup_is_recent()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn classify_child_exit(_status: &portable_pty::ExitStatus) -> ChildExitReason {
    ChildExitReason::Exited
}

/// The herdr executable to hand to children that can outlive this server
/// (`HERDR_BIN_PATH` for panes, plugins and custom commands). A server that a
/// live update started runs from `updates/<build_id>/herdr`, which the next
/// update removes, so children get the installed binary instead.
pub(crate) fn launch_executable() -> std::io::Result<std::path::PathBuf> {
    running_executable().map(crate::update::state::exe_for_children)
}

#[cfg(not(target_os = "linux"))]
fn running_executable() -> std::io::Result<std::path::PathBuf> {
    std::env::current_exe()
}

pub(crate) fn detached_custom_command_process(command: &str) -> std::process::Command {
    let mut process = detached_custom_command_process_platform(command);
    configure_background_command(&mut process);
    process
}

pub(crate) fn pane_custom_command_pty_builder(command: &str) -> portable_pty::CommandBuilder {
    pane_custom_command_pty_builder_platform(command)
}

pub(crate) fn apply_pane_runtime_marker(command: &mut portable_pty::CommandBuilder) {
    apply_pane_runtime_marker_platform(command);
}

pub(crate) fn prepare_paste_text_for_pty(text: String) -> String {
    prepare_paste_text_for_pty_platform(text)
}

pub(crate) fn plugin_runtime_path(path: &std::path::Path) -> std::path::PathBuf {
    plugin_runtime_path_platform(path)
}

pub(crate) fn normalize_cwd_for_launch(path: &std::path::Path) -> std::path::PathBuf {
    normalize_cwd_for_launch_platform(path)
}

#[cfg(not(windows))]
fn normalize_cwd_for_launch_platform(path: &std::path::Path) -> std::path::PathBuf {
    path.to_path_buf()
}

#[cfg(not(windows))]
fn plugin_runtime_path_platform(path: &std::path::Path) -> std::path::PathBuf {
    path.to_path_buf()
}

#[cfg(not(windows))]
fn prepare_paste_text_for_pty_platform(text: String) -> String {
    text
}

#[cfg(not(windows))]
pub(crate) fn terminal_title_for_presentation(title: &str) -> &str {
    title
}

#[cfg(not(windows))]
fn apply_pane_runtime_marker_platform(_command: &mut portable_pty::CommandBuilder) {}

/// A subprocess that keeps this process' console: `ssh` and `scp` ask for passwords and host
/// keys there, and `herdr --remote` runs the interactive client in it. Subprocesses nobody
/// interacts with use [`crate::noninteractive_process::command`], which hides the console on
/// Windows.
pub(crate) fn child_command(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    reset_child_priority(&mut command);
    command
}

pub(crate) fn configure_background_command(command: &mut std::process::Command) {
    configure_background_command_platform(command);
    reset_child_priority(command);
}

#[cfg(not(windows))]
fn configure_background_command_platform(_command: &mut std::process::Command) {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PlatformCapabilities {
    pub(crate) live_handoff: bool,
    pub(crate) direct_terminal_attach: bool,
    pub(crate) preserve_legacy_doubled_escape_input: bool,
}

pub(crate) const fn capabilities() -> PlatformCapabilities {
    PlatformCapabilities {
        live_handoff: cfg!(unix),
        direct_terminal_attach: cfg!(unix),
        preserve_legacy_doubled_escape_input: cfg!(target_os = "macos"),
    }
}

/// The byte the host terminal sends for Backspace according to the tty's erase
/// setting (e.g. `^H` for MobaXterm and PuTTY-style terminals), when known.
pub(crate) fn terminal_erase_byte() -> Option<u8> {
    #[cfg(unix)]
    return unix_common::terminal_erase_byte();
    #[cfg(not(unix))]
    None
}

/// Error kind marker for a terminal that momentarily has no usable grid.
///
/// A window drag can sample a zero-sized grid before the terminal settles, so
/// this is distinct from a real terminal failure. Startup still rejects it; the
/// resize watcher treats it as a transient sample instead of a dead terminal.
#[derive(Debug)]
pub(crate) struct ZeroSizedGridError;

impl std::fmt::Display for ZeroSizedGridError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("terminal reported a zero-sized grid")
    }
}

impl std::error::Error for ZeroSizedGridError {}

pub(crate) fn zero_sized_terminal_grid_error() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, ZeroSizedGridError)
}

/// Whether an error only means the terminal has no usable size yet, so a
/// resizing terminal should keep its last known geometry instead of detaching.
pub(crate) fn is_transient_terminal_grid_error(err: &std::io::Error) -> bool {
    err.get_ref()
        .is_some_and(|inner| inner.is::<ZeroSizedGridError>())
}

pub(crate) fn terminal_grid_size() -> std::io::Result<(u16, u16)> {
    #[cfg(unix)]
    let (cols, rows) = unix_common::read_terminal_grid_size()?;
    #[cfg(windows)]
    let (cols, rows) = windows::read_terminal_grid_size()?;
    #[cfg(not(any(unix, windows)))]
    let (cols, rows) = fallback::read_terminal_grid_size()?;

    if cols == 0 || rows == 0 {
        return Err(zero_sized_terminal_grid_error());
    }
    Ok((cols, rows))
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn launch_server_daemon_command(command: &mut std::process::Command) -> std::io::Result<u32> {
    command.spawn().map(|child| child.id())
}

/// Starts the daemon through launchd, so quitting the terminal app that
/// started it does not take the server down (herdr#4920). Over SSH, or when
/// launchd cannot carry the command exactly, it spawns a detached child.
/// Returns the child's pid, or 0 when launchd started it.
#[cfg(target_os = "macos")]
pub fn launch_server_daemon_command(command: &mut std::process::Command) -> std::io::Result<u32> {
    match macos::spawn_launchd_job(command) {
        Ok(_label) => Ok(0),
        Err(err) => {
            tracing::info!(%err, "starting the server directly instead of through launchd");
            command.spawn().map(|child| child.id())
        }
    }
}

/// First step of a server process; see `launch_server_daemon_command`.
/// Returns a warning to log once logging is initialized.
#[cfg(target_os = "macos")]
pub(crate) fn leave_launcher_job() -> Option<String> {
    macos::leave_launchd_job()
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn leave_launcher_job() -> Option<String> {
    None
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn prepare_server_process(_handoff_import: bool) -> std::io::Result<bool> {
    Ok(false)
}

/// The pid of the process that serves the other end of a connected Unix
/// socket (`SO_PEERCRED` on Linux, `LOCAL_PEERPID` on macOS).
#[cfg(unix)]
pub(crate) fn unix_stream_peer_pid(stream: &std::os::unix::net::UnixStream) -> Option<u32> {
    use std::os::fd::AsRawFd;
    socket_peer_pid(stream.as_raw_fd())
}

/// Open `path` read-only and verify via its open descriptor that it is a regular
/// file. On Unix, opens with `O_NONBLOCK | O_CLOEXEC | O_NOCTTY` so a FIFO/named
/// pipe never blocks and a TTY device never becomes the controlling terminal
/// before `fstat` rejects it.
pub(crate) fn open_regular_file_readonly(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY)
            .open(path)?
    };
    #[cfg(not(unix))]
    let file = std::fs::OpenOptions::new().read(true).open(path)?;

    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    Ok(file)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn detach_server_daemon_command(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;

    #[cfg(target_os = "macos")]
    macos::configure_server_daemon_context(command);

    reset_child_priority(command);

    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn current_process_is_detached_server_daemon() -> bool {
    unsafe { libc::getsid(0) == libc::getpid() }
}

/// Raised by the SIGWINCH handler, consumed by the host resize watcher.
#[cfg(unix)]
static TERMINAL_RESIZE_SIGNALLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn record_terminal_resize_signal(_signal: libc::c_int) {
    TERMINAL_RESIZE_SIGNALLED.store(true, std::sync::atomic::Ordering::Release);
}

/// Records SIGWINCH events that size polling can miss.
#[cfg(unix)]
pub(crate) fn watch_terminal_resize_signal() {
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction =
        record_terminal_resize_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // Keep blocking stdin and socket reads from failing with EINTR.
    action.sa_flags = libc::SA_RESTART;
    unsafe {
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGWINCH, &action, std::ptr::null_mut());
    }
}

#[cfg(not(unix))]
pub(crate) fn watch_terminal_resize_signal() {}

/// Returns whether a terminal size change was signalled since the last call.
#[cfg(unix)]
pub(crate) fn take_terminal_resize_signal() -> bool {
    TERMINAL_RESIZE_SIGNALLED.swap(false, std::sync::atomic::Ordering::AcqRel)
}

/// Windows relies on size polling.
#[cfg(not(unix))]
pub(crate) fn take_terminal_resize_signal() -> bool {
    false
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardCommand {
    pub program: &'static str,
    pub args: &'static [&'static str],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardImage {
    pub bytes: Vec<u8>,
    pub extension: &'static str,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LimitedRead {
    Empty,
    Complete(Vec<u8>),
    Oversized,
}

pub(crate) fn read_limited_reader(
    mut reader: impl std::io::Read,
    max_bytes: usize,
) -> std::io::Result<LimitedRead> {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 8192];

    while bytes.len() < max_bytes {
        let remaining = max_bytes - bytes.len();
        let read_len = remaining.min(buffer.len());
        let bytes_read = match reader.read(&mut buffer[..read_len]) {
            Ok(bytes_read) => bytes_read,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if bytes_read == 0 {
            return if bytes.is_empty() {
                Ok(LimitedRead::Empty)
            } else {
                Ok(LimitedRead::Complete(bytes))
            };
        }
        bytes.extend_from_slice(&buffer[..bytes_read]);
    }

    let mut sentinel = [0_u8; 1];
    loop {
        return match reader.read(&mut sentinel) {
            Ok(0) if bytes.is_empty() => Ok(LimitedRead::Empty),
            Ok(0) => Ok(LimitedRead::Complete(bytes)),
            Ok(_) => Ok(LimitedRead::Oversized),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => Err(err),
        };
    }
}

/// Create a new user-private file without exposing a permissive mode between
/// creation and a later chmod. Unix applies 0600 atomically; Windows inherits
/// the private ACL of the account-owned config directory.
pub(crate) fn create_private_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}

/// One executable that can answer `tailscale ip -4` on this platform.
///
/// macOS has more than one legitimate installation layout, including an app-bundle
/// binary that needs `TAILSCALE_BE_CLI=1`. Keeping the candidates and their environment
/// here prevents pairing policy from growing target-specific branches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TailscaleCliCandidate {
    pub(crate) program: std::path::PathBuf,
    pub(crate) force_cli_mode: bool,
}

impl TailscaleCliCandidate {
    pub(crate) fn new(program: impl Into<std::path::PathBuf>) -> Self {
        Self {
            program: program.into(),
            force_cli_mode: false,
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn app_bundle(program: impl Into<std::path::PathBuf>) -> Self {
        Self {
            program: program.into(),
            force_cli_mode: true,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct RemoteSshConfigPaths {
    pub(crate) user_config: Option<std::path::PathBuf>,
    pub(crate) system_config: Option<std::path::PathBuf>,
    pub(crate) multiplexing: bool,
}

pub(crate) const REMOTE_BRIDGE_IDLE_TIMEOUT_SUPPORTED: bool =
    cfg!(any(target_os = "linux", target_os = "macos"));

#[cfg(unix)]
mod remote_bridge;
#[cfg(all(test, unix))]
mod remote_bridge_tests;
#[cfg(unix)]
mod unix_common;
/// Other Unix platforms keep their existing input admission policy.
/// Their _PC_MAX_CANON values need not describe the actual queue capacity.
#[cfg(all(unix, not(target_os = "macos")))]
#[derive(Clone, Default)]
pub(crate) struct PtyInputGuard;

#[cfg(all(unix, not(target_os = "macos")))]
impl PtyInputGuard {
    pub(crate) fn new(_master: &std::sync::Arc<std::fs::File>) -> Self {
        Self
    }

    pub(crate) fn validate(&self, _bytes: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
}
#[cfg(unix)]
pub(crate) mod unix_image_files;
#[cfg(unix)]
pub(crate) use unix_common::{
    begin_cli_output, current_process_descends_from, end_cli_output, forward_remote_bridge_stdio,
    ignore_server_hangup, local_stream_hung_up, local_stream_peer_description,
    spawn_server_signal_monitor, ChildPipe, RemoteBridgeWake,
};

mod client_state;
pub(crate) use client_state::{create_private_state_file, replace_file, sync_parent_directory};

#[cfg(not(unix))]
pub(crate) fn begin_cli_output() {}

#[cfg(not(unix))]
pub(crate) fn end_cli_output() {}

/// The pane fence is Linux-only; elsewhere `[fence] enabled` logs a warning and
/// panes start unfenced (docs/next/design/pane-fence.md, section 15).
#[cfg(not(target_os = "linux"))]
pub(crate) const FENCE_SUPPORTED: bool = false;

#[cfg(not(target_os = "linux"))]
pub(crate) const FENCE_HELPER_PROGRAM: &str = "";

#[cfg(not(target_os = "linux"))]
pub(crate) fn fence_exec(
    _plan: &crate::fence::FencePlan,
    _notice: &str,
    _program: &std::ffi::OsStr,
    _argv0: &std::ffi::OsStr,
    _args: &[std::ffi::OsString],
) -> std::io::Error {
    std::io::Error::other("the pane fence is Linux-only")
}

/// The process on the other end of a herdr socket, as the pane fence sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FencePeer {
    /// Not fenced: the owner's shell, an ssh session, a system service.
    Unfenced,
    /// Inside a fence; the mount namespace identifies the pane spawn it came from.
    // Only Linux classifies a peer as fenced; elsewhere the fence does not exist.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Fenced { mount_namespace: u64 },
    /// The process could not be inspected (already gone, or /proc unreadable).
    // Windows peers are always unfenced; only Unix peers can be uninspectable.
    #[cfg_attr(not(unix), allow(dead_code))]
    Unknown,
}

/// Elsewhere nothing is fenced, so every peer is unfenced. (Windows identifies
/// peers through named pipes and never asks.)
#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn fence_peer(_pid: u32) -> FencePeer {
    FencePeer::Unfenced
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn process_mount_namespace(_pid: u32) -> Option<u64> {
    None
}

/// No pane fence exists here, so no mount table to read.
#[cfg(not(target_os = "linux"))]
pub(crate) fn fenced_path_read_only(_pid: u32, _path: &std::path::Path) -> Option<bool> {
    None
}

/// Classify the peer of a connected local socket for the pane fence.
#[cfg(unix)]
pub(crate) fn local_stream_fence_peer(stream: &crate::ipc::LocalStream) -> FencePeer {
    use std::os::fd::{AsFd as _, AsRawFd as _};

    let crate::ipc::LocalStream::UdSocket(socket) = stream;
    match socket_peer_pid(socket.as_fd().as_raw_fd()) {
        Some(pid) => fence_peer(pid),
        None => FencePeer::Unknown,
    }
}

/// Named pipes cannot carry a fenced peer: the fence is Linux-only.
#[cfg(not(unix))]
pub(crate) fn local_stream_fence_peer(_stream: &crate::ipc::LocalStream) -> FencePeer {
    FencePeer::Unfenced
}

/// The pid of the process on the other end of a connected local API socket,
/// when the platform tells it.
#[cfg(unix)]
pub(crate) fn local_stream_peer_pid(stream: &crate::ipc::LocalStream) -> Option<u32> {
    use std::os::fd::{AsFd as _, AsRawFd as _};

    let crate::ipc::LocalStream::UdSocket(socket) = stream;
    socket_peer_pid(socket.as_fd().as_raw_fd())
}

#[cfg(not(unix))]
pub(crate) fn local_stream_peer_pid(_stream: &crate::ipc::LocalStream) -> Option<u32> {
    None
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub use windows::*;

#[cfg(not(windows))]
pub(crate) use process_cwd as pane_process_cwd;

/// The arguments a background server is started with.
#[cfg(not(windows))]
pub(crate) const SERVER_DAEMON_ARGS: &[&str] = &["server"];

/// Whether the processes of a pane can still be found once its shell has ended.
#[cfg(not(windows))]
pub const SESSION_OUTLIVES_SHELL: bool = true;

/// Whether [`Signal::Terminate`] asks a process to end. Where it does not, closing the
/// pane's terminal does.
#[cfg(not(windows))]
pub const TERMINATE_ASKS_TO_EXIT: bool = true;

/// Keeps process ids from being given to other processes. Only Windows can do that.
#[cfg(not(windows))]
#[derive(Debug)]
pub struct ProcessHold;

#[cfg(not(windows))]
pub fn hold_processes(_pids: &[u32]) -> ProcessHold {
    ProcessHold
}

#[cfg(not(windows))]
pub fn hold_session(child_pid: u32) -> (Vec<u32>, ProcessHold) {
    (session_processes(child_pid), ProcessHold)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod fallback;
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub use fallback::*;

/// Memory locking (`[server] lock_memory`, `HERDR_LOCK_MEMORY`) is a Linux server option.
#[cfg(not(target_os = "linux"))]
pub fn lock_server_memory(_configured: bool) {}

/// CPU priority raising (`[server] raise_priority`) is a Linux server option; macOS user
/// launchd agents cannot raise nice without root, and Windows ConPTY inherits priority class.
#[cfg(not(target_os = "linux"))]
pub fn raise_server_priority(_configured: bool) {}

#[cfg(not(target_os = "linux"))]
pub(crate) fn prepare_server_thread() {}

#[cfg(not(target_os = "linux"))]
pub(crate) fn reset_child_priority(_command: &mut std::process::Command) {}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn configure_pty_command(_command: &mut portable_pty::CommandBuilder) {}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn available_pane_shell_from_job(child_pid: u32, job: ForegroundJob) -> Option<String> {
    if job.process_group_id != child_pid
        || job.processes.iter().any(|process| process.pid != child_pid)
    {
        return None;
    }
    job.processes
        .into_iter()
        .find(|process| process.pid == child_pid)
        .map(|process| process.name)
        .filter(|name| is_pane_shell_process_name(name))
}

fn normalized_process_name(name: &str) -> String {
    name.rsplit(['/', '\\'])
        .next()
        .unwrap_or(name)
        .trim_start_matches('-')
        .trim_end_matches(".exe")
        .to_ascii_lowercase()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn is_powershell_process_name(name: &str) -> bool {
    matches!(
        normalized_process_name(name).as_str(),
        "pwsh" | "powershell"
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn interactive_unix_shell_command(
    argv: &[String],
    shell_name: &str,
    quote_posix_arg: fn(&str) -> String,
) -> Option<String> {
    if argv.is_empty() {
        return None;
    }
    let quote = if is_powershell_process_name(shell_name) {
        quote_powershell_arg
    } else {
        quote_posix_arg
    };
    Some(unix_shell_words(argv, shell_name, "", quote))
}

/// `argv` quoted for `shell_name`. A Codex chat also gets [`codex_own_process_flag`]:
/// it is part of the typed line only, never of the argv Herdr saves or returns.
/// `runner` is how the shell is told to skip aliases and functions, or empty.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn unix_shell_words(
    argv: &[String],
    shell_name: &str,
    runner: &str,
    quote: fn(&str) -> String,
) -> String {
    let flag_index = crate::agent_resume::codex_no_daemon_index(argv);
    let mut words = String::new();
    for (index, arg) in argv.iter().enumerate() {
        if index > 0 {
            words.push(' ');
        }
        words.push_str(&quote(arg));
        if flag_index == Some(index + 1) {
            if let Some(flag) = codex_own_process_flag(shell_name, runner, &words) {
                words.push(' ');
                words.push_str(&flag);
            }
        }
    }
    words
}

/// A command substitution that yields `--no-daemon` when `codex`, run as the
/// pane's own shell runs it, knows that flag, and nothing otherwise. Only that
/// shell knows which Codex its PATH, aliases and functions lead to. A Codex
/// without the flag refuses it with an error before it does anything.
/// `--version`, because fish answers `--help` after `command` itself.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn codex_own_process_flag(shell_name: &str, runner: &str, codex: &str) -> Option<String> {
    let (open, and) = match normalized_process_name(shell_name).as_str() {
        "bash" | "zsh" | "sh" | "dash" | "ksh" | "mksh" | "ash" => ("$(", " &&"),
        "fish" => ("(", "; and"),
        _ => return None,
    };
    let probe = crate::detect::CODEX_NO_DAEMON_PROBE_ARGS.join(" ");
    Some(format!(
        "{open}{runner}{codex} {probe} </dev/null >/dev/null 2>&1{and} echo --no-daemon)"
    ))
}

pub(crate) fn quote_powershell_arg(value: &str) -> String {
    if !value.is_empty()
        && !value.starts_with('-')
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'_' | b'-' | b'.' | b'/' | b':' | b'+' | b'=')
        })
    {
        return value.to_string();
    }
    format!("'{}'", value.replace('\'', "''"))
}

pub(crate) fn quote_windows_command_line_arg(value: &str) -> String {
    if !value.is_empty()
        && !value
            .chars()
            .any(|ch| matches!(ch, ' ' | '\t' | '\n' | '\x0b' | '"'))
    {
        return value.to_string();
    }

    let mut quoted = String::from("\"");
    let mut backslashes = 0;
    for ch in value.chars() {
        if ch == '\\' {
            backslashes += 1;
            continue;
        }
        if ch == '"' {
            quoted.push_str(&"\\".repeat(backslashes * 2 + 1));
        } else {
            quoted.push_str(&"\\".repeat(backslashes));
        }
        backslashes = 0;
        quoted.push(ch);
    }
    quoted.push_str(&"\\".repeat(backslashes * 2));
    quoted.push('"');
    quoted
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn managed_unix_resume_shell_command(
    argv: &[String],
    shell_name: &str,
    replace_shell: bool,
    quote_posix_arg: fn(&str) -> String,
) -> Option<String> {
    if is_powershell_process_name(shell_name) {
        return managed_unix_powershell_resume_shell_command(argv, replace_shell);
    }

    if argv.is_empty() {
        return None;
    }

    let shell = normalized_process_name(shell_name);
    let runner = match shell.as_str() {
        "bash" | "zsh" => r"\builtin command ",
        "fish" => "command ",
        _ => r"\command ",
    };
    let command = unix_shell_words(argv, shell_name, runner, quote_posix_arg);
    if shell == "fish" {
        // Fish resolves functions before builtins. Select its real `command`
        // and `exec` builtins so a function with either name cannot intercept
        // the managed launch.
        return if replace_shell {
            Some(format!(
                "builtin exec {command}; set -l __herdr_resume_status $status; builtin exit $__herdr_resume_status"
            ))
        } else {
            Some(format!("builtin command {command}"))
        };
    }

    let helper = match shell.as_str() {
        "bash" | "zsh" => {
            // Bash and zsh permit functions named `command` and `exec`. Their
            // `builtin` builtin selects the real builtins even in that profile.
            r"\builtin"
        }
        "sh" | "dash" | "ksh" | "mksh" | "ash" => {
            // POSIX shells such as dash reserve `command` and reject a function
            // by that name; the escape additionally suppresses alias expansion.
            r"\command"
        }
        _ => {
            // Nu, Elvish, Xonsh, csh, and tcsh do not share POSIX command/exec
            // syntax. Preserve their existing direct launch behavior instead
            // of injecting syntax from another shell language.
            return Some(command);
        }
    };

    if replace_shell {
        // The exec builtin performs its normal PATH search after the interactive
        // shell initialized PATH, without relying on a fixed `env` filesystem path.
        // An interactive shell stays alive when exec cannot resolve the program,
        // so explicitly exit with that status to make transfer rollback immediate.
        let exit = if helper == r"\builtin" {
            r#"\builtin exit "$__herdr_resume_status""#
        } else {
            r#"\command exit "$__herdr_resume_status""#
        };
        Some(format!(
            "{helper} exec {command}; __herdr_resume_status=$?; {exit}"
        ))
    } else {
        // POSIX `command` skips aliases and functions for the harness lookup while
        // preserving the PATH initialized by the pane's interactive shell.
        if helper == r"\builtin" {
            Some(format!("{helper} command {command}"))
        } else {
            Some(format!("{helper} {command}"))
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn managed_unix_powershell_resume_shell_command(
    argv: &[String],
    replace_shell: bool,
) -> Option<String> {
    let (program, args) = argv.split_first()?;
    let program = quote_powershell_arg(program);
    let mut launch = format!(
        "$herdrCommand=@(Microsoft.PowerShell.Core\\Get-Command -Name {program} -CommandType Application -ErrorAction Stop)[0].Source; & $herdrCommand"
    );
    for arg in args {
        launch.push(' ');
        launch.push_str(&quote_powershell_arg(arg));
    }
    let launch_error = format!(
        "[Console]::Error.WriteLine(('herdrup could not launch executable ' + {program} + ': ' + $_.Exception.Message))"
    );
    if replace_shell {
        Some(format!(
            "try {{ {launch}; $herdrExit=$LASTEXITCODE }} catch {{ {launch_error}; exit 127 }}; exit $herdrExit"
        ))
    } else {
        Some(format!("try {{ {launch} }} catch {{ {launch_error} }}"))
    }
}

pub(crate) fn is_pane_shell_process_name(name: &str) -> bool {
    let normalized = normalized_process_name(name);
    matches!(
        normalized.as_str(),
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "fish"
            | "ksh"
            | "mksh"
            | "csh"
            | "tcsh"
            | "elvish"
            | "xonsh"
            | "nu"
            | "pwsh"
            | "powershell"
            | "cmd"
    )
}

/// How a running process was started.
#[cfg(unix)]
pub(crate) struct ProcessStart {
    /// The file it runs.
    pub(crate) program: std::path::PathBuf,
    /// Its command line, program name first.
    pub(crate) argv: Vec<String>,
    /// Its `NAME=value` records, each ended by NUL; empty when unreadable.
    pub(crate) environ: Vec<u8>,
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub(crate) fn process_start(_pid: u32) -> Option<ProcessStart> {
    None
}

/// Whether process `pid` runs the version that is on disk, of `program` or of
/// the `script` that program was started with. `Some(false)` also when that is
/// not certain; `None` when the process is not seen.
#[cfg(unix)]
pub(crate) fn runs_unchanged_file(
    pid: u32,
    program: &std::path::Path,
    script: Option<&std::path::Path>,
) -> Option<bool> {
    match script {
        // No system says which script a program has read, only when it started.
        Some(script) => Some(unix_common::package_file_unchanged(
            script,
            process_start_time(pid)?,
        )),
        None => runs_unchanged_program(pid, program),
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn process_start_time(_pid: u32) -> Option<std::time::SystemTime> {
    None
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn runs_unchanged_program(_pid: u32, _program: &std::path::Path) -> Option<bool> {
    None
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn process_agent_hint(_pid: u32) -> Option<crate::detect::Agent> {
    None
}

/// The environment a process of this user was started with. `None` when it
/// cannot be read.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn process_environment(
    pid: u32,
) -> Option<Vec<(std::ffi::OsString, std::ffi::OsString)>> {
    use std::os::unix::ffi::OsStringExt as _;

    let os_string = |bytes: &[u8]| std::ffi::OsString::from_vec(bytes.to_vec());
    let environ = process_environ_block(pid)?;
    Some(
        environ
            .split(|&byte| byte == 0)
            .filter_map(|record| {
                let equals = record.iter().position(|&byte| byte == b'=')?;
                (equals > 0).then(|| {
                    (
                        os_string(&record[..equals]),
                        os_string(&record[equals + 1..]),
                    )
                })
            })
            .collect(),
    )
}

/// The environment processes in this server's panes start from. There is no
/// supported way here to read the environment of another process.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn process_environment(
    _pid: u32,
) -> Option<Vec<(std::ffi::OsString, std::ffi::OsString)>> {
    Some(std::env::vars_os().collect())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn parse_agent_env_hint(environ: &[u8]) -> Option<crate::detect::Agent> {
    for record in environ.split(|&byte| byte == 0) {
        let Some(value) = record.strip_prefix(b"HERDR_AGENT=") else {
            continue;
        };
        return crate::detect::parse_agent_label(std::str::from_utf8(value).ok()?);
    }
    None
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
#[derive(Debug)]
pub(crate) struct InputSourceRestore;

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub(crate) fn switch_to_ascii_input_source() -> Option<InputSourceRestore> {
    None
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub(crate) fn pump_input_source_runloop() {}

/// Switches the host keyboard input source while prefix mode is active.
///
/// `App` drives this through a trait so the prefix-mode transitions can be
/// tested with a fake, without touching the real macOS APIs or leaking a
/// platform-specific restore type into `App`.
pub(crate) trait PrefixInputSource {
    /// Switch to an ASCII-capable input source for prefix commands. No-op if
    /// the current source is already ASCII-capable, the platform is
    /// unsupported, or the switch fails. Calling it again before `restore`
    /// keeps the source saved by the first call.
    fn switch_to_ascii(&mut self);

    /// Restore whatever `switch_to_ascii` saved. No-op if nothing was switched.
    fn restore(&mut self);
}

/// Production [`PrefixInputSource`] backed by the per-platform API.
#[derive(Default)]
pub(crate) struct RealPrefixInputSource {
    restore: Option<InputSourceRestore>,
}

impl PrefixInputSource for RealPrefixInputSource {
    fn switch_to_ascii(&mut self) {
        if self.restore.is_none() {
            // Drain pending input-source-change notifications so the read below is fresh (see
            // `pump_input_source_runloop`); a no-op on non-macOS.
            pump_input_source_runloop();
            self.restore = switch_to_ascii_input_source();
        }
    }

    fn restore(&mut self) {
        let _ = self.restore.take();
    }
}

#[cfg(all(test, any(unix, windows)))]
#[test]
fn child_exit_classification_only_checkpoints_interruptions() {
    for code in [0, 1, 130, 255, 0xC0000005] {
        let reason = classify_child_exit(&portable_pty::ExitStatus::with_exit_code(code));
        assert_eq!(reason, ChildExitReason::Exited, "exit code {code:#x}");
        assert!(!reason.requires_session_checkpoint());
    }
    #[cfg(windows)]
    let status = portable_pty::ExitStatus::with_exit_code(0xC000013A);
    #[cfg(not(windows))]
    let status = portable_pty::ExitStatus::with_signal("Terminated: 15");
    assert_eq!(classify_child_exit(&status), ChildExitReason::Interrupted);
    assert!(classify_child_exit(&status).requires_session_checkpoint());
    #[cfg(unix)]
    assert!(ChildExitReason::Handoff.requires_session_checkpoint());
    assert!(!ChildExitReason::WaitFailed.requires_session_checkpoint());
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_process_starts_when_the_clock_says() {
        let before = std::time::SystemTime::now();
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let after = std::time::SystemTime::now();
        let started = process_start_time(child.id());
        child.kill().unwrap();
        child.wait().unwrap();
        let (started, tick) = (started.unwrap(), std::time::Duration::from_millis(50));
        assert!(started > before - tick && started < after + tick);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_program_replaced_while_it_runs_is_not_the_one_on_disk() {
        let dir = std::env::temp_dir().join(format!("herdr-running-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (program, next) = (dir.join("omp"), dir.join("next"));
        // Not `sleep`: some systems have one file for all small programs,
        // which refuses an unknown name.
        std::fs::copy("/bin/bash", &program).unwrap();
        std::fs::copy("/bin/bash", &next).unwrap();
        let mut child = std::process::Command::new(&program)
            .args(["-c", "read"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let same = runs_unchanged_file(pid, &program, None);
        std::fs::rename(&next, &program).unwrap();
        let replaced = runs_unchanged_file(pid, &program, None);
        // What is asked instead is the old file, which still runs.
        let old = process_start(pid).unwrap().program;
        let old = runs_unchanged_file(pid, &old, None);
        child.kill().unwrap();
        child.wait().unwrap();
        let gone = runs_unchanged_file(pid, &program, None);
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(
            (same, replaced, old, gone),
            (Some(true), Some(false), Some(true), None)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_pane_process_group_rejects_processes_outside_the_pane_session() {
        use std::os::unix::process::CommandExt;

        let mut detached = std::process::Command::new("sleep");
        detached.arg("30");
        // SAFETY: setsid is async-signal-safe and touches only the child.
        unsafe {
            detached.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let mut detached = detached.spawn().expect("spawn detached");
        let token = process_start_token(detached.id()).expect("start token");
        let mut gone = std::process::Command::new("true").spawn().expect("spawn");
        let gone_pid = gone.id();
        gone.wait().expect("reap");

        assert_eq!(
            live_pane_process_group(std::process::id(), detached.id(), token),
            None,
            "a live process in another terminal session"
        );
        assert_eq!(
            live_pane_process_group(gone_pid, detached.id(), token),
            None,
            "a pane shell that is gone"
        );
        let _ = detached.kill();
        let _ = detached.wait();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn live_pane_process_group_follows_the_agent_process_not_its_job() {
        use std::os::unix::process::CommandExt;

        let shell_pid = std::process::id();
        let mut wrapper = std::process::Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .expect("spawn wrapper");
        let job = wrapper.id();
        let mut agent = std::process::Command::new("sleep")
            .arg("30")
            .process_group(job as i32)
            .spawn()
            .expect("spawn agent");
        let agent_pid = agent.id();
        let token = process_start_token(agent_pid).expect("agent start token");
        let wrapper_token = process_start_token(job).expect("wrapper start token");

        assert_eq!(
            live_pane_process_group(shell_pid, agent_pid, token),
            Some(job)
        );
        assert_eq!(
            live_pane_process_group(shell_pid, agent_pid, token + 1),
            None,
            "a reused pid has a different start token"
        );
        unsafe {
            libc::kill(agent_pid as libc::pid_t, libc::SIGSTOP);
        }
        assert_eq!(
            live_pane_process_group(shell_pid, agent_pid, token),
            Some(job)
        );

        unsafe {
            libc::kill(agent_pid as libc::pid_t, libc::SIGKILL);
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while live_pane_process_group(shell_pid, agent_pid, token).is_some()
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            live_pane_process_group(shell_pid, agent_pid, token),
            None,
            "an unreaped agent must not count as alive while its wrapper lives"
        );
        assert_eq!(
            live_pane_process_group(shell_pid, job, wrapper_token),
            Some(job)
        );
        agent.wait().expect("reap agent");
        assert_eq!(live_pane_process_group(shell_pid, agent_pid, token), None);
        let _ = wrapper.kill();
        let _ = wrapper.wait();
    }

    #[test]
    fn terminal_resize_signal_is_recorded_once_per_delivery() {
        watch_terminal_resize_signal();
        assert!(!take_terminal_resize_signal());

        unsafe {
            libc::raise(libc::SIGWINCH);
        }

        assert!(take_terminal_resize_signal());
        assert!(!take_terminal_resize_signal());
    }

    #[test]
    fn pane_shell_process_names_reject_exec_replacement_programs() {
        for shell in ["bash", "-zsh", "/bin/fish", "pwsh", "powershell.exe"] {
            assert!(is_pane_shell_process_name(shell), "{shell}");
        }
        for program in ["vim", "nvim", "cargo", "test-runner", "opencode"] {
            assert!(!is_pane_shell_process_name(program), "{program}");
        }
    }

    #[test]
    fn detached_custom_command_preserves_unix_login_shell_flag() {
        let cmd = detached_custom_command_process("echo hello");
        assert_eq!(cmd.get_program(), std::ffi::OsStr::new("/bin/sh"));
        assert_eq!(
            cmd.get_args().collect::<Vec<_>>(),
            [
                std::ffi::OsStr::new("-lc"),
                std::ffi::OsStr::new("echo hello")
            ]
        );
    }

    #[test]
    fn pane_custom_command_builder_preserves_unix_shell_flag() {
        let expected: Vec<std::ffi::OsString> =
            vec!["/bin/sh".into(), "-c".into(), "echo hello".into()];
        assert_eq!(
            pane_custom_command_pty_builder("echo hello").get_argv(),
            &expected
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn parse_agent_env_hint_accepts_known_agents() {
        assert_eq!(
            parse_agent_env_hint(b"PATH=/bin\0HERDR_AGENT=claude\0TERM=xterm\0"),
            Some(crate::detect::Agent::Claude)
        );
        assert_eq!(
            parse_agent_env_hint(b"HERDR_AGENT=codex"),
            Some(crate::detect::Agent::Codex)
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn parse_agent_env_hint_ignores_missing_or_unknown_agents() {
        assert_eq!(parse_agent_env_hint(b"PATH=/bin\0TERM=xterm\0"), None);
        assert_eq!(parse_agent_env_hint(b"HERDR_AGENT=not-an-agent\0"), None);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn interactive_shell_command_quotes_for_posix_and_powershell() {
        let argv = vec![
            "pi".into(),
            String::new(),
            "two words".into(),
            "a'b".into(),
            "$HOME".into(),
            "semi;colon".into(),
            "@options".into(),
        ];
        assert_eq!(
            interactive_shell_command(&argv, "bash").as_deref(),
            Some("pi '' 'two words' 'a'\\''b' '$HOME' 'semi;colon' @options")
        );
        assert_eq!(
            interactive_shell_command(&argv, "pwsh").as_deref(),
            Some("pi '' 'two words' 'a''b' '$HOME' 'semi;colon' '@options'")
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn managed_resume_command_bypasses_aliases_and_replaces_transfer_shell() {
        let argv = vec![
            "claude".into(),
            "--resume".into(),
            "session with ' quote".into(),
        ];
        assert_eq!(
            managed_resume_shell_command(&argv, "bash", false).as_deref(),
            Some("\\builtin command claude --resume 'session with '\\'' quote'")
        );
        assert_eq!(
            managed_resume_shell_command(&argv, "bash", true).as_deref(),
            Some(
                "\\builtin exec claude --resume 'session with '\\'' quote'; __herdr_resume_status=$?; \\builtin exit \"$__herdr_resume_status\""
            )
        );
        assert_eq!(
            managed_resume_shell_command(&argv, "/bin/sh", true).as_deref(),
            Some(
                "\\command exec claude --resume 'session with '\\'' quote'; __herdr_resume_status=$?; \\command exit \"$__herdr_resume_status\""
            )
        );
        assert_eq!(
            managed_resume_shell_command(&argv, "/usr/bin/fish", false).as_deref(),
            Some("builtin command claude --resume 'session with '\\'' quote'")
        );
        assert_eq!(
            managed_resume_shell_command(&argv, "/usr/bin/fish", true).as_deref(),
            Some(
                "builtin exec claude --resume 'session with '\\'' quote'; set -l __herdr_resume_status $status; builtin exit $__herdr_resume_status"
            )
        );
        assert_eq!(
            managed_resume_shell_command(&argv, "/usr/bin/nu", true).as_deref(),
            Some("claude --resume 'session with '\\'' quote'")
        );
        let powershell = managed_resume_shell_command(&argv, "pwsh", true)
            .expect("PowerShell managed resume command");
        assert!(powershell.contains("Microsoft.PowerShell.Core\\Get-Command"));
        assert!(powershell.contains("-CommandType Application"));
        assert!(powershell.ends_with("; exit $herdrExit"));
        assert_eq!(managed_resume_shell_command(&[], "bash", true), None);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn managed_resume_uses_initialized_path_without_alias_or_function_lookup() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = std::env::temp_dir().join(format!(
            "herdr-managed-resume-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
        ));
        let bin = root.join("bin");
        let capture = root.join("capture");
        let hijack = root.join("hijack");
        std::fs::create_dir_all(&bin).expect("create fake executable directory");
        let executable = bin.join("codex");
        std::fs::write(
            &executable,
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$HERDR_MANAGED_RESUME_CAPTURE\"\n",
        )
        .expect("write fake executable");
        let mut permissions = executable
            .metadata()
            .expect("fake executable metadata")
            .permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&executable, permissions).expect("make fake executable runnable");

        let argv = vec!["codex".into(), "resume".into(), "session id".into()];
        let ordinary =
            managed_resume_shell_command(&argv, "bash", false).expect("managed resume command");
        let transfer =
            managed_resume_shell_command(&argv, "bash", true).expect("managed resume command");
        let script = format!(
            "codex() {{ printf function > \"$HERDR_MANAGED_RESUME_HIJACK\"; }}\n\
             alias codex='printf alias > \"$HERDR_MANAGED_RESUME_HIJACK\"'\n\
             command() {{ printf command-function > \"$HERDR_MANAGED_RESUME_HIJACK\"; }}\n\
             exec() {{ printf exec-function > \"$HERDR_MANAGED_RESUME_HIJACK\"; }}\n\
             PATH=\"$HERDR_MANAGED_RESUME_BIN:$PATH\"\n\
             export PATH\n\
             {ordinary}\n\
             {transfer}"
        );
        let status = std::process::Command::new("/bin/bash")
            .args(["--noprofile", "--norc", "-ic", &script])
            .env("HERDR_MANAGED_RESUME_BIN", &bin)
            .env("HERDR_MANAGED_RESUME_CAPTURE", &capture)
            .env("HERDR_MANAGED_RESUME_HIJACK", &hijack)
            .status()
            .expect("run alias-shadowed interactive shell");
        assert!(status.success(), "managed resume command should run");
        assert_eq!(
            std::fs::read_to_string(&capture).expect("read captured argv"),
            "--no-daemon\nresume\nsession id\n"
        );
        assert!(!hijack.exists(), "alias or function intercepted the resume");

        std::fs::remove_dir_all(root).ok();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn codex_gets_its_own_process_only_when_the_panes_codex_knows_the_flag() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = std::env::temp_dir().join(format!("herdr-codex-daemon-{}", std::process::id()));
        // A Codex that knows the flag takes it once; an older one refuses it.
        for (name, refuse_from) in [("new", 2), ("old", 1)] {
            let bin = root.join(name);
            std::fs::create_dir_all(&bin).expect("create fake executable directory");
            let executable = bin.join("codex");
            std::fs::write(
                &executable,
                format!(
                    "#!/bin/sh\nseen=0\nfor arg in \"$@\"; do [ \"$arg\" = --no-daemon ] && seen=$((seen + 1)); done\n\
                     [ \"$seen\" -ge {refuse_from} ] && exit 2\n\
                     printf '%s|' \"${{CODEX_HOME-}}\" \"$@\"\n"
                ),
            )
            .expect("write fake codex");
            std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755))
                .expect("make fake codex runnable");
        }

        let argv = |args: &[&str]| args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>();
        let resume = argv(&["codex", "resume", "a b"]);
        let account = argv(&["env", "-u", "X", "CODEX_HOME=/c d", "codex", "-m", "gpt"]);
        let given = argv(&["codex", "resume", "--no-daemon", "id"]);
        let with_flag = "codex() { command codex --no-daemon \"$@\"; }; ";
        for shell in ["bash", "sh"] {
            let typed = |argv: &[String]| interactive_shell_command(argv, shell).expect("command");
            let managed = |transfer| {
                managed_resume_shell_command(&resume, shell, transfer).expect("managed command")
            };
            for (name, command, expected) in [
                ("new", typed(&resume), "|--no-daemon|resume|a b|"),
                ("old", typed(&resume), "|resume|a b|"),
                ("new", typed(&account), "/c d|--no-daemon|-m|gpt|"),
                ("old", typed(&account), "/c d|-m|gpt|"),
                ("new", typed(&given), "|resume|--no-daemon|id|"),
                // The user's own function already adds it: not a second time.
                (
                    "new",
                    format!("{with_flag}{}", typed(&resume)),
                    "|--no-daemon|resume|a b|",
                ),
                ("new", managed(false), "|--no-daemon|resume|a b|"),
                ("old", managed(false), "|resume|a b|"),
                ("new", managed(true), "|--no-daemon|resume|a b|"),
                ("old", managed(true), "|resume|a b|"),
            ] {
                let path = std::env::var("PATH").unwrap_or_default();
                let output = std::process::Command::new(shell)
                    .args(["-c", &command])
                    .env("PATH", format!("{}:{path}", root.join(name).display()))
                    .env_remove("CODEX_HOME")
                    .output()
                    .expect("run typed command");
                assert_eq!(
                    String::from_utf8_lossy(&output.stdout),
                    expected,
                    "{shell}, {name} codex: {command}"
                );
            }
        }
        // Shells whose command substitution Herdr does not write start as before.
        assert_eq!(
            interactive_shell_command(&resume, "nu").as_deref(),
            Some("codex resume 'a b'")
        );

        std::fs::remove_dir_all(root).ok();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn missing_transfer_executable_exits_before_the_deadline_path() {
        let argv = vec!["herdr-definitely-missing-resume-binary".into()];
        let command = managed_resume_shell_command(&argv, "bash", true)
            .expect("managed transfer resume command");
        let survived = std::env::temp_dir().join(format!(
            "herdr-managed-resume-survived-{}",
            std::process::id()
        ));
        std::fs::remove_file(&survived).ok();
        let script = format!(r#"{command}; printf survived > "$HERDR_MANAGED_RESUME_SURVIVED""#);
        let status = std::process::Command::new("/bin/bash")
            .args(["--noprofile", "--norc", "-ic", &script])
            .env("HERDR_MANAGED_RESUME_SURVIVED", &survived)
            .status()
            .expect("run missing managed transfer executable");

        assert_eq!(status.code(), Some(127));
        assert!(
            !survived.exists(),
            "the interactive shell continued after the failed transfer exec"
        );
    }

    #[test]
    fn read_limited_reader_returns_complete_data_under_limit() {
        let input = std::io::Cursor::new(b"image".to_vec());
        assert_eq!(
            read_limited_reader(input, 16).expect("limited read"),
            LimitedRead::Complete(b"image".to_vec())
        );
    }

    #[test]
    fn read_limited_reader_returns_empty_for_empty_input() {
        let input = std::io::Cursor::new(Vec::<u8>::new());
        assert_eq!(
            read_limited_reader(input, 16).expect("limited read"),
            LimitedRead::Empty
        );
    }

    #[test]
    fn read_limited_reader_accepts_data_exactly_at_limit() {
        let input = std::io::Cursor::new(b"four".to_vec());
        assert_eq!(
            read_limited_reader(input, 4).expect("limited read"),
            LimitedRead::Complete(b"four".to_vec())
        );
    }

    #[test]
    fn read_limited_reader_rejects_data_over_limit() {
        let input = std::io::Cursor::new(b"oversized".to_vec());
        assert_eq!(
            read_limited_reader(input, 4).expect("limited read"),
            LimitedRead::Oversized
        );
    }

    #[test]
    fn read_limited_reader_retries_interrupted_reads() {
        struct InterruptedOnce {
            interrupted: bool,
            inner: std::io::Cursor<Vec<u8>>,
        }

        impl std::io::Read for InterruptedOnce {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                self.inner.read(buffer)
            }
        }

        let input = InterruptedOnce {
            interrupted: false,
            inner: std::io::Cursor::new(b"image".to_vec()),
        };
        assert_eq!(
            read_limited_reader(input, 16).expect("limited read"),
            LimitedRead::Complete(b"image".to_vec())
        );
    }

    #[test]
    fn site_listeners_walk_process_tree_rejects_pid_reuse_and_missing_time() {
        use std::collections::HashMap;
        // Normal chain: root(10, t=100) -> mid(20, t=200) -> child(30, t=300)
        let parents: HashMap<u32, u32> = [(30, 20), (20, 10), (10, 1)].into_iter().collect();
        let times: HashMap<u32, u64> = [(10, 100), (20, 200), (30, 300)].into_iter().collect();
        assert!(walk_process_tree_checked(30, 10, 999, 64, |p| {
            Some((parents.get(&p).copied()?, times.get(&p).copied()?))
        }));

        // PID reuse: unrelated listener(30, t=150) has stale ppid=10,
        // while new pane shell reused PID 10 at t=500 (> 150).
        let reused_parents: HashMap<u32, u32> = [(30, 10), (10, 1)].into_iter().collect();
        let reused_times: HashMap<u32, u64> = [(10, 500), (30, 150)].into_iter().collect();
        assert!(
            !walk_process_tree_checked(30, 10, 999, 64, |p| {
                Some((
                    reused_parents.get(&p).copied()?,
                    reused_times.get(&p).copied()?,
                ))
            }),
            "reused parent PID started after child must be rejected"
        );

        // Intermediate hop PID reuse: child(30, t=300) -> mid(20, t=400) -> root(10, t=100)
        let mid_reused_times: HashMap<u32, u64> =
            [(10, 100), (20, 400), (30, 300)].into_iter().collect();
        assert!(!walk_process_tree_checked(30, 10, 999, 64, |p| {
            Some((
                parents.get(&p).copied()?,
                mid_reused_times.get(&p).copied()?,
            ))
        }));

        // Missing creation time must fail closed.
        let missing_times: HashMap<u32, u64> = [(30, 300)].into_iter().collect();
        assert!(!walk_process_tree_checked(30, 10, 999, 64, |p| {
            Some((parents.get(&p).copied()?, missing_times.get(&p).copied()?))
        }));
    }
}

#[cfg(not(unix))]
pub(crate) fn shared_ssh_control_path(
    _namespace: &std::path::Path,
    _target: &str,
) -> std::io::Result<std::path::PathBuf> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "interactive SSH recovery requires Unix OpenSSH multiplexing",
    ))
}
