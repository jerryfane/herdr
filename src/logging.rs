use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tracing_subscriber::fmt::writer::MakeWriter;
use tracing_subscriber::EnvFilter;

const DEFAULT_MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
const DEFAULT_RETAINED_LOG_FILES: usize = 0;
/// How long the log drops lines after an error before it opens its file again, so a
/// full disk costs one attempt per delay instead of one per line.
const LOG_RETRY_DELAY: Duration = Duration::from_secs(30);
/// Written before the first line after an error. It starts with a newline because the
/// error can have cut off the last line.
const LOG_GAP_MARKER: &[u8] = b"\nlog resumed after a write error, lines are missing\n";

pub(crate) fn init_file_logging(file_name: &str) {
    let Ok(make_writer) = RotatingFileMakeWriter::new(
        crate::session::data_dir(),
        file_name,
        DEFAULT_MAX_LOG_BYTES,
        DEFAULT_RETAINED_LOG_FILES,
    ) else {
        return;
    };

    let filter =
        EnvFilter::try_from_env("HERDR_LOG").unwrap_or_else(|_| EnvFilter::new("herdr=info"));

    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(make_writer)
        .with_ansi(false)
        .with_target(true)
        .try_init();
}

pub(crate) fn help_log_paths_summary() -> String {
    let dir = crate::session::data_dir();
    format!(
        "{} (plus herdr-client.log, herdr-server.log)",
        dir.join("herdr.log").display()
    )
}

pub(crate) fn startup(role: &'static str) {
    tracing::info!(
        event = "app.startup",
        subsystem = role,
        outcome = "started",
        pid = std::process::id(),
        "herdr starting"
    );
}

pub(crate) fn shutdown(role: &'static str) {
    tracing::info!(
        event = "app.shutdown",
        subsystem = role,
        outcome = "completed",
        pid = std::process::id(),
        "herdr exiting"
    );
}

pub(crate) fn api_request_started(request_id: &str, method: &'static str, changes_ui: bool) {
    let event = "api.request.start";
    let subsystem = "api";
    let outcome = "started";
    let message = "api request received";
    if changes_ui && !is_routine_api_method(method) {
        tracing::info!(
            event,
            subsystem,
            outcome,
            request_id,
            method,
            changes_ui,
            "{message}"
        );
    } else {
        tracing::debug!(
            event,
            subsystem,
            outcome,
            request_id,
            method,
            changes_ui,
            "{message}"
        );
    }
}

pub(crate) fn api_request_completed(
    request_id: &str,
    method: &'static str,
    outcome: &'static str,
    changes_ui: bool,
) {
    api_request_completed_with_code(request_id, method, outcome, None, changes_ui);
}

pub(crate) fn api_request_completed_with_code(
    request_id: &str,
    method: &'static str,
    outcome: &'static str,
    error_code: Option<&str>,
    changes_ui: bool,
) {
    let event = "api.request.complete";
    let subsystem = "api";
    let message = "api request completed";
    let expected_quiet_error = !changes_ui
        && error_code.is_some_and(|code| matches!(code, "topics_disabled" | "topics_unsupported"));
    let log_info = (outcome != "ok" && !expected_quiet_error)
        || (changes_ui && !is_routine_api_method(method));
    match (log_info, error_code) {
        (true, Some(code)) => {
            tracing::info!(
                event,
                subsystem,
                outcome,
                code,
                request_id,
                method,
                "{message}"
            );
        }
        (true, None) => {
            tracing::info!(event, subsystem, outcome, request_id, method, "{message}");
        }
        (false, Some(code)) => {
            tracing::debug!(
                event,
                subsystem,
                outcome,
                code,
                request_id,
                method,
                "{message}"
            );
        }
        (false, None) => {
            tracing::debug!(event, subsystem, outcome, request_id, method, "{message}");
        }
    }
}

fn is_routine_api_method(method: &str) -> bool {
    matches!(
        method,
        "pane.get"
            | "pane.turns"
            | "pane.read"
            | "pane.list"
            | "workspace.list"
            | "tab.list"
            | "pane.report_agent"
            | "pane.report_agent_session"
            | "pane.report_metadata"
    )
}

pub(crate) fn api_request_failed(request_id: &str, method: &'static str, err: &str) {
    tracing::warn!(
        event = "api.request.fail",
        subsystem = "api",
        outcome = "error",
        request_id,
        method,
        err,
        "api request failed"
    );
}

/// Why `agent.answer_form` stopped before Submit with `ask_form_moved`: the
/// check that failed (`form::Moved`, which names no value or typed text),
/// and for a form refused at its start where the focus was (which row,
/// never its text).
pub(crate) fn ask_form_moved(request_id: &str, target: &str, reason: &str, focus: Option<&str>) {
    tracing::info!(
        event = "agent.answer_form.moved",
        subsystem = "api",
        outcome = "ask_form_moved",
        request_id,
        target,
        reason,
        focus,
        "agent.answer_form stopped: the form is not as expected"
    );
}

pub(crate) fn api_wait_started(request_id: &str, pane_id: &str, timeout_ms: Option<u64>) {
    tracing::info!(
        event = "api.wait.start",
        subsystem = "api",
        outcome = "started",
        request_id,
        pane_id,
        timeout_ms,
        "api output wait started"
    );
}

pub(crate) fn api_wait_completed(request_id: &str, pane_id: &str, outcome: &'static str) {
    tracing::info!(
        event = "api.wait.complete",
        subsystem = "api",
        outcome,
        request_id,
        pane_id,
        "api output wait finished"
    );
}

pub(crate) fn api_wait_timed_out(request_id: &str, pane_id: &str) {
    tracing::warn!(
        event = "api.wait.timeout",
        subsystem = "api",
        outcome = "timeout",
        request_id,
        pane_id,
        "api output wait timed out"
    );
}

pub(crate) fn pane_spawn_started(
    pane_id: u32,
    rows: u16,
    cols: u16,
    scrollback_limit_bytes: usize,
) {
    tracing::info!(
        event = "pane.spawn.start",
        subsystem = "pane",
        outcome = "started",
        pane_id,
        rows,
        cols,
        scrollback_limit_bytes,
        "spawning pane terminal"
    );
}

pub(crate) fn pane_spawned(pane_id: u32, pid: u32) {
    tracing::info!(
        event = "pane.spawned",
        subsystem = "pane",
        outcome = "ok",
        pane_id,
        pid,
        "pane child spawned"
    );
}

pub(crate) fn pane_exited(pane_id: u32, status: &str) {
    tracing::info!(
        event = "pane.exit",
        subsystem = "pane",
        outcome = "completed",
        pane_id,
        status,
        "pane child exited"
    );
}

pub(crate) fn pane_exit_failed(pane_id: u32, err: &str) {
    tracing::error!(
        event = "pane.exit",
        subsystem = "pane",
        outcome = "error",
        pane_id,
        err,
        "pane child wait failed"
    );
}

pub(crate) fn workspace_created(workspace_id: &str, root_pane_id: u32) {
    tracing::info!(
        event = "workspace.create",
        subsystem = "workspace",
        outcome = "ok",
        workspace_id,
        pane_id = root_pane_id,
        "workspace created"
    );
}

pub(crate) fn workspace_focused(workspace_id: &str) {
    tracing::info!(
        event = "workspace.focus",
        subsystem = "workspace",
        outcome = "ok",
        workspace_id,
        "workspace focused"
    );
}

pub(crate) fn workspace_closed(workspace_id: &str) {
    tracing::info!(
        event = "workspace.close",
        subsystem = "workspace",
        outcome = "ok",
        workspace_id,
        "workspace closed"
    );
}

pub(crate) fn workspace_renamed(workspace_id: &str) {
    tracing::info!(
        event = "workspace.rename",
        subsystem = "workspace",
        outcome = "ok",
        workspace_id,
        "workspace renamed"
    );
}

pub(crate) fn tab_focused(workspace_id: &str, tab_id: &str) {
    tracing::info!(
        event = "tab.focus",
        subsystem = "tab",
        outcome = "ok",
        workspace_id,
        tab_id,
        "tab focused"
    );
}

#[cfg(test)]
pub(crate) fn tab_closed(workspace_id: &str, tab_id: &str) {
    tracing::info!(
        event = "tab.close",
        subsystem = "tab",
        outcome = "ok",
        workspace_id,
        tab_id,
        "tab closed"
    );
}

pub(crate) fn tab_renamed(workspace_id: &str, tab_id: &str) {
    tracing::info!(
        event = "tab.rename",
        subsystem = "tab",
        outcome = "ok",
        workspace_id,
        tab_id,
        "tab renamed"
    );
}

pub(crate) fn session_saved(path: &Path, workspaces: usize) {
    tracing::info!(
        event = "persist.save",
        subsystem = "persist",
        outcome = "ok",
        path = %path.display(),
        workspaces,
        "session saved"
    );
}

pub(crate) fn session_save_failed(path: &Path, err: &str) {
    tracing::error!(
        event = "persist.save",
        subsystem = "persist",
        outcome = "error",
        path = %path.display(),
        err,
        "failed to save session"
    );
}

pub(crate) fn session_cleared(path: &Path) {
    tracing::info!(
        event = "persist.clear",
        subsystem = "persist",
        outcome = "ok",
        path = %path.display(),
        "session cleared"
    );
}

pub(crate) fn session_clear_failed(path: &Path, err: &str) {
    tracing::error!(
        event = "persist.clear",
        subsystem = "persist",
        outcome = "error",
        path = %path.display(),
        err,
        "failed to clear session"
    );
}

pub(crate) fn session_restored(workspaces: usize, outcome: &'static str) {
    tracing::info!(
        event = "persist.restore",
        subsystem = "persist",
        outcome,
        workspaces,
        "session restore evaluated"
    );
}

/// Report, per pane, which account a resumed agent actually launched under.
///
/// Exists because the routing failure that cost this fleet ~2 hours of apparent history
/// was completely silent: the API answered `ok`, the pane count was right, and the only
/// evidence of the wrong account was in each child process's `/proc/<pid>/environ`. Proving
/// a restore was correct meant reading that by hand, which nobody will do routinely.
///
/// Records the account ID and the config-home PATH only — never a credential value.
/// `config_dir` is `None` for an account that deliberately applies no override (a primary
/// account on the harness default config-home, issue #94), which is not the same as no
/// account: `account` carries that distinction.
pub(crate) fn agent_account_routing(
    pane: u32,
    terminal: &str,
    account: Option<&str>,
    config_dir: Option<&str>,
    cleared_conflicting_auth: bool,
) {
    tracing::info!(
        event = "agent.account_routing",
        subsystem = "agents",
        outcome = "resumed",
        pane,
        terminal,
        account = account.unwrap_or("<none>"),
        config_dir = config_dir.unwrap_or("<harness-default>"),
        cleared_conflicting_auth,
        "resumed agent account routing"
    );
}

pub(crate) fn update_check_started() {
    tracing::info!(
        event = "update.check.start",
        subsystem = "update",
        outcome = "started",
        "checking for updates"
    );
}

pub(crate) fn update_check_failed(err: &str) {
    tracing::warn!(
        event = "update.check.complete",
        subsystem = "update",
        outcome = "error",
        err,
        "update check failed"
    );
}

pub(crate) fn update_available(version: &str) {
    tracing::info!(
        event = "update.available",
        subsystem = "update",
        outcome = "ok",
        version,
        "update available"
    );
}

pub(crate) fn integration_action(
    action: &'static str,
    target: &'static str,
    outcome: &'static str,
) {
    tracing::info!(
        event = "integration.action",
        subsystem = "integration",
        outcome,
        action,
        target,
        "integration action finished"
    );
}

struct RotatingFileMakeWriter {
    state: Arc<Mutex<RotatingFileState>>,
}

impl RotatingFileMakeWriter {
    fn new(
        dir: PathBuf,
        file_name: &str,
        max_bytes: u64,
        retained_files: usize,
    ) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        let path = dir.join(file_name);
        let mut state = RotatingFileState {
            path,
            max_bytes,
            retained_files,
            file: None,
            current_size: 0,
            retry_at: None,
        };
        state.open_current_file()?;
        Ok(Self {
            state: Arc::new(Mutex::new(state)),
        })
    }
}

impl<'a> MakeWriter<'a> for RotatingFileMakeWriter {
    type Writer = RotatingFileGuard;

    fn make_writer(&'a self) -> Self::Writer {
        RotatingFileGuard {
            state: Arc::clone(&self.state),
        }
    }
}

struct RotatingFileGuard {
    state: Arc<Mutex<RotatingFileState>>,
}

impl Write for RotatingFileGuard {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Ok(mut state) = self.state.lock() else {
            return Ok(buf.len());
        };
        if state.retry_at.is_some_and(|at| Instant::now() < at) {
            return Ok(buf.len());
        }
        let ready = state
            .rotate_if_needed(buf.len() as u64)
            .and_then(|()| state.mark_gap());
        if ready.is_err() {
            state.pause_after_error();
            return Ok(buf.len());
        }
        if let Some(file) = state.file.as_mut() {
            match file.write(buf) {
                Ok(written) => {
                    state.current_size = state.current_size.saturating_add(written as u64);
                    Ok(written)
                }
                Err(_) => {
                    state.pause_after_error();
                    Ok(buf.len())
                }
            }
        } else {
            Ok(buf.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let Ok(mut state) = self.state.lock() else {
            return Ok(());
        };
        match state.file.as_mut() {
            Some(file) => match file.flush() {
                Ok(()) => Ok(()),
                Err(_) => {
                    state.pause_after_error();
                    Ok(())
                }
            },
            None => Ok(()),
        }
    }
}

struct RotatingFileState {
    path: PathBuf,
    max_bytes: u64,
    retained_files: usize,
    file: Option<File>,
    current_size: u64,
    /// Set by an error: lines before this moment are dropped.
    retry_at: Option<Instant>,
}

impl RotatingFileState {
    fn pause_after_error(&mut self) {
        self.file = None;
        self.retry_at = Some(Instant::now() + LOG_RETRY_DELAY);
    }

    fn mark_gap(&mut self) -> io::Result<()> {
        if self.retry_at.is_none() {
            return Ok(());
        }
        if let Some(file) = self.file.as_mut() {
            file.write_all(LOG_GAP_MARKER)?;
            self.current_size += LOG_GAP_MARKER.len() as u64;
        }
        self.retry_at = None;
        Ok(())
    }

    fn rotate_if_needed(&mut self, incoming_len: u64) -> io::Result<()> {
        if self.file.is_none() {
            self.open_current_file()?;
        }
        if self.max_bytes == 0 || self.current_size.saturating_add(incoming_len) <= self.max_bytes {
            return Ok(());
        }
        self.rotate_files()?;
        self.open_current_file()
    }

    fn open_current_file(&mut self) -> io::Result<()> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        self.current_size = file.metadata().map(|meta| meta.len()).unwrap_or(0);
        self.file = Some(file);
        Ok(())
    }

    fn rotate_files(&mut self) -> io::Result<()> {
        self.file.take();
        if self.retained_files == 0 {
            match fs::remove_file(&self.path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
            self.current_size = 0;
            return Ok(());
        }

        let oldest = rotated_log_path(&self.path, self.retained_files);
        match fs::remove_file(&oldest) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        for index in (1..=self.retained_files).rev() {
            let source = if index == 1 {
                self.path.clone()
            } else {
                rotated_log_path(&self.path, index - 1)
            };
            let target = rotated_log_path(&self.path, index);
            if !source.exists() {
                continue;
            }
            fs::rename(source, target)?;
        }

        self.current_size = 0;
        Ok(())
    }
}

fn rotated_log_path(path: &Path, index: usize) -> PathBuf {
    let suffix = format!(".{}", index);
    let file_name = path
        .file_name()
        .map(|name| {
            let mut name = name.to_os_string();
            name.push(&suffix);
            name
        })
        .unwrap_or_else(|| suffix.clone().into());
    path.with_file_name(file_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_log_path(name: &str) -> PathBuf {
        let unique = format!(
            "herdr-logging-tests-{}-{}-{}",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        std::env::temp_dir().join(unique).join("herdr.log")
    }

    #[test]
    fn rotated_log_path_appends_numeric_suffix() {
        let path = PathBuf::from("/tmp/herdr.log");
        assert_eq!(
            rotated_log_path(&path, 2),
            PathBuf::from("/tmp/herdr.log.2")
        );
    }

    #[test]
    fn rotate_files_shifts_existing_generations() {
        let path = temp_log_path("rotate");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "current").unwrap();
        fs::write(rotated_log_path(&path, 1), "older").unwrap();

        let mut state = RotatingFileState {
            path: path.clone(),
            max_bytes: 128,
            retained_files: 2,
            file: None,
            current_size: 0,
            retry_at: None,
        };
        state.rotate_files().unwrap();

        assert_eq!(
            fs::read_to_string(rotated_log_path(&path, 1)).unwrap(),
            "current"
        );
        assert_eq!(
            fs::read_to_string(rotated_log_path(&path, 2)).unwrap(),
            "older"
        );
        assert!(!path.exists());

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn write_replaces_log_without_retained_files_when_size_limit_is_reached() {
        let path = temp_log_path("replace");
        let dir = path.parent().unwrap().to_path_buf();
        fs::create_dir_all(&dir).unwrap();

        let writer = RotatingFileMakeWriter::new(dir.clone(), "herdr.log", 8, 0).unwrap();
        {
            let mut guard = writer.make_writer();
            guard.write_all(b"12345678").unwrap();
            guard.write_all(b"abc").unwrap();
            guard.flush().unwrap();
        }

        assert_eq!(fs::read_to_string(&path).unwrap(), "abc");
        assert!(!rotated_log_path(&path, 1).exists());

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(target_os = "linux")]
    fn let_the_retry_delay_pass(writer: &RotatingFileMakeWriter) {
        writer.state.lock().unwrap().retry_at = Some(Instant::now());
    }

    /// 2026-11-30: a disk that was full for a while ended the server log until the
    /// server was replaced a day later. `/dev/full` fails writes like a full disk.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_log_continues_after_a_full_disk() {
        let path = temp_log_path("full-disk");
        let dir = path.parent().unwrap().to_path_buf();
        let writer = RotatingFileMakeWriter::new(dir.clone(), "herdr.log", 1024, 0).unwrap();
        let full = OpenOptions::new().write(true).open("/dev/full").unwrap();
        writer.state.lock().unwrap().file = Some(full);

        let mut guard = writer.make_writer();
        guard.write_all(b"lost\n").unwrap();
        guard.write_all(b"too soon\n").unwrap();
        let_the_retry_delay_pass(&writer);
        guard.write_all(b"back\n").unwrap();

        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "\nlog resumed after a write error, lines are missing\nback\n"
        );

        let _ = fs::remove_dir_all(dir);
    }

    /// A pipe that nobody empties takes a part of a long line and then fails, like a
    /// disk that fills up in the middle of a line.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_line_cut_off_by_a_full_disk_does_not_swallow_the_next_one() {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;

        let (mut log, _) = io::pipe().unwrap();
        let fd = log.as_raw_fd().to_string();
        let writer =
            RotatingFileMakeWriter::new(PathBuf::from("/proc/self/fd"), &fd, 0, 0).unwrap();
        let filling = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(format!("/proc/self/fd/{fd}"))
            .unwrap();
        writer.state.lock().unwrap().file = Some(filling);

        let line = format!("cut {}\n", "x".repeat(4 * 1024 * 1024));
        let mut guard = writer.make_writer();
        guard.write_all(line.as_bytes()).unwrap();
        let mut written = String::new();
        log.read_to_string(&mut written).unwrap();
        assert!(written.starts_with("cut x") && written.len() < line.len());

        let_the_retry_delay_pass(&writer);
        guard.write_all(b"back\n").unwrap();
        guard.write_all(b"next\n").unwrap();
        writer.state.lock().unwrap().file = None;
        log.read_to_string(&mut written).unwrap();

        let after_the_cut: Vec<_> = written.lines().skip(1).collect();
        assert_eq!(
            after_the_cut,
            [
                "log resumed after a write error, lines are missing",
                "back",
                "next"
            ]
        );
    }

    #[test]
    fn api_request_completed_with_code_logs_error_codes_and_downgrades_expected_topics_codes() {
        #[derive(Clone, Default)]
        struct Capture(Arc<Mutex<Vec<u8>>>);
        struct Guard(Arc<Mutex<Vec<u8>>>);
        impl Write for Guard {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl<'a> MakeWriter<'a> for Capture {
            type Writer = Guard;
            fn make_writer(&'a self) -> Self::Writer {
                Guard(Arc::clone(&self.0))
            }
        }

        let capture_info = Capture::default();
        let info_sub = tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::new("herdr=info"))
            .with_writer(capture_info.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(info_sub, || {
            api_request_completed_with_code(
                "r-unreach",
                "agent.topics.list",
                "error",
                Some("topics_unreachable"),
                false,
            );
            api_request_completed_with_code(
                "r-disabled",
                "agent.topics.list",
                "error",
                Some("topics_disabled"),
                false,
            );
            api_request_completed_with_code(
                "r-unsup",
                "agent.topics.list",
                "error",
                Some("topics_unsupported"),
                false,
            );
        });
        let info_out = String::from_utf8(capture_info.0.lock().unwrap().clone()).unwrap();
        assert!(
            info_out.contains("code=\"topics_unreachable\"")
                && info_out.contains("request_id=\"r-unreach\""),
            "unexpected errors should log code at info: {info_out}"
        );
        assert!(
            !info_out.contains("r-disabled") && !info_out.contains("r-unsup"),
            "expected topics_disabled / topics_unsupported must not spam info logs: {info_out}"
        );

        let capture_debug = Capture::default();
        let debug_sub = tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::new("herdr=debug"))
            .with_writer(capture_debug.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(debug_sub, || {
            api_request_completed_with_code(
                "r-disabled",
                "agent.topics.list",
                "error",
                Some("topics_disabled"),
                false,
            );
        });
        let debug_out = String::from_utf8(capture_debug.0.lock().unwrap().clone()).unwrap();
        assert!(
            debug_out.contains("code=\"topics_disabled\"")
                && debug_out.contains("request_id=\"r-disabled\""),
            "expected topics_disabled should still log code at debug: {debug_out}"
        );
    }
}
