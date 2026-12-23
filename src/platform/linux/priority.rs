//! Linux server CPU priority raising (`[server] raise_priority`) and child niceness reset.
//!
//! Niceness is per-thread on Linux, so [`raise_server_priority`] runs while the server
//! process is still single-threaded (before the Tokio runtime or worker threads start) so
//! every server thread inherits nice `-10`.
//!
//! Every child process spawned by the server (PTY panes, background helpers, detached
//! commands, status commands, plugins, and live-handoff successors) starts at the original
//! niceness, so panes and helpers do not inherit the server's elevated priority.
//!
//! A `pre_exec` hook could do that alone, but it makes the standard library `fork` instead of
//! `posix_spawn`. A fork copies the page tables of the whole server while every allocation of
//! every thread waits, and each page written afterwards faults: a few helpers per second held
//! the main loop up for whole seconds on a busy host. So the threads that start helpers carry
//! `SCHED_RESET_ON_FORK`, with which the kernel starts their children at nice 0. Their new
//! threads start there too, and raise themselves in [`prepare_server_thread`]. The hook stays
//! for an original niceness other than 0 and for a server that may not raise its threads.

use std::io;
use std::os::unix::process::CommandExt;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

/// Target niceness for server threads when `[server] raise_priority = true`.
pub(crate) const SERVER_PRIORITY_NICE: i32 = -10;

/// Sentinel indicating no child niceness reset is armed.
const CHILD_NICE_UNSET: i32 = i32::MIN;

static CHILD_RESET_NICE: AtomicI32 = AtomicI32::new(CHILD_NICE_UNSET);

/// The niceness of the server's threads, once raised.
static SERVER_NICE: AtomicI32 = AtomicI32::new(SERVER_PRIORITY_NICE);

/// Whether the kernel resets children instead of a `pre_exec` hook.
static KERNEL_RESETS_CHILDREN: AtomicBool = AtomicBool::new(false);

/// Outcome of attempting to raise the server's CPU priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RaiseOutcome {
    Disabled,
    Raised { nice: i32, original_nice: i32 },
    AlreadyRaised { nice: i32, original_nice: i32 },
    PermissionDenied { current_nice: i32 },
    ReadError,
    SetError { current_nice: i32 },
}

/// Read the calling thread's current nice value via `getpriority(PRIO_PROCESS, 0)`.
///
/// Clears `errno` before the call because `-1` is both a valid nice value and the
/// error sentinel.
pub(crate) fn get_current_nice() -> io::Result<i32> {
    // SAFETY: `__errno_location` returns this thread's valid errno pointer, and
    // `getpriority(PRIO_PROCESS, 0)` only reads the calling thread's niceness.
    unsafe {
        *libc::__errno_location() = 0;
        let prio = libc::getpriority(libc::PRIO_PROCESS, 0);
        if prio == -1 {
            let err = *libc::__errno_location();
            if err != 0 {
                return Err(io::Error::from_raw_os_error(err));
            }
        }
        Ok(prio)
    }
}

/// Set the calling thread's nice value via `setpriority(PRIO_PROCESS, 0, nice)`.
fn set_current_nice(nice: i32) -> io::Result<()> {
    // SAFETY: `setpriority(PRIO_PROCESS, 0, nice)` only changes the calling thread's
    // scheduling priority.
    if unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, nice as libc::c_int) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Compute the niceness that spawned children should inherit.
///
/// A non-negative starting niceness (e.g. `0` or `+5`) is preserved verbatim so
/// repeated handoffs never drift. If the server itself was started at a negative
/// niceness (for example, handed off from an older server whose threads were
/// reniced to `-10` by an operator stopgap), repair the child baseline to `0` so
/// panes do not inherit the elevated priority.
fn original_nice_for_children(current_nice: i32) -> i32 {
    current_nice.max(0)
}

/// Return the niceness that spawned children should be reset to, if priority
/// raising is active for this server process.
pub(crate) fn child_reset_nice() -> Option<i32> {
    let value = CHILD_RESET_NICE.load(Ordering::Relaxed);
    (value != CHILD_NICE_UNSET).then_some(value)
}

fn arm_child_reset_nice(nice: i32) {
    CHILD_RESET_NICE.store(nice, Ordering::Relaxed);
    let server_nice = get_current_nice().unwrap_or(SERVER_PRIORITY_NICE);
    SERVER_NICE.store(server_nice, Ordering::Relaxed);
    KERNEL_RESETS_CHILDREN.store(
        nice == 0 && threads_can_raise_to(server_nice),
        Ordering::Relaxed,
    );
}

/// Whether a thread that starts at nice 0 may raise itself to `nice`; tried on a thread of its
/// own, which cannot fail to get back.
#[allow(clippy::disallowed_methods)] // Decides whether server threads can prepare themselves.
fn threads_can_raise_to(nice: i32) -> bool {
    std::thread::Builder::new()
        .name("herdr-nice-probe".to_owned())
        .spawn(move || set_current_nice(0).is_ok() && set_current_nice(nice).is_ok())
        .is_ok_and(|probe| probe.join().unwrap_or(false))
}

/// Make the kernel start the calling thread's children at nice 0.
fn reset_children_of_this_thread() -> io::Result<()> {
    thread_local! {
        static DONE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    if DONE.get() {
        return Ok(());
    }
    // SAFETY: a plain C struct of integers; priority 0 is the one the default policy takes.
    let param: libc::sched_param = unsafe { std::mem::zeroed() };
    // musl's `sched_setscheduler` only returns ENOSYS, hence the direct system call.
    // SAFETY: it reads `param` and changes the calling thread's (pid 0) policy flags only; the
    // policy stays the default one and the niceness is kept.
    let result = unsafe {
        libc::syscall(
            libc::SYS_sched_setscheduler,
            0,
            libc::SCHED_OTHER | libc::SCHED_RESET_ON_FORK,
            &param as *const libc::sched_param,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    DONE.set(true);
    Ok(())
}

/// Called first on every new server thread: one started by a thread whose children the kernel
/// resets begins at nice 0, and helpers it starts itself must do so too.
pub(crate) fn prepare_server_thread() {
    if !KERNEL_RESETS_CHILDREN.load(Ordering::Relaxed) {
        return;
    }
    let _ = set_current_nice(SERVER_NICE.load(Ordering::Relaxed));
    let _ = reset_children_of_this_thread();
}

fn raise_server_priority_with(
    configured: bool,
    get_nice: impl FnOnce() -> io::Result<i32>,
    set_nice: impl FnOnce(i32) -> io::Result<()>,
    arm_reset: impl FnOnce(i32),
) -> (RaiseOutcome, Option<io::Error>) {
    if !configured {
        return (RaiseOutcome::Disabled, None);
    }
    let current_nice = match get_nice() {
        Ok(nice) => nice,
        Err(err) => return (RaiseOutcome::ReadError, Some(err)),
    };
    let original_nice = original_nice_for_children(current_nice);
    if current_nice <= SERVER_PRIORITY_NICE {
        arm_reset(original_nice);
        return (
            RaiseOutcome::AlreadyRaised {
                nice: current_nice,
                original_nice,
            },
            None,
        );
    }
    match set_nice(SERVER_PRIORITY_NICE) {
        Ok(()) => {
            arm_reset(original_nice);
            (
                RaiseOutcome::Raised {
                    nice: SERVER_PRIORITY_NICE,
                    original_nice,
                },
                None,
            )
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            (RaiseOutcome::PermissionDenied { current_nice }, Some(err))
        }
        Err(err) => (RaiseOutcome::SetError { current_nice }, Some(err)),
    }
}

/// Raise the server's CPU priority to nice `-10` when `[server] raise_priority = true`
/// and the process has permission (root or `CAP_SYS_NICE`).
///
/// Must be called before worker threads start so every server thread inherits the
/// raised niceness. Without permission, leaves the priority unchanged and logs one
/// info line.
pub fn raise_server_priority(configured: bool) {
    let (outcome, err) = raise_server_priority_with(
        configured,
        get_current_nice,
        set_current_nice,
        arm_child_reset_nice,
    );
    match outcome {
        RaiseOutcome::Disabled => {}
        RaiseOutcome::Raised {
            nice,
            original_nice,
        } => {
            tracing::info!(nice, original_nice, "raised server CPU priority");
        }
        RaiseOutcome::AlreadyRaised {
            nice,
            original_nice,
        } => {
            tracing::info!(
                nice,
                original_nice,
                "server CPU priority already raised; resetting spawned children to default priority"
            );
        }
        RaiseOutcome::PermissionDenied { current_nice } => {
            tracing::info!(
                nice = current_nice,
                "insufficient permission to raise server CPU priority; leaving unchanged"
            );
        }
        RaiseOutcome::ReadError => {
            if let Some(err) = err {
                tracing::warn!(
                    %err,
                    "could not read server CPU priority; leaving unchanged"
                );
            }
        }
        RaiseOutcome::SetError { current_nice } => {
            if let Some(err) = err {
                tracing::warn!(
                    %err,
                    nice = current_nice,
                    "failed to raise server CPU priority; leaving unchanged"
                );
            }
        }
    }
}

/// Reset a spawned `std::process::Command` child's niceness back to the server's
/// original niceness before `exec`, if the server raised its own priority.
pub(crate) fn reset_child_priority(command: &mut std::process::Command) {
    let Some(nice) = child_reset_nice() else {
        return;
    };
    if KERNEL_RESETS_CHILDREN.load(Ordering::Relaxed) && reset_children_of_this_thread().is_ok() {
        return;
    }
    // SAFETY: `setpriority(2)` is a direct syscall and async-signal-safe; no heap
    // allocation or lock acquisition occurs inside the `pre_exec` closure.
    unsafe {
        command.pre_exec(move || {
            let _ = libc::setpriority(libc::PRIO_PROCESS, 0, nice as libc::c_int);
            Ok(())
        });
    }
}

/// Configure a `portable-pty` command so the spawned pane process resets its
/// niceness back to the server's original niceness in `portable-pty`'s `pre_exec`.
pub(crate) fn configure_pty_command(command: &mut portable_pty::CommandBuilder) {
    if let Some(nice) = child_reset_nice() {
        command.set_nice(Some(nice as libc::c_int));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::sync::{Mutex, OnceLock};

    fn priority_test_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    struct ChildResetGuard(i32, bool);

    impl ChildResetGuard {
        fn clear() -> Self {
            Self::set(CHILD_NICE_UNSET)
        }

        fn set(nice: i32) -> Self {
            Self(
                CHILD_RESET_NICE.swap(nice, Ordering::Relaxed),
                KERNEL_RESETS_CHILDREN.swap(false, Ordering::Relaxed),
            )
        }
    }

    impl Drop for ChildResetGuard {
        fn drop(&mut self) {
            CHILD_RESET_NICE.store(self.0, Ordering::Relaxed);
            KERNEL_RESETS_CHILDREN.store(self.1, Ordering::Relaxed);
        }
    }

    fn read_nice_from_helper_command() -> i32 {
        let output = crate::noninteractive_process::command("/bin/sh")
            .args(["-c", "awk '{print $19}' /proc/self/stat"])
            .output()
            .expect("spawn helper command");
        assert!(
            output.status.success(),
            "helper failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse::<i32>()
            .expect("parse helper nice")
    }

    fn read_nice_from_pty_pane() -> i32 {
        let mut cmd = portable_pty::CommandBuilder::new("/bin/sh");
        cmd.args(["-c", "awk '{print $19}' /proc/self/stat"]);
        let mut spawned =
            crate::pty::backend::spawn_with_portable_pty(24, 80, cmd).expect("spawn pty pane");
        let status = spawned.child.wait().expect("wait pty pane");
        assert!(status.success(), "pty pane failed: {status:?}");
        let mut file = std::fs::File::from(spawned.master_fd);
        let mut buf = String::new();
        let _ = file.read_to_string(&mut buf);
        buf.lines()
            .filter_map(|line| line.trim().parse::<i32>().ok())
            .next()
            .unwrap_or_else(|| panic!("expected integer nice from pty output, got {buf:?}"))
    }

    fn read_nice_from_detached_child() -> i32 {
        let tmp = std::env::temp_dir().join(format!(
            "herdr-priority-detached-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut command = std::process::Command::new("/bin/sh");
        command.args([
            "-c",
            &format!("awk '{{print $19}}' /proc/self/stat > {}", tmp.display()),
        ]);
        crate::platform::detach_server_daemon_command(&mut command);
        let status = command
            .status()
            .expect("spawn detached handoff-style command");
        assert!(status.success(), "detached child failed: {status:?}");
        let text = std::fs::read_to_string(&tmp).expect("read detached nice output");
        let _ = std::fs::remove_file(&tmp);
        text.trim()
            .parse::<i32>()
            .expect("parse detached child nice")
    }

    /// The niceness of the thread that reads and writes one pane's terminal.
    fn nice_of_a_pty_actor_thread() -> i32 {
        use std::io::Write;

        let (actor_socket, mut peer) = std::os::unix::net::UnixStream::pair().expect("socket pair");
        actor_socket
            .set_nonblocking(true)
            .expect("nonblocking actor socket");
        let (sender, receiver) = std::sync::mpsc::channel();
        let _actor = crate::pty::actor::PtyIoActor::spawn(crate::pty::actor::PtyIoActorConfig {
            pane_id: 1,
            master_fd: actor_socket.into(),
            initially_quiesced: false,
            on_read: Box::new(move |_| {
                let _ = sender.send(get_current_nice().expect("actor nice"));
                crate::pty::actor::PtyReadResult {
                    terminal_responses: Vec::new(),
                }
            }),
            on_reader_exit: None,
        })
        .expect("spawn pty actor");
        peer.write_all(b"x").expect("write to the actor");
        receiver
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the actor reads")
    }

    #[test]
    fn original_nice_for_children_preserves_non_negative_and_repairs_negative() {
        assert_eq!(original_nice_for_children(0), 0);
        assert_eq!(original_nice_for_children(5), 5);
        assert_eq!(original_nice_for_children(19), 19);
        assert_eq!(original_nice_for_children(-1), 0);
        assert_eq!(original_nice_for_children(-10), 0);
        assert_eq!(original_nice_for_children(-20), 0);
    }

    #[test]
    fn raise_server_priority_decision_handles_all_cases() {
        let mut armed = None;
        let (outcome, err) = raise_server_priority_with(
            false,
            || Ok(0),
            |_| panic!("should not set when disabled"),
            |n| armed = Some(n),
        );
        assert_eq!(outcome, RaiseOutcome::Disabled);
        assert!(err.is_none());
        assert_eq!(armed, None);

        let mut set_to = None;
        let mut armed = None;
        let (outcome, err) = raise_server_priority_with(
            true,
            || Ok(5),
            |n| {
                set_to = Some(n);
                Ok(())
            },
            |n| armed = Some(n),
        );
        assert_eq!(
            outcome,
            RaiseOutcome::Raised {
                nice: SERVER_PRIORITY_NICE,
                original_nice: 5,
            }
        );
        assert!(err.is_none());
        assert_eq!(set_to, Some(SERVER_PRIORITY_NICE));
        assert_eq!(armed, Some(5));

        let mut armed = None;
        let (outcome, err) = raise_server_priority_with(
            true,
            || Ok(0),
            |_| Err(io::Error::from_raw_os_error(libc::EACCES)),
            |n| armed = Some(n),
        );
        assert_eq!(outcome, RaiseOutcome::PermissionDenied { current_nice: 0 });
        assert!(err.is_some());
        assert_eq!(armed, None);

        let mut armed = None;
        let (outcome, err) = raise_server_priority_with(
            true,
            || Ok(SERVER_PRIORITY_NICE),
            |_| panic!("already at target nice"),
            |n| armed = Some(n),
        );
        assert_eq!(
            outcome,
            RaiseOutcome::AlreadyRaised {
                nice: SERVER_PRIORITY_NICE,
                original_nice: 0,
            }
        );
        assert!(err.is_none());
        assert_eq!(armed, Some(0));
    }

    #[test]
    fn spawned_children_reset_nice_across_pty_helper_and_detached_paths() {
        let _lock = priority_test_lock().lock().expect("priority test lock");
        let parent_nice = get_current_nice().expect("read parent nice");
        // Lowering priority (increasing the numeric nice value) is permitted for
        // both root and unprivileged users, so this exercises the real pre_exec
        // reset hooks on every Linux environment.
        let target_child_nice = (parent_nice + 5).min(19);
        assert_ne!(
            parent_nice, target_child_nice,
            "parent nice {parent_nice} already at cap; cannot observe reset delta"
        );
        let _guard = ChildResetGuard::set(target_child_nice);

        assert_eq!(
            read_nice_from_helper_command(),
            target_child_nice,
            "noninteractive_process child must reset nice"
        );
        assert_eq!(
            read_nice_from_pty_pane(),
            target_child_nice,
            "portable-pty pane child must reset nice"
        );
        assert_eq!(
            read_nice_from_detached_child(),
            target_child_nice,
            "detached/handoff child must reset nice"
        );
        assert_eq!(
            get_current_nice().expect("read parent nice after spawns"),
            parent_nice,
            "parent thread niceness must remain unchanged"
        );
    }

    #[test]
    fn raise_server_priority_end_to_end_threads_children_handoff_and_stopgap() {
        let _lock = priority_test_lock().lock().expect("priority test lock");
        let _guard = ChildResetGuard::clear();

        // Run inside a dedicated thread so per-thread setpriority never mutates
        // the test runner's main thread.
        std::thread::spawn(|| {
            let initial_nice = get_current_nice().expect("read initial nice");
            let expected_original = original_nice_for_children(initial_nice);

            // Probe whether this process has permission to raise priority to -10.
            raise_server_priority(true);
            let after_raise = get_current_nice().expect("read nice after raise");

            if after_raise == SERVER_PRIORITY_NICE {
                // Privileged path (root or CAP_SYS_NICE):
                // 1. Child threads spawned after raise inherit -10.
                let worker_nice = std::thread::spawn(|| get_current_nice().expect("worker nice"))
                    .join()
                    .expect("join worker thread");
                assert_eq!(
                    worker_nice, SERVER_PRIORITY_NICE,
                    "server worker threads must inherit raised priority"
                );

                // 2. Pane shell, helper, and detached handoff child all start at original niceness.
                assert_eq!(read_nice_from_pty_pane(), expected_original);
                assert_eq!(read_nice_from_helper_command(), expected_original);
                assert_eq!(read_nice_from_detached_child(), expected_original);

                // A thread this one starts now begins at nice 0; server threads raise themselves,
                // and their helpers start at the original niceness again.
                assert_eq!(
                    KERNEL_RESETS_CHILDREN.load(Ordering::Relaxed),
                    expected_original == 0
                );
                let (thread_nice, helper_nice) =
                    crate::thread_spawn::spawn_named("priority-test", || {
                        let nice = get_current_nice().expect("server thread nice");
                        (nice, read_nice_from_helper_command())
                    })
                    .expect("spawn server thread")
                    .join()
                    .expect("join server thread");
                assert_eq!(thread_nice, SERVER_PRIORITY_NICE);
                assert_eq!(helper_nice, expected_original);
                assert_eq!(nice_of_a_pty_actor_thread(), SERVER_PRIORITY_NICE);

                // 3. Repeated handoff from a non-zero baseline (+3) does not drift.
                CHILD_RESET_NICE.store(CHILD_NICE_UNSET, Ordering::Relaxed);
                set_current_nice(3).expect("set baseline +3");
                raise_server_priority(true);
                assert_eq!(
                    get_current_nice().expect("raised nice"),
                    SERVER_PRIORITY_NICE
                );
                assert_eq!(child_reset_nice(), Some(3));
                let handoff_1_nice = read_nice_from_detached_child();
                assert_eq!(handoff_1_nice, 3, "first handoff child must start at +3");

                // Simulate second handoff starting at handoff_1_nice (+3).
                CHILD_RESET_NICE.store(CHILD_NICE_UNSET, Ordering::Relaxed);
                set_current_nice(handoff_1_nice).expect("set second handoff start");
                raise_server_priority(true);
                assert_eq!(
                    get_current_nice().expect("raised nice"),
                    SERVER_PRIORITY_NICE
                );
                assert_eq!(child_reset_nice(), Some(3));
                assert_eq!(
                    read_nice_from_detached_child(),
                    3,
                    "repeated handoff must not drift from +3"
                );
                assert_eq!(read_nice_from_pty_pane(), 3);

                // 4. Stopgap repair: process already at -10 with no armed reset
                // repairs child baseline to 0.
                CHILD_RESET_NICE.store(CHILD_NICE_UNSET, Ordering::Relaxed);
                assert_eq!(get_current_nice().expect("at -10"), SERVER_PRIORITY_NICE);
                raise_server_priority(true);
                assert_eq!(get_current_nice().expect("stays -10"), SERVER_PRIORITY_NICE);
                assert_eq!(child_reset_nice(), Some(0));
                assert_eq!(read_nice_from_pty_pane(), 0);
                assert_eq!(read_nice_from_helper_command(), 0);
            } else {
                // Unprivileged path (no root / no CAP_SYS_NICE):
                // Priority is unchanged, child reset is not armed, and spawning still works.
                assert_eq!(after_raise, initial_nice);
                assert_eq!(child_reset_nice(), None);
                let worker_nice = std::thread::spawn(|| get_current_nice().expect("worker nice"))
                    .join()
                    .expect("join worker thread");
                assert_eq!(worker_nice, initial_nice);
                assert_eq!(read_nice_from_pty_pane(), initial_nice);
                assert_eq!(read_nice_from_helper_command(), initial_nice);
            }
        })
        .join()
        .expect("priority test thread");
    }
}
