//! The one thread that runs the `gitmoot` program for messages between agents:
//! it finds the program, asks whether it has mailboxes, and starts the gitmoot
//! daemon when none runs. A running daemon is used as it is: it is never
//! stopped, restarted or reconfigured.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use crate::agent_transcript::{GitmootCli, RunEnv};
use crate::api::schema::{AgentMessagesState, AgentMessagesStatus};

/// Names the gitmoot program to use instead of the one found by [`find_program`].
const GITMOOT_BIN_ENV_VAR: &str = "HERDR_GITMOOT_BIN";
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REASON_CHARS: usize = 200;
/// A daemon that was just started gets this many looks to report itself.
const START_LOOKS: u32 = 10;
const START_LOOK_PAUSE: Duration = Duration::from_millis(200);

/// What a server started inside a pane inherited from that pane: gitmoot would
/// act for that pane's agent.
const PANE_ENV: RunEnv<'static> = RunEnv {
    set: &[],
    remove: &[
        crate::agent_transcript::GITMOOT_ORG_ROLE_ENV_VAR,
        crate::integration::HERDR_PANE_ID_ENV_VAR,
        crate::integration::HERDR_TAB_ID_ENV_VAR,
        crate::integration::HERDR_WORKSPACE_ID_ENV_VAR,
    ],
};

/// How often the worker looks at gitmoot.
#[derive(Debug, Clone, Copy)]
pub(super) struct Pace {
    /// Between two looks while all is well.
    pub(super) look: Duration,
    /// After a first failure; doubles with every further one.
    pub(super) first_pause: Duration,
    pub(super) longest_pause: Duration,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            look: Duration::from_secs(60),
            first_pause: Duration::from_secs(5),
            longest_pause: Duration::from_secs(300),
        }
    }
}

pub(super) enum Order {
    /// Use gitmoot (and look at it now), or leave it alone.
    Enabled(bool),
}

/// Why messages do not work right now.
enum Trouble {
    Missing,
    TooOld,
    Failing(String),
}

impl From<std::io::Error> for Trouble {
    fn from(error: std::io::Error) -> Self {
        if error.kind() == std::io::ErrorKind::NotFound {
            Self::Missing
        } else {
            Self::Failing(error.to_string())
        }
    }
}

pub(super) struct Worker {
    find: Box<dyn Fn() -> Option<PathBuf> + Send>,
    report: Box<dyn Fn(AgentMessagesStatus) + Send>,
    pace: Pace,
    enabled: bool,
    /// The program that answered last time, while its daemon ran.
    ready: Option<PathBuf>,
    failures: u32,
    look_at: Instant,
}

impl Worker {
    pub(super) fn new(
        find: impl Fn() -> Option<PathBuf> + Send + 'static,
        report: impl Fn(AgentMessagesStatus) + Send + 'static,
        pace: Pace,
    ) -> Self {
        Self {
            find: Box::new(find),
            report: Box::new(report),
            pace,
            enabled: false,
            ready: None,
            failures: 0,
            look_at: Instant::now(),
        }
    }

    /// Serves `orders` until their sender is gone.
    pub(super) fn run(mut self, orders: Receiver<Order>) {
        loop {
            let order = if self.enabled {
                orders.recv_timeout(self.look_at.saturating_duration_since(Instant::now()))
            } else {
                orders.recv().map_err(RecvTimeoutError::from)
            };
            match order {
                Ok(order) => {
                    self.take(order);
                    while let Ok(order) = orders.try_recv() {
                        self.take(order);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            if self.enabled && Instant::now() >= self.look_at {
                self.look();
            }
        }
    }

    fn take(&mut self, order: Order) {
        match order {
            Order::Enabled(enabled) => {
                self.enabled = enabled;
                self.ready = None;
                self.failures = 0;
                self.look_at = Instant::now();
                self.tell(if enabled {
                    AgentMessagesState::Starting
                } else {
                    AgentMessagesState::Off
                });
            }
        }
    }

    fn look(&mut self) {
        let pause = match self.make_ready() {
            Ok(program) => {
                self.ready = Some(program);
                self.failures = 0;
                self.tell(AgentMessagesState::On);
                self.pace.look
            }
            Err(trouble) => self.fail(trouble),
        };
        self.look_at = Instant::now() + pause;
    }

    /// Reports the trouble and says how long to wait before the next look.
    fn fail(&mut self, trouble: Trouble) -> Duration {
        self.ready = None;
        let (status, reason) = match trouble {
            Trouble::Missing => (AgentMessagesState::Missing, None),
            Trouble::TooOld => (AgentMessagesState::TooOld, None),
            Trouble::Failing(reason) => {
                tracing::warn!(%reason, "messages between agents do not work");
                let reason = reason.chars().take(MAX_REASON_CHARS).collect();
                (AgentMessagesState::Failing, Some(reason))
            }
        };
        (self.report)(AgentMessagesStatus { status, reason });
        let pause = self
            .pace
            .first_pause
            .saturating_mul(1 << self.failures.min(16));
        self.failures = self.failures.saturating_add(1);
        pause.min(self.pace.longest_pause)
    }

    fn tell(&self, status: AgentMessagesState) {
        (self.report)(AgentMessagesStatus {
            status,
            reason: None,
        });
    }

    /// A gitmoot with mailboxes whose daemon runs.
    fn make_ready(&self) -> Result<PathBuf, Trouble> {
        if let Some(program) = &self.ready {
            if daemon_runs(program).unwrap_or(false) {
                return Ok(program.clone());
            }
        }
        let program = (self.find)().ok_or(Trouble::Missing)?;
        has_mailboxes(&program)?;
        if !daemon_runs(&program)? {
            self.tell(AgentMessagesState::Starting);
            start_daemon(&program)?;
        }
        Ok(program)
    }
}

fn gitmoot(program: &Path, args: &[&str]) -> std::io::Result<Vec<u8>> {
    GitmootCli(program.to_path_buf()).call(args, CALL_TIMEOUT, PANE_ENV, None)
}

fn has_mailboxes(program: &Path) -> Result<(), Trouble> {
    let answer = match gitmoot(program, &["mailbox", "capabilities", "--json"]) {
        Ok(answer) => answer,
        // What a gitmoot from before mailboxes says.
        Err(error) if error.to_string().contains("unknown command") => {
            return Err(Trouble::TooOld);
        }
        Err(error) => return Err(error.into()),
    };
    let version = serde_json::from_slice::<serde_json::Value>(&answer)
        .ok()
        .and_then(|answer| answer.get("mailbox")?.as_u64());
    match version {
        Some(1..) => Ok(()),
        _ => Err(Trouble::TooOld),
    }
}

fn daemon_runs(program: &Path) -> std::io::Result<bool> {
    Ok(gitmoot(program, &["daemon", "status"])?.starts_with(b"daemon running"))
}

fn start_daemon(program: &Path) -> Result<(), Trouble> {
    // A daemon inside the systemd service herdr runs as would be stopped with
    // it, so it gets a scope of its own where systemd allows one.
    if let Some(mut args) = crate::platform::outside_own_service() {
        args.extend([
            program.display().to_string(),
            "daemon".to_owned(),
            "start".to_owned(),
        ]);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        match GitmootCli(PathBuf::from("systemd-run")).call(&args, CALL_TIMEOUT, PANE_ENV, None) {
            Ok(_) => return wait_for_daemon(program, None),
            Err(error) => {
                tracing::info!(%error, "could not start the gitmoot daemon in its own scope");
                if daemon_runs(program)? {
                    return Ok(());
                }
            }
        }
    }
    // Someone else may have started one meanwhile; then gitmoot refuses, and
    // that daemon is the one to use.
    let refused = gitmoot(program, &["daemon", "start"]).err();
    wait_for_daemon(program, refused)
}

fn wait_for_daemon(program: &Path, refused: Option<std::io::Error>) -> Result<(), Trouble> {
    for look in 0..START_LOOKS {
        if look > 0 {
            std::thread::sleep(START_LOOK_PAUSE);
        }
        if daemon_runs(program)? {
            return Ok(());
        }
    }
    Err(Trouble::Failing(refused.map_or_else(
        || "the gitmoot daemon stopped right after its start".to_owned(),
        |error| error.to_string(),
    )))
}

/// The gitmoot program: `HERDR_GITMOOT_BIN`, else the one next to the running
/// herdr program, on `PATH`, or in `~/.local/bin`.
pub(super) fn find_program() -> Option<PathBuf> {
    if let Some(named) = std::env::var_os(GITMOOT_BIN_ENV_VAR).filter(|named| !named.is_empty()) {
        return Some(PathBuf::from(named)).filter(|path| is_program(path));
    }
    let beside = crate::platform::launch_executable()
        .ok()
        .and_then(|herdr| Some(herdr.parent()?.to_path_buf()));
    let path = std::env::var_os("PATH").unwrap_or_default();
    let home = std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/bin"));
    first_program(
        beside
            .into_iter()
            .chain(std::env::split_paths(&path))
            .chain(home),
    )
}

pub(super) fn first_program(dirs: impl Iterator<Item = PathBuf>) -> Option<PathBuf> {
    // An empty `PATH` entry means the working directory: not a place to run from.
    dirs.filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("gitmoot"))
        .find(|path| is_program(path))
}

fn is_program(path: &Path) -> bool {
    crate::integration::executable_file_exists(path)
}
