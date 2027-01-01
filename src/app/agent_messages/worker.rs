//! The one thread that runs the `gitmoot` program for messages between agents:
//! it finds the program, asks whether it has mailboxes, installs gitmoot's
//! add-on for omp, starts the gitmoot daemon when none runs, and hands gitmoot
//! the list of agents. A running daemon is used as it is: it is never stopped,
//! restarted or reconfigured.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::mailboxes::{Mailbox, Presence, SeenAgents};
use super::Waiting;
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
    /// The agents there are now; only the newest list matters.
    Agents(Vec<Mailbox>),
    /// What to remember of the agents across a server restart.
    Seen(SeenAgents),
}

/// The server the agents belong to, and where it remembers them.
pub(super) struct Server {
    pub(super) host: String,
    /// The same text every pane gets as `HERDR_SOCKET_PATH`.
    pub(super) socket: String,
    pub(super) seen_file: PathBuf,
}

impl Server {
    pub(super) fn this() -> Self {
        Self {
            host: crate::persist::machine::get_or_create(),
            socket: crate::api::socket_path().display().to_string(),
            seen_file: crate::session::data_dir().join("agent-mailboxes.json"),
        }
    }

    pub(super) fn load_seen(&self) -> SeenAgents {
        let seen = match std::fs::read(&self.seen_file) {
            Ok(text) => serde_json::from_slice(&text).map_err(std::io::Error::from),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return SeenAgents::new(),
            Err(error) => Err(error),
        };
        seen.unwrap_or_else(|error| {
            tracing::warn!(%error, file = %self.seen_file.display(), "could not read the agents' mailboxes");
            SeenAgents::new()
        })
    }

    pub(super) fn save_seen(&self, seen: &SeenAgents) {
        let saved = serde_json::to_vec(seen)
            .map_err(std::io::Error::from)
            .and_then(|text| crate::persist::write_private(&self.seen_file, &text));
        if let Err(error) = saved {
            tracing::warn!(%error, file = %self.seen_file.display(), "could not save the agents' mailboxes");
        }
    }
}

#[derive(Serialize)]
struct SyncInput<'a> {
    v: u32,
    host: &'a str,
    socket: &'a str,
    agents: &'a [Mailbox],
}

#[derive(Deserialize)]
struct SyncAnswer {
    mailboxes: Vec<SyncedMailbox>,
}

#[derive(Deserialize)]
struct SyncedMailbox {
    id: String,
    #[serde(default)]
    waiting: u64,
    /// "unregistered" for an omp without gitmoot's add-on. Older gitmoots do
    /// not say, and it may be so for a moment while an omp starts.
    #[serde(default)]
    inbox: Option<String>,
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

/// Cheap identity of a `gitmoot` binary so an in-place update while the server
/// runs is noticed on the next look without starting an extra process.
#[derive(Clone, PartialEq, Eq)]
struct ProgramStamp {
    path: PathBuf,
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    ino: u64,
}

impl ProgramStamp {
    fn of(path: &Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        Some(Self {
            path: path.to_path_buf(),
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            ino: std::os::unix::fs::MetadataExt::ino(&meta),
        })
    }
}

/// gitmoot's own add-on in omp: only through it does an omp agent get a message
/// while it waits. omp reads its add-ons when it starts.
#[derive(Clone, PartialEq, Eq)]
enum AddOn {
    Unknown,
    Refused(Option<ProgramStamp>),
    Installed(Option<ProgramStamp>),
}

/// The omps that run without the add-on, by mailbox id; `None` when it was just
/// installed for the first time, so that all that run are.
type LateOmpIds = Option<Vec<String>>;

pub(super) struct Worker {
    find: Box<dyn Fn() -> Option<PathBuf> + Send>,
    has_omp: Box<dyn Fn() -> bool + Send>,
    report: Box<dyn Fn(AgentMessagesStatus) + Send>,
    late_omps: Box<dyn Fn(LateOmpIds) + Send>,
    pace: Pace,
    server: Server,
    waiting: Waiting,
    enabled: bool,
    /// The program that answered last time, while its daemon ran.
    ready: Option<PathBuf>,
    omp_add_on: AddOn,
    failures: u32,
    look_at: Instant,
    agents: Option<Vec<Mailbox>>,
    /// gitmoot does not have `agents` yet.
    unsent: bool,
    /// The omps without the add-on, and since when.
    unregistered: HashMap<String, Instant>,
}

impl Worker {
    pub(super) fn new(
        find: impl Fn() -> Option<PathBuf> + Send + 'static,
        has_omp: impl Fn() -> bool + Send + 'static,
        report: impl Fn(AgentMessagesStatus) + Send + 'static,
        late_omps: impl Fn(LateOmpIds) + Send + 'static,
        pace: Pace,
        server: Server,
        waiting: Waiting,
    ) -> Self {
        Self {
            find: Box::new(find),
            has_omp: Box::new(has_omp),
            report: Box::new(report),
            late_omps: Box::new(late_omps),
            pace,
            server,
            waiting,
            enabled: false,
            ready: None,
            omp_add_on: AddOn::Unknown,
            failures: 0,
            look_at: Instant::now(),
            agents: None,
            unsent: false,
            unregistered: HashMap::new(),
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
            if self.enabled && self.unsent {
                self.sync();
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
            Order::Agents(agents) => {
                self.agents = Some(agents);
                self.unsent = true;
                // The first omp was started since the last look.
                if self.ready.is_some() && self.omp_add_on == AddOn::Unknown && self.lists_omp() {
                    self.look_at = Instant::now();
                }
            }
            Order::Seen(seen) => self.server.save_seen(&seen),
        }
    }

    fn look(&mut self) {
        let pause = match self.make_ready() {
            Ok(program) => {
                // A gitmoot that was away gets the whole list again.
                self.unsent |= self.agents.is_some()
                    && (self.ready.is_none() || !self.unregistered.is_empty());
                self.ready = Some(program);
                if !self.unsent {
                    self.works();
                }
                self.pace.look
            }
            Err(trouble) => self.fail(trouble),
        };
        self.look_at = Instant::now() + pause;
    }

    /// Once per gitmoot binary, and as soon as there is an omp. gitmoot leaves
    /// the same add-on untouched and refuses to replace one that was changed.
    fn install_omp_add_on(&mut self, program: &Path) {
        if self.ready.is_none() {
            self.omp_add_on = AddOn::Unknown;
        }
        let stamp = ProgramStamp::of(program);
        if matches!(&self.omp_add_on, AddOn::Installed(installed) if installed.is_some() && *installed == stamp)
            || !(self.lists_omp() || (self.has_omp)())
        {
            return;
        }
        // Gitmoot only reads `PI_CODING_AGENT_DIR`, so resolve omp's agent
        // folder with herdr's own rules (which also honor `PI_CONFIG_DIR`).
        let omp_dir = crate::config::default_config_dir("omp");
        let env_pair = omp_dir
            .as_deref()
            .and_then(Path::to_str)
            .map(|dir| [(crate::integration::PI_CODING_AGENT_DIR_ENV_VAR, dir)]);
        let env = RunEnv {
            set: env_pair.as_ref().map_or(&[][..], |pair| &pair[..]),
            remove: PANE_ENV.remove,
        };
        let cli = GitmootCli(program.to_path_buf());
        let is_new = cli
            .call(&["plugin", "path", "omp"], CALL_TIMEOUT, env, None)
            .is_ok_and(|path| {
                let path = String::from_utf8_lossy(&path);
                !path.trim().is_empty() && !Path::new(path.trim()).exists()
            });
        match cli.call(&["plugin", "install", "omp"], CALL_TIMEOUT, env, None) {
            Ok(_) => {
                self.omp_add_on = AddOn::Installed(stamp);
                if is_new {
                    (self.late_omps)(None);
                }
            }
            Err(error) => {
                if !matches!(&self.omp_add_on, AddOn::Refused(refused) if *refused == stamp) {
                    tracing::warn!(%error, "omp agents get messages only when their owner writes");
                }
                self.omp_add_on = AddOn::Refused(stamp);
            }
        }
    }

    fn lists_omp(&self) -> bool {
        self.agents
            .iter()
            .flatten()
            .any(|agent| agent.kind == "omp" && agent.state == Presence::Live)
    }

    fn works(&mut self) {
        self.failures = 0;
        self.tell(AgentMessagesState::On);
    }

    /// Hands gitmoot the agents, once it is ready.
    fn sync(&mut self) {
        let (Some(program), Some(agents)) = (&self.ready, &self.agents) else {
            return;
        };
        match send_agents(program, &self.server, agents) {
            Ok(mailboxes) => {
                self.unsent = false;
                let now = Instant::now();
                let before = std::mem::take(&mut self.unregistered);
                let mut late = Vec::new();
                for mailbox in mailboxes {
                    self.waiting.note(&mailbox.id, mailbox.waiting > 0);
                    if mailbox.inbox.as_deref() == Some("unregistered") {
                        let since = before.get(&mailbox.id).copied().unwrap_or(now);
                        if now.duration_since(since) >= self.pace.look {
                            late.push(mailbox.id.clone());
                        }
                        self.unregistered.insert(mailbox.id, since);
                    }
                }
                if !late.is_empty() && matches!(self.omp_add_on, AddOn::Installed(_)) {
                    (self.late_omps)(Some(late));
                }
                self.works();
            }
            Err(trouble) => {
                let pause = self.fail(trouble);
                self.look_at = Instant::now() + pause;
            }
        }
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

    /// A gitmoot with mailboxes whose daemon runs. The add-on needs no daemon
    /// and comes first: an omp that starts before it is there goes without.
    fn make_ready(&mut self) -> Result<PathBuf, Trouble> {
        if let Some(program) = self.ready.clone() {
            if daemon_runs(&program).unwrap_or(false) {
                self.install_omp_add_on(&program);
                return Ok(program);
            }
        }
        let program = (self.find)().ok_or(Trouble::Missing)?;
        has_mailboxes(&program)?;
        self.install_omp_add_on(&program);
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

fn send_agents(
    program: &Path,
    server: &Server,
    agents: &[Mailbox],
) -> Result<Vec<SyncedMailbox>, Trouble> {
    let input = serde_json::to_vec(&SyncInput {
        v: 1,
        host: &server.host,
        socket: &server.socket,
        agents,
    })
    .map_err(std::io::Error::from)?;
    let answer = GitmootCli(program.to_path_buf()).call(
        &["mailbox", "sync", "--json"],
        CALL_TIMEOUT,
        PANE_ENV,
        Some(input),
    )?;
    let answer: SyncAnswer = serde_json::from_slice(&answer)
        .map_err(|error| Trouble::Failing(format!("gitmoot mailbox sync: {error}")))?;
    Ok(answer.mailboxes)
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

/// The gitmoot program: `HERDR_GITMOOT_BIN`, else the one of [`program_dirs`].
pub(super) fn find_program() -> Option<PathBuf> {
    if let Some(named) = std::env::var_os(GITMOOT_BIN_ENV_VAR).filter(|named| !named.is_empty()) {
        return Some(PathBuf::from(named)).filter(|path| is_program(path));
    }
    first_program("gitmoot", program_dirs())
}

pub(super) fn has_omp() -> bool {
    first_program("omp", program_dirs()).is_some()
}

/// User bin folders a server started as a service often lacks on its `PATH`.
const EXTRA_HOME_BIN_DIRS: &[&str] = &[".local/bin", ".bun/bin"];

/// The folder of the running herdr program, `PATH`, and user bin folders that a
/// server started as a service does not have on its `PATH`.
fn program_dirs() -> impl Iterator<Item = PathBuf> {
    let beside = crate::platform::launch_executable()
        .ok()
        .and_then(|herdr| Some(herdr.parent()?.to_path_buf()));
    let path = std::env::var_os("PATH").unwrap_or_default();
    let path: Vec<PathBuf> = std::env::split_paths(&path).collect();
    let home_dirs: Vec<PathBuf> = std::env::var_os("HOME")
        .map(|home| {
            let home = PathBuf::from(home);
            EXTRA_HOME_BIN_DIRS
                .iter()
                .map(|dir| home.join(dir))
                .collect()
        })
        .unwrap_or_default();
    beside.into_iter().chain(path).chain(home_dirs)
}

pub(super) fn first_program(name: &str, dirs: impl Iterator<Item = PathBuf>) -> Option<PathBuf> {
    // An empty `PATH` entry means the working directory: not a place to run from.
    dirs.filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|path| is_program(path))
}

fn is_program(path: &Path) -> bool {
    crate::integration::executable_file_exists(path)
}
