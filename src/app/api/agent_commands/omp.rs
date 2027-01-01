//! Asks the omp an agent runs for its commands and models: a second, short
//! omp in the same folder and home, without a session and without add-ons
//! (herdr's own would report it as another agent).

use std::ffi::{OsStr, OsString};
use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use super::catalog::{Catalog, OmpCommands, OmpModels};

const ASK_TIMEOUT: Duration = Duration::from_secs(10);
/// How long omp may take to leave once it has answered.
const LEAVE_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_ANSWER_BYTES: u64 = 16 * 1024 * 1024;
/// How long an answer stays good: a sign-in or a new model shows up after it.
const FRESH: Duration = Duration::from_secs(10 * 60);
/// The same for a failure, or for an omp without any model.
const RETRY_AFTER: Duration = Duration::from_secs(5);
const MAX_KEPT: usize = 32;

/// An omp to start: what an agent runs, where, and with which environment.
pub(super) struct Omp {
    key: Key,
    env: Vec<(OsString, OsString)>,
}

#[derive(Clone, PartialEq, Eq)]
struct Key {
    program: PathBuf,
    modified: Option<SystemTime>,
    args: Vec<OsString>,
    /// Hash of the environment: it holds the home, the account and the keys.
    env: u64,
    folder: PathBuf,
}

impl Omp {
    /// The omp in front of the pane whose shell is `shell_pid`.
    pub(super) fn in_pane(shell_pid: u32) -> Option<Self> {
        let (agent, pid) = crate::pane::identified_foreground_agent(shell_pid)?;
        if agent != crate::detect::Agent::Omp {
            return None;
        }
        let start = crate::platform::process_start(pid)?;
        let folder = crate::platform::process_cwd(pid)?;
        let (args, script) = own_args(&start.program, &start.argv)?;
        let code = script.map(|script| folder.join(script));
        let env = agent_env(&start.environ);
        Some(Self {
            key: Key {
                modified: std::fs::metadata(code.as_deref().unwrap_or(&start.program))
                    .and_then(|file| file.modified())
                    .ok(),
                program: start.program,
                args: code
                    .map(PathBuf::into_os_string)
                    .into_iter()
                    .chain(args)
                    .collect(),
                env: env_hash(&env),
                folder,
            },
            env,
        })
    }

    /// Its commands and models, at most `max_age` old.
    pub(super) fn catalog(&self, max_age: MaxAge) -> Result<Arc<Catalog>, String> {
        static KEPT: Mutex<Vec<(Key, Arc<Slot>)>> = Mutex::new(Vec::new());
        let slot = {
            let mut kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
            let known = kept.iter().position(|(key, _)| *key == self.key);
            let entry = match known {
                Some(index) => kept.remove(index),
                None => (self.key.clone(), Arc::default()),
            };
            let slot = Arc::clone(&entry.1);
            kept.push(entry);
            if kept.len() > MAX_KEPT {
                kept.remove(0);
            }
            slot
        };
        slot.get(max_age, || self.ask())
    }

    /// Signed in nowhere, omp ends at once in this mode, unless a model is
    /// named; then it lists its commands and no models.
    fn ask(&self) -> Result<Catalog, String> {
        for model in [&[] as &[&str], &["--model", "openai/gpt-5"]] {
            if let Some(catalog) = self.ask_with(model)? {
                return Ok(catalog);
            }
        }
        Err("the agent's omp ended without an answer".to_owned())
    }

    /// `None` when omp ended without an answer.
    fn ask_with(&self, model: &[&str]) -> Result<Option<Catalog>, String> {
        let mut command = crate::noninteractive_process::command(&self.key.program);
        command
            .args(&self.key.args)
            .args(["--mode", "rpc", "--no-session", "--no-extensions"])
            .args(model)
            .current_dir(&self.key.folder)
            .env_clear()
            .envs(self.env.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        crate::platform::configure_status_command(&mut command);
        let mut child = command
            .spawn()
            .map_err(|err| format!("could not start the agent's omp: {err}"))?;
        // Ends omp and what it started, on every way out.
        let group = crate::platform::StatusCommandGuard::from_std(&child);
        let answer = match (child.stdin.take(), child.stdout.take()) {
            (Some(stdin), Some(stdout)) => talk(&mut child, stdin, stdout),
            _ => Err("could not talk to the agent's omp".to_owned()),
        };
        match group {
            Ok(mut group) => group.terminate(),
            Err(_) => drop(child.kill()),
        }
        drop(child.wait());
        answer
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum MaxAge {
    /// Good enough to show.
    Fresh,
    /// However old, for finding a command that was listed before.
    Any,
    /// Asked a moment ago at most.
    Now,
}

/// One omp's last answer. Its lock is held while omp is asked, so that only
/// one is started at a time and the others take its answer.
#[derive(Default)]
struct Slot(Mutex<Option<Kept>>);

struct Kept {
    at: Instant,
    answer: Result<Arc<Catalog>, String>,
}

impl Slot {
    fn get(
        &self,
        max_age: MaxAge,
        ask: impl FnOnce() -> Result<Catalog, String>,
    ) -> Result<Arc<Catalog>, String> {
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(kept) = kept.as_ref() {
            let usable = kept
                .answer
                .as_ref()
                .is_ok_and(|catalog| !catalog.models.is_empty());
            let good = match max_age {
                MaxAge::Any if kept.answer.is_ok() => true,
                MaxAge::Fresh if usable => kept.at.elapsed() < FRESH,
                _ => kept.at.elapsed() < RETRY_AFTER,
            };
            if good {
                return kept.answer.clone();
            }
        }
        let answer = ask().map(Arc::new);
        *kept = Some(Kept {
            at: Instant::now(),
            answer: answer.clone(),
        });
        answer
    }
}

/// Sends both requests and waits for both answers, then lets omp leave.
/// `None` when omp ended before.
fn talk(
    child: &mut std::process::Child,
    mut stdin: std::process::ChildStdin,
    stdout: std::process::ChildStdout,
) -> Result<Option<Catalog>, String> {
    let deadline = Instant::now() + ASK_TIMEOUT;
    let (answers, answered) = mpsc::channel();
    crate::thread_spawn::spawn_named("herdr-omp-answers", move || {
        for line in BufReader::new(stdout.take(MAX_ANSWER_BYTES)).split(b'\n') {
            let Ok(line) = line else { break };
            let Ok(answer) = serde_json::from_slice::<Answer>(&line) else {
                continue;
            };
            if answer.kind == "response" && answers.send(answer).is_err() {
                break;
            }
        }
    })
    .map_err(|err| format!("could not listen to the agent's omp: {err}"))?;
    let requests = b"{\"id\":\"commands\",\"type\":\"get_available_commands\"}\n\
          {\"id\":\"models\",\"type\":\"get_available_models\"}\n";
    if stdin.write_all(requests).is_err() {
        return Ok(None);
    }
    let (mut commands, mut models) = (None, None);
    let (commands, models) = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let answer: Answer = match answered.recv_timeout(left) {
            Ok(answer) => answer,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(None),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err("the agent's omp did not say what it has".to_owned());
            }
        };
        let data = answer.data.filter(|_| answer.success).ok_or_else(|| {
            format!(
                "the agent's omp refused: {}",
                answer.error.as_deref().unwrap_or("no reason given")
            )
        })?;
        let unreadable = |err| format!("the agent's omp gave an unknown answer: {err}");
        match answer.id.as_deref() {
            Some("commands") => {
                commands = Some(serde_json::from_value::<OmpCommands>(data).map_err(unreadable)?);
            }
            Some("models") => {
                models = Some(serde_json::from_value::<OmpModels>(data).map_err(unreadable)?);
            }
            _ => {}
        }
        match (commands.take(), models.take()) {
            (Some(commands), Some(models)) => break (commands, models),
            rest => (commands, models) = rest,
        }
    };
    // omp ends by itself, and its helpers with it, when its input closes.
    drop(stdin);
    let leave = Instant::now() + LEAVE_TIMEOUT;
    while matches!(child.try_wait(), Ok(None)) && Instant::now() < leave {
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(Some(Catalog::new(commands, models)))
}

#[derive(serde::Deserialize)]
struct Answer {
    #[serde(rename = "type")]
    kind: String,
    id: Option<String>,
    #[serde(default)]
    success: bool,
    data: Option<serde_json::Value>,
    error: Option<String>,
}

/// The arguments the second omp needs from the agent's command line: the
/// profile, which decides its settings and accounts; and the script, when the
/// program only runs one.
fn own_args(program: &Path, argv: &[String]) -> Option<(Vec<OsString>, Option<PathBuf>)> {
    let mut args = argv.iter().skip(1);
    let runs_script = program
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| matches!(name, "bun" | "node"));
    let script = if runs_script {
        Some(PathBuf::from(
            args.find(|arg| !arg.starts_with('-') && *arg != "run")?,
        ))
    } else {
        None
    };
    let mut own = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--profile" {
            own.extend([arg.into(), args.next()?.into()]);
        } else if arg.starts_with("--profile=") {
            own.push(arg.into());
        }
    }
    Some((own, script))
}

/// The agent's environment without what ties it to its herdr pane, or the
/// server's own when it cannot be read.
fn agent_env(environ: &[u8]) -> Vec<(OsString, OsString)> {
    let agents: Vec<(OsString, OsString)> = environ
        .split(|byte| *byte == 0)
        .filter_map(|record| {
            let equals = record.iter().position(|byte| *byte == b'=')?;
            Some((
                OsString::from_vec(record[..equals].to_vec()),
                OsString::from_vec(record[equals + 1..].to_vec()),
            ))
        })
        .collect();
    let all = if agents.is_empty() {
        std::env::vars_os().collect()
    } else {
        agents
    };
    all.into_iter()
        .filter(|(name, _)| !name.as_bytes().starts_with(b"HERDR_"))
        .collect()
}

/// Accounts share `HOME` and differ in another variable, so every one counts
/// but those a shell counts up or changes by itself.
fn env_hash(env: &[(OsString, OsString)]) -> u64 {
    let mut kept: Vec<_> = env
        .iter()
        .filter(|(name, _)| !matches!(name.to_str(), Some("_" | "OLDPWD" | "PWD" | "SHLVL")))
        .collect();
    kept.sort_unstable();
    let mut hasher = DefaultHasher::new();
    kept.hash(&mut hasher);
    hasher.finish()
}

#[cfg(test)]
#[path = "omp_tests.rs"]
mod tests;
