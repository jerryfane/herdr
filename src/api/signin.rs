//! `agent.signin.*` (herdr#1320): sign an omp agent in without its terminal.
//!
//! Herdr runs omp's own login as a child process, with the environment of the
//! agent, and turns what it prints into a small state. omp stores the login;
//! the running agent notices it through its integration. What the user submits
//! goes to the login's stdin only.
//!
//! Runs on the API connection thread. One sign-in runs at a time: the logins
//! listen on fixed local ports, so a second one would fail.

mod output;
#[cfg(test)]
mod tests;

use std::ffi::{OsStr, OsString};
use std::io::{PipeReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use self::output::Screen;
use crate::api::schema::{
    AgentInfo, AgentSignin, AgentSigninError, AgentSigninErrorCode, AgentSigninInputKind,
    AgentSigninKind, AgentSigninProvider, AgentSigninState, AgentTarget, ErrorBody, ErrorResponse,
    Method, PaneProcessInfo, PaneProcessInfoParams, Request, ResponseResult, SuccessResponse,
};
use crate::api::server::{dispatch_to_app_outcome, DispatchOutcome, APP_RESPONSE_TIMEOUT};
use crate::api::ApiRequestSender;

/// A browser sign-in with two-factor takes minutes; an abandoned one must not
/// keep its port.
const LIFETIME: Duration = Duration::from_secs(15 * 60);
/// How long a start waits for the first thing to show.
const START_WAIT: Duration = Duration::from_secs(20);
/// A login asks for its input right after the address. One that asks for
/// nothing is answered after this pause.
const SETTLE: Duration = Duration::from_millis(1500);
/// How long a submit waits for the provider's verdict.
const SUBMIT_WAIT: Duration = Duration::from_secs(10);
/// How long a new sign-in waits for the one it replaces to free its port.
const REPLACE_WAIT: Duration = Duration::from_secs(3);
/// The login prints a few lines. More than this is not a login.
const OUTPUT_LIMIT: usize = 256 * 1024;
/// Google's lightweight models endpoint, used to reject a mistyped API key
/// before omp stores it unverified.
const GOOGLE_MODELS_URL: &str =
    "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1";
/// Upper bound on Google's response body plus the status line.
const GOOGLE_RESPONSE_LIMIT: u64 = 64 * 1024;

/// The choices to show first, and how they go.
const SUGGESTED: &[(&str, AgentSigninKind)] = &[
    ("anthropic", AgentSigninKind::Browser),
    ("openai-codex-device", AgentSigninKind::Code),
    ("openai-codex", AgentSigninKind::Browser),
    ("google", AgentSigninKind::Key),
    ("openrouter", AgentSigninKind::Browser),
    ("github-copilot", AgentSigninKind::Code),
];
/// The services known to go another way than by an API key (omp 18.0 to 19.9).
/// omp lists only their ids and names. Most new ones take a key, so that is
/// the answer for any other; a running sign-in shows what it really needs.
const OTHER_KINDS: &[(&str, AgentSigninKind)] = &[
    ("anthropic-long-lived", AgentSigninKind::Browser),
    ("antigravity-cli", AgentSigninKind::Browser),
    ("cursor", AgentSigninKind::Browser),
    ("devin", AgentSigninKind::Browser),
    ("devin-cli", AgentSigninKind::Browser),
    ("devin-windsurf", AgentSigninKind::Browser),
    ("fireworks-nexus", AgentSigninKind::Browser),
    ("gitlab-duo", AgentSigninKind::Browser),
    ("gitlab-duo-agent", AgentSigninKind::Browser),
    ("google-ai-ultra", AgentSigninKind::Browser),
    ("google-antigravity", AgentSigninKind::Browser),
    ("google-gemini-cli", AgentSigninKind::Browser),
    ("mistral", AgentSigninKind::Browser),
    ("perplexity", AgentSigninKind::Browser),
    ("snowflake", AgentSigninKind::Browser),
    ("stencil", AgentSigninKind::Browser),
    ("zai-coding-plan", AgentSigninKind::Browser),
    ("kilo", AgentSigninKind::Code),
    ("kimi-code", AgentSigninKind::Code),
    ("kimi-code-global", AgentSigninKind::Code),
    ("kiro", AgentSigninKind::Code),
    ("muse-code", AgentSigninKind::Code),
    ("xai-oauth", AgentSigninKind::Code),
];

static CURRENT: LazyLock<Mutex<Option<Arc<Session>>>> = LazyLock::new(Default::default);

/// Answers one `agent.signin.*` request.
pub(super) fn handle(request_id: String, method: Method, api_tx: &ApiRequestSender) -> String {
    let result = match method {
        Method::AgentSigninOptions(params) => omp_agent(&params.target, api_tx)
            .and_then(|agent| Login::of(&agent, api_tx))
            .and_then(|login| login.providers())
            .map(|providers| ResponseResult::AgentSigninOptions { providers }),
        Method::AgentSigninStart(params) => omp_agent(&params.target, api_tx).and_then(|agent| {
            let login = Login::of(&agent, api_tx)?;
            start(&login, agent.terminal_id, params.provider).map(signin_result)
        }),
        Method::AgentSigninSubmit(params) => omp_agent(&params.target, api_tx)
            .and_then(|agent| running(&agent.terminal_id, &params.signin_id))
            .and_then(|session| session.submit(&params.value.0))
            .map(signin_result),
        Method::AgentSigninStatus(params) => {
            omp_agent(&params.target, api_tx).map(|agent| ResponseResult::AgentSignin {
                signin: lock(&CURRENT)
                    .as_ref()
                    .filter(|session| session.terminal_id == agent.terminal_id)
                    .map(|session| session.view()),
            })
        }
        Method::AgentSigninCancel(params) => omp_agent(&params.target, api_tx)
            .and_then(|agent| running(&agent.terminal_id, &params.signin_id))
            .map(|session| {
                session.stop(AgentSigninErrorCode::Cancelled);
                session.wait(Instant::now() + REPLACE_WAIT, |_| false);
                signin_result(session.view())
            }),
        _ => Err(error("invalid_request", "not a sign-in method")),
    };
    match result {
        Ok(result) => serde_json::to_string(&SuccessResponse {
            id: request_id,
            result,
        }),
        Err(error) => serde_json::to_string(&ErrorResponse {
            id: request_id,
            error,
        }),
    }
    .unwrap_or_default()
}

fn signin_result(signin: AgentSignin) -> ResponseResult {
    ResponseResult::AgentSignin {
        signin: Some(signin),
    }
}

fn error(code: &str, message: impl Into<String>) -> ErrorBody {
    ErrorBody {
        code: code.to_owned(),
        message: message.into(),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn ask_app(method: Method, api_tx: &ApiRequestSender) -> Result<ResponseResult, ErrorBody> {
    let request = Request {
        id: "agent-signin".to_owned(),
        method,
    };
    let response = match dispatch_to_app_outcome(request, api_tx, Some(APP_RESPONSE_TIMEOUT)) {
        DispatchOutcome::Response(response) => response,
        DispatchOutcome::NotSent(_)
        | DispatchOutcome::TimedOut(_)
        | DispatchOutcome::Disconnected => {
            return Err(error("server_unavailable", "the server did not answer"));
        }
    };
    match serde_json::from_str::<SuccessResponse>(&response) {
        Ok(response) => Ok(response.result),
        Err(_) => Err(serde_json::from_str::<ErrorResponse>(&response)
            .map(|response| response.error)
            .unwrap_or_else(|_| error("server_unavailable", "the server did not answer"))),
    }
}

fn omp_agent(target: &str, api_tx: &ApiRequestSender) -> Result<AgentInfo, ErrorBody> {
    let target = AgentTarget {
        target: target.to_owned(),
    };
    match ask_app(Method::AgentGet(target), api_tx)? {
        ResponseResult::AgentInfo { agent } if agent.agent.as_deref() == Some("omp") => Ok(agent),
        ResponseResult::AgentInfo { .. } => Err(error(
            "signin_unsupported",
            "only omp agents can be signed in this way",
        )),
        _ => Err(error("server_unavailable", "the server did not answer")),
    }
}

/// How to run omp for one agent: the same program with the same environment, so
/// the login lands in the store this agent reads.
struct Login {
    program: PathBuf,
    env: Vec<(OsString, OsString)>,
    cwd: Option<PathBuf>,
}

impl Login {
    fn of(agent: &AgentInfo, api_tx: &ApiRequestSender) -> Result<Self, ErrorBody> {
        let params = PaneProcessInfoParams {
            pane_id: Some(agent.pane_id.clone()),
        };
        match ask_app(Method::PaneProcessInfo(params), api_tx)? {
            ResponseResult::PaneProcessInfo { process_info } => Self::in_pane(&process_info),
            _ => Err(error("server_unavailable", "the server did not answer")),
        }
    }

    fn in_pane(info: &PaneProcessInfo) -> Result<Self, ErrorBody> {
        let is_omp = |text: &str| Path::new(text).file_stem() == Some(OsStr::new("omp"));
        let process = info
            .foreground_processes
            .iter()
            .find(|process| {
                is_omp(&process.name)
                    || process
                        .argv
                        .iter()
                        .flatten()
                        .take(2)
                        .any(|arg| is_omp(arg.as_str()))
            })
            .ok_or_else(|| error("agent_not_running", "omp does not run in this pane"))?;
        // Inside WSL the environment of an agent process is off limits; the
        // shell it was started from has the same homes.
        let env = crate::platform::process_environment(process.pid)
            .or_else(|| {
                info.shell_pid
                    .and_then(crate::platform::process_environment)
            })
            .ok_or_else(|| {
                error(
                    "signin_unavailable",
                    "the environment of this agent cannot be read",
                )
            })?;
        let program = process
            .argv
            .iter()
            .flatten()
            .take(2)
            .map(PathBuf::from)
            .find(|path| path.is_absolute() && is_omp(&path.to_string_lossy()))
            .unwrap_or_else(|| PathBuf::from("omp"));
        Ok(Self {
            program,
            env,
            cwd: process
                .cwd
                .as_ref()
                .map(PathBuf::from)
                .filter(|cwd| cwd.is_dir()),
        })
    }

    fn command(&self, args: &[&str]) -> Command {
        /// The pane's identity, which is the agent's own, and the variables a
        /// Linux browser launcher looks for: the browser belongs on the user's
        /// device, not on the server.
        const LEFT_OUT: &[&str] = &[
            crate::HERDR_ENV_VAR,
            "HERDR_PANE_ID",
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XDG_CURRENT_DESKTOP",
            "DESKTOP_SESSION",
        ];
        let mut command = Command::new(&self.program);
        crate::platform::configure_background_command(&mut command);
        command
            .args(args)
            .env_clear()
            .envs(
                self.env
                    .iter()
                    .filter(|(key, _)| !LEFT_OUT.iter().any(|name| key == name))
                    .map(|(key, value)| (key, value)),
            )
            .env("BROWSER", "true")
            .env("NO_COLOR", "1");
        if let Some(cwd) = &self.cwd {
            command.current_dir(cwd);
        }
        command
    }

    /// Runs a short omp command and returns what it printed.
    fn read(&self, args: &[&str]) -> Result<Vec<u8>, ErrorBody> {
        let output = self
            .command(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(cannot_run)?;
        if !output.status.success() {
            return Err(error("signin_unavailable", "omp cannot list its logins"));
        }
        Ok(output.stdout)
    }

    fn providers(&self) -> Result<Vec<AgentSigninProvider>, ErrorBody> {
        #[derive(serde::Deserialize)]
        struct Listed {
            id: String,
            name: String,
        }
        let listed: Vec<Listed> =
            serde_json::from_slice(&self.read(&["auth-broker", "list", "--json"])?)
                .map_err(|_| error("signin_unavailable", "omp cannot list its logins"))?;
        let mut providers: Vec<_> = listed
            .into_iter()
            .map(|Listed { id, name }| {
                let kind_in = |table: &[(&str, AgentSigninKind)]| {
                    table
                        .iter()
                        .find(|(known, _)| *known == id)
                        .map(|(_, kind)| *kind)
                };
                let suggested = kind_in(SUGGESTED);
                AgentSigninProvider {
                    kind: suggested
                        .or_else(|| kind_in(OTHER_KINDS))
                        .unwrap_or(AgentSigninKind::Key),
                    suggested: suggested.is_some(),
                    id,
                    name,
                }
            })
            .collect();
        providers.sort_by_key(|provider| {
            SUGGESTED
                .iter()
                .position(|(known, _)| *known == provider.id)
                .unwrap_or(SUGGESTED.len())
        });
        Ok(providers)
    }

    /// `omp auth-broker login` writes to this machine's store and opens no
    /// browser. With a remote credential broker the agent does not read that
    /// store; `omp login` asks the broker instead.
    fn login_args(&self, provider: &str) -> Vec<String> {
        #[derive(serde::Deserialize)]
        struct Setting {
            value: Option<serde_json::Value>,
        }
        let configured = self
            .env
            .iter()
            .any(|(key, value)| key == "OMP_AUTH_BROKER_URL" && !value.is_empty())
            || self
                .read(&["config", "get", "auth.broker.url", "--json"])
                .ok()
                .and_then(|json| serde_json::from_slice::<Setting>(&json).ok())
                .and_then(|setting| setting.value)
                .is_some_and(|value| value.as_str().is_some_and(|url| !url.is_empty()));
        let words: &[&str] = if configured {
            &["login"]
        } else {
            &["auth-broker", "login"]
        };
        words
            .iter()
            .copied()
            .chain([provider])
            .map(str::to_owned)
            .collect()
    }
}

fn cannot_run(err: std::io::Error) -> ErrorBody {
    error(
        "signin_unavailable",
        format!("omp cannot be started: {}", err.kind()),
    )
}

fn start(login: &Login, terminal_id: String, provider: String) -> Result<AgentSignin, ErrorBody> {
    if !login.providers()?.iter().any(|known| known.id == provider) {
        return Err(error("unknown_provider", "omp has no login for this name"));
    }
    let args = login.login_args(&provider);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let session = {
        let mut current = lock(&CURRENT);
        if let Some(previous) = current.take() {
            previous.stop(AgentSigninErrorCode::Cancelled);
            previous.wait(Instant::now() + REPLACE_WAIT, |_| false);
        }
        let session = Session::spawn(login.command(&args), terminal_id, provider)?;
        *current = Some(Arc::clone(&session));
        session
    };
    let limit = Instant::now() + START_WAIT;
    session.wait(limit, |screen| {
        screen.url.is_some() || screen.input.is_some()
    });
    session.wait(limit.min(Instant::now() + SETTLE), |screen| {
        screen.input.is_some() || screen.user_code.is_some()
    });
    Ok(session.view())
}

fn running(terminal_id: &str, signin_id: &str) -> Result<Arc<Session>, ErrorBody> {
    lock(&CURRENT)
        .as_ref()
        .filter(|session| session.terminal_id == terminal_id && session.id == signin_id)
        .cloned()
        .ok_or_else(|| error("signin_not_found", "this sign-in does not run any more"))
}

/// One running or finished login.
struct Session {
    id: String,
    terminal_id: String,
    provider: String,
    child: Mutex<Child>,
    progress: Mutex<Progress>,
    changed: Condvar,
}

struct Progress {
    stdin: Option<ChildStdin>,
    output: Vec<u8>,
    /// Where the output after the last submitted input starts.
    answered: usize,
    /// Kept until the login ends, to take them out of its error text.
    submitted: Vec<String>,
    stopped: Option<AgentSigninErrorCode>,
    outcome: Option<Result<(), AgentSigninError>>,
}

impl Session {
    fn spawn(
        mut command: Command,
        terminal_id: String,
        provider: String,
    ) -> Result<Arc<Self>, ErrorBody> {
        let (reader, writer) = std::io::pipe().map_err(cannot_run)?;
        command
            .stdin(Stdio::piped())
            .stdout(writer.try_clone().map_err(cannot_run)?)
            .stderr(writer);
        let mut child = command.spawn().map_err(cannot_run)?;
        // The command holds the pipe's write ends; the reader ends with the login.
        drop(command);
        let stdin = child.stdin.take();
        let started = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let session = Arc::new(Self {
            id: format!("signin-{:x}", started.as_nanos()),
            terminal_id,
            provider,
            child: Mutex::new(child),
            progress: Mutex::new(Progress {
                stdin,
                output: Vec::new(),
                answered: 0,
                submitted: Vec::new(),
                stopped: None,
                outcome: None,
            }),
            changed: Condvar::new(),
        });
        let reading = Arc::clone(&session);
        let expiring = Arc::clone(&session);
        crate::thread_spawn::spawn_named("herdr-signin-read", move || reading.follow(reader))
            .and_then(|_| {
                crate::thread_spawn::spawn_named("herdr-signin-end", move || {
                    expiring.wait(Instant::now() + LIFETIME, |_| false);
                    expiring.stop(AgentSigninErrorCode::Expired);
                })
            })
            .map_err(|err| {
                // Without both threads nobody would end or collect the login.
                let mut child = lock(&session.child);
                let _ = child.kill();
                let _ = child.wait();
                cannot_run(err)
            })?;
        Ok(session)
    }

    /// Collects the output until the login ends, then settles the outcome.
    fn follow(&self, mut reader: PipeReader) {
        let mut chunk = [0_u8; 4096];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(length) => {
                    let mut progress = lock(&self.progress);
                    if progress.output.len() + length > OUTPUT_LIMIT {
                        drop(progress);
                        self.stop(AgentSigninErrorCode::Failed);
                        break;
                    }
                    progress.output.extend_from_slice(&chunk[..length]);
                    self.changed.notify_all();
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = lock(&self.child).wait();
        let mut progress = lock(&self.progress);
        let output = std::mem::take(&mut progress.output);
        let submitted = std::mem::take(&mut progress.submitted);
        let text = String::from_utf8_lossy(&output);
        progress.outcome = Some(if output::is_stored(&text) {
            Ok(())
        } else {
            Err(match progress.stopped {
                Some(code) => AgentSigninError { code, detail: None },
                None => AgentSigninError {
                    code: if submitted.is_empty() {
                        AgentSigninErrorCode::Failed
                    } else {
                        AgentSigninErrorCode::Rejected
                    },
                    detail: output::failure(&text, &submitted),
                },
            })
        });
        progress.stdin = None;
        progress.answered = 0;
        self.changed.notify_all();
    }

    /// Ends a login that still runs.
    fn stop(&self, code: AgentSigninErrorCode) {
        {
            let mut progress = lock(&self.progress);
            if progress.outcome.is_some() {
                return;
            }
            progress.stopped.get_or_insert(code);
        }
        let _ = lock(&self.child).kill();
    }

    /// Waits until the login ended, `ready` holds or `limit` passed.
    fn wait(&self, limit: Instant, ready: impl Fn(&Screen) -> bool) {
        let mut progress = lock(&self.progress);
        while progress.outcome.is_none() && !ready(&progress.screen()) {
            let left = limit.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            progress = self
                .changed
                .wait_timeout(progress, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn submit(&self, value: &str) -> Result<AgentSignin, ErrorBody> {
        self.submit_with(value, crate::noninteractive_process::curl_command)
    }

    fn submit_with(
        &self,
        value: &str,
        curl: impl FnOnce() -> Command,
    ) -> Result<AgentSignin, ErrorBody> {
        let value = value.trim();
        if value.chars().any(char::is_control) {
            return Err(error("invalid_request", "value must be one line of text"));
        }
        let check_google = {
            let progress = lock(&self.progress);
            let asked = match (&progress.outcome, progress.stopped) {
                (None, None) => progress.screen().input,
                _ => None,
            };
            let Some(asked) = asked else {
                return Err(error(
                    "signin_input_not_expected",
                    "the sign-in asks for nothing right now",
                ));
            };
            self.provider == "google"
                && asked.kind == AgentSigninInputKind::Key
                && !value.is_empty()
        };
        if check_google && google_key_refused(value, curl()) {
            let stop = {
                let mut progress = lock(&self.progress);
                if progress.outcome.is_some() || progress.stopped.is_some() {
                    false
                } else {
                    progress.stopped = Some(AgentSigninErrorCode::Rejected);
                    true
                }
            };
            if stop {
                let _ = lock(&self.child).kill();
                self.wait(Instant::now() + REPLACE_WAIT, |_| false);
            }
            return Ok(self.view());
        }
        {
            let mut progress = lock(&self.progress);
            if check_google && (progress.outcome.is_some() || progress.stopped.is_some()) {
                return Ok(self.view());
            }
            let is_asked = progress.outcome.is_none()
                && progress.stopped.is_none()
                && progress.screen().input.is_some();
            if !is_asked {
                return Err(error(
                    "signin_input_not_expected",
                    "the sign-in asks for nothing right now",
                ));
            }
            // Whether the question has a default is omp's to say.
            if !value.is_empty() {
                progress.submitted.push(value.to_owned());
            }
            // A terminal shows the line break the user types; a pipe does not,
            // and what omp prints next would continue the question's line.
            progress.output.push(b'\n');
            progress.answered = progress.output.len();
            let written = progress
                .stdin
                .as_mut()
                .map(|stdin| stdin.write_all(format!("{value}\n").as_bytes()));
            if !matches!(written, Some(Ok(()))) {
                return Err(error(
                    "signin_not_found",
                    "this sign-in does not run any more",
                ));
            }
        }
        self.wait(Instant::now() + SUBMIT_WAIT, |screen| {
            screen.input.is_some()
        });
        Ok(self.view())
    }

    fn view(&self) -> AgentSignin {
        let progress = lock(&self.progress);
        let mut signin = AgentSignin {
            id: self.id.clone(),
            provider: self.provider.clone(),
            state: AgentSigninState::Done,
            url: None,
            user_code: None,
            input: None,
            callback: None,
            error: None,
        };
        match &progress.outcome {
            Some(Ok(())) => {}
            Some(Err(error)) => {
                signin.state = AgentSigninState::Failed;
                signin.error = Some(error.clone());
            }
            None => {
                let screen = progress.screen();
                signin.state = if screen.input.is_some() || screen.page_is_next {
                    AgentSigninState::Waiting
                } else {
                    AgentSigninState::Working
                };
                signin.callback = screen.url.as_deref().and_then(output::callback);
                signin.url = screen.url;
                signin.user_code = screen.user_code;
                signin.input = screen.input;
            }
        }
        signin
    }
}

impl Progress {
    fn screen(&self) -> Screen {
        Screen::read(
            &String::from_utf8_lossy(&self.output[..self.answered]),
            &String::from_utf8_lossy(&self.output[self.answered..]),
        )
    }
}

/// Asks Google once whether `api_key` is definitely refused. Passes the key on
/// curl's stdin config only, never on argv or in a file.
fn google_key_refused(api_key: &str, mut command: Command) -> bool {
    let quote = |text: &str| {
        let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    };
    let config = format!(
        "url = {}\nheader = {}\n",
        quote(GOOGLE_MODELS_URL),
        quote(&format!("x-goog-api-key: {api_key}")),
    );
    let Ok(mut child) = command
        .args([
            "-s",
            "--connect-timeout",
            "3",
            "--max-time",
            "5",
            "-w",
            "\n%{http_code}",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    {
        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return false;
        };
        if stdin.write_all(config.as_bytes()).is_err() {
            drop(stdin);
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
    }
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return false;
    };
    let mut bytes = Vec::new();
    if stdout
        .take(GOOGLE_RESPONSE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > GOOGLE_RESPONSE_LIMIT
    {
        let _ = child.kill();
        let _ = child.wait();
        return false;
    }
    let _ = child.wait();
    let text = String::from_utf8_lossy(&bytes);
    let trimmed = text.trim_end();
    let (body, status) = match trimmed.rsplit_once('\n') {
        Some((body, status)) => (body, status.trim()),
        None => ("", trimmed),
    };
    let Ok(status) = status.parse::<u16>() else {
        return false;
    };
    google_key_is_refused(status, body)
}

/// Only a definite refusal from Google counts as a wrong key.
fn google_key_is_refused(status: u16, body: &str) -> bool {
    if status == 401 {
        return true;
    }
    if status != 400 {
        return false;
    }
    let Ok(json) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    json.get("error")
        .and_then(|err| err.get("details"))
        .and_then(serde_json::Value::as_array)
        .is_some_and(|details| {
            details.iter().any(|detail| {
                detail.get("reason").and_then(serde_json::Value::as_str) == Some("API_KEY_INVALID")
            })
        })
}
