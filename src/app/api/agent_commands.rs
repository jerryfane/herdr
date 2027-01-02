//! `agent.commands.list` and `agent.commands.run`: an omp agent's own slash
//! commands, for clients that show a menu of them instead of a terminal.
//!
//! The list comes from a second omp that only answers what it has
//! ([`omp`]); a command is typed into the agent's terminal like a prompt, and
//! its answer is read from the screen ([`screen`]). Both take seconds, so they
//! run on a worker thread; the app loop only finds the agent and checks that
//! it can take input. A command is no message: nothing is logged or marked.

mod catalog;
mod omp;
mod screen;

use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;

use super::responses::{encode_error, encode_error_body, encode_success};
use crate::api::schema::{
    AgentCommandKind, AgentCommandRunStatus, AgentCommandsListParams, AgentCommandsRunParams,
    AgentModelChoice, AgentPromptParams, Method, Request, ResponseResult,
};
use crate::app::App;
use crate::detect::Agent;
use omp::{MaxAge, Omp};
use screen::{Input, Outcome, Screen, Watch};

const UNAVAILABLE: &str = "agent_commands_unavailable";
const NOT_READY: &str = "agent_not_ready";
const MAX_COMMAND_CHARS: usize = 4000;
/// How long a run waits for the command's answer on the screen.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(5);
const SCREEN_POLL: Duration = Duration::from_millis(100);
/// How long the input line gets to show as free: omp may be in the middle of
/// drawing it.
const FREE_INPUT_WAIT: Duration = Duration::from_millis(300);
/// How long the terminal gets to take the typed command.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

type Frames = Arc<dyn Fn() -> Option<crate::pane::InputFrame> + Send + Sync>;
type Check = Arc<dyn Fn() -> bool + Send + Sync>;

/// Why a request failed: an error code and what to tell.
#[derive(Debug, Clone)]
struct Refusal {
    code: &'static str,
    message: String,
    lasts: Lasts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lasts {
    /// The same request may work a moment later.
    ForNow,
    /// This run of the agent will refuse it every time.
    ForGood,
}

impl Refusal {
    fn for_now(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            lasts: Lasts::ForNow,
        }
    }

    fn for_good(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            lasts: Lasts::ForGood,
            ..Self::for_now(code, message)
        }
    }

    fn not_ready(message: &str) -> Self {
        Self::for_now(NOT_READY, message)
    }
}

impl App {
    /// Answers `agent.commands.list` and `agent.commands.run` from a worker
    /// thread.
    pub(crate) fn handle_deferred_agent_commands_request(
        &mut self,
        request: Request,
        respond_to: Sender<String>,
    ) {
        let id = request.id;
        let job = match request.method {
            Method::AgentCommandsList(params) => self.list_job(&id, &params).map(Job::List),
            Method::AgentCommandsRun(params) => {
                self.run_job(&id, params).map(|job| Job::Run(Box::new(job)))
            }
            _ => return,
        };
        let job = match job {
            Ok(job) => job,
            Err(response) => {
                drop(respond_to.send(response));
                return;
            }
        };
        let reply = (id.clone(), respond_to.clone());
        let spawned = crate::thread_spawn::spawn_named("herdr-agent-commands", move || {
            let result = match job {
                Job::List(job) => job.work(),
                Job::Run(job) => job.work(),
            };
            let (id, respond_to) = reply;
            drop(respond_to.send(match result {
                Ok(result) => encode_success(id, result),
                Err(refusal) => encode_error(id, refusal.code, refusal.message),
            }));
        });
        if let Err(err) = spawned {
            drop(respond_to.send(encode_error(id, UNAVAILABLE, err.to_string())));
        }
    }

    /// Runs one of omp's own commands for herdr itself, with the same checks
    /// and one more: an omp that may be another version than the one on disk
    /// gets nothing, as it could take the command for a prompt.
    /// `false`: the agent cannot take it now. Otherwise `ended` hears on a
    /// worker thread whether it makes sense to try again.
    pub(in crate::app) fn run_omp_command(
        &mut self,
        pane_id: String,
        command: &'static str,
        ended: impl FnOnce(bool) + Send + 'static,
    ) -> bool {
        let params = AgentCommandsRunParams {
            target: pane_id,
            command: command.to_owned(),
        };
        let Ok(mut job) = self.run_job(command, params) else {
            return false;
        };
        job.only_same_version = true;
        let spawned = crate::thread_spawn::spawn_named("herdr-agent-commands", move || {
            ended(match job.work() {
                Ok(_) => false,
                Err(refusal) => {
                    let try_again = refusal.lasts == Lasts::ForNow;
                    if !try_again {
                        tracing::info!(
                            command,
                            reason = refusal.message,
                            "omp cannot run a command"
                        );
                    }
                    try_again
                }
            });
        });
        spawned.is_ok()
    }

    fn list_job(&self, id: &str, params: &AgentCommandsListParams) -> Result<ListJob, String> {
        let resolved = self
            .resolve_agent_target(&params.target)
            .map_err(|err| encode_error_body(id.to_owned(), self.agent_target_error_body(err)))?;
        let agent = self.agent_info(resolved.ws_idx, resolved.pane_id);
        let agent = agent.filter(|agent| agent.agent.as_deref() == Some("omp"));
        let shell_pid = self
            .lookup_runtime_sender(resolved.ws_idx, resolved.pane_id)
            .and_then(|runtime| runtime.child_pid());
        match (agent, shell_pid) {
            (Some(agent), Some(shell_pid)) => Ok(ListJob {
                shell_pid,
                session: crate::api::answer::omp_session_path(&agent),
            }),
            (None, _) => Err(no_commands(id.to_owned())),
            (Some(_), None) => Err(encode_error(
                id.to_owned(),
                UNAVAILABLE,
                "the agent is not running",
            )),
        }
    }

    /// The same checks as `agent.prompt`, before anything is written.
    fn run_job(&mut self, id: &str, params: AgentCommandsRunParams) -> Result<RunJob, String> {
        let AgentCommandsRunParams { target, command } = params;
        let command = command.trim_end();
        if !command.starts_with('/')
            || command.chars().any(char::is_control)
            || command.chars().count() > MAX_COMMAND_CHARS
        {
            return Err(encode_error(
                id.to_owned(),
                "invalid_params",
                format!("command must be one line of at most {MAX_COMMAND_CHARS} characters that starts with /"),
            ));
        }
        self.drain_direct_input_meta_at_api_boundary();
        let prompt = AgentPromptParams {
            target,
            text: command.to_owned(),
            wait: None,
            input_source: None,
            guest_prompt: None,
            expected_occupant: None,
        };
        let terminal_id = self.resolve_agent_prompt_terminal(id, &prompt)?;
        let terminal = self.state.terminals.get(&terminal_id);
        let label = terminal.and_then(|terminal| terminal.effective_agent_label());
        if label.is_some_and(|label| label != "omp") {
            return Err(no_commands(id.to_owned()));
        }
        self.wake_pane_for_writer(&terminal_id, Instant::now())
            .map_err(|blocked| encode_error(id.to_owned(), blocked.code, blocked.message))?;
        let asks = self
            .state
            .terminals
            .get(&terminal_id)
            .is_some_and(|terminal| {
                terminal.input_pending
                    || (terminal.state == crate::detect::AgentState::Blocked
                        && terminal.provider_wait().is_none())
            });
        if asks {
            return Err(encode_error(
                id.to_owned(),
                "agent_not_ready",
                "the agent waits for an answer in its terminal",
            ));
        }
        let terminal = terminal_id.to_string();
        let valid = self.validate_resolved_agent_prompt(id.to_owned(), &prompt, terminal_id)?;
        if valid.expected_agent != Agent::Omp {
            return Err(no_commands(id.to_owned()));
        }
        let gone = || {
            encode_error(
                id.to_owned(),
                UNAVAILABLE,
                "the agent's terminal is not running",
            )
        };
        let runtime = self
            .lookup_runtime_sender(valid.ws_idx, valid.pane_id)
            .ok_or_else(gone)?;
        let shell_pid = runtime.child_pid().ok_or_else(gone)?;
        let group = crate::app::agents::capture_occupant_group(runtime);
        let (typed, enter) = crate::app::api_helpers::encode_prepared_submission_parts(
            runtime,
            &valid.sanitized_text,
        );
        // A program that asked for focus reports expects one before input.
        let mut text = Vec::new();
        if runtime.focus_reporting_enabled() {
            text = crate::ghostty::encode_focus(crate::ghostty::FocusEvent::Gained)
                .map_err(|err| encode_error(id.to_owned(), UNAVAILABLE, err.to_string()))?;
        }
        text.extend(typed);
        Ok(RunJob {
            command: command.to_owned(),
            terminal,
            shell_pid,
            session: crate::api::answer::omp_session_path(&valid.agent),
            input: runtime.direct_input_handle(),
            frames: runtime.input_frame_sampler().into(),
            same_agent: crate::app::agents::runtime_agent_guard(runtime, Agent::Omp, group).into(),
            text,
            enter,
            delay: super::agents::agent_prompt_submit_delay(command),
            only_same_version: false,
        })
    }
}

fn no_commands(id: String) -> String {
    encode_error(
        id,
        UNAVAILABLE,
        "this agent has no commands herdrup can list",
    )
}

enum Job {
    List(ListJob),
    Run(Box<RunJob>),
}

struct ListJob {
    shell_pid: u32,
    session: Option<PathBuf>,
}

impl ListJob {
    fn work(self) -> Result<ResponseResult, Refusal> {
        let catalog = omp_of(self.shell_pid)?.catalog(MaxAge::Fresh)?;
        let session = session_file(self.session);
        Ok(ResponseResult::AgentCommands {
            commands: catalog.commands.clone(),
            models: catalog.models.clone(),
            current: in_use(session.as_deref()).choice,
            signed_in: !catalog.models.is_empty(),
        })
    }
}

fn omp_of(shell_pid: u32) -> Result<Omp, Refusal> {
    Omp::in_pane(shell_pid).ok_or_else(omp_not_seen)
}

fn omp_not_seen() -> Refusal {
    Refusal::for_now(
        UNAVAILABLE,
        "herdrup does not see the agent's omp right now",
    )
}

struct RunJob {
    command: String,
    terminal: String,
    shell_pid: u32,
    session: Option<PathBuf>,
    input: crate::pane::DirectInputHandle,
    frames: Frames,
    /// Whether the terminal still runs the agent that was checked.
    same_agent: Check,
    text: Vec<u8>,
    enter: Vec<u8>,
    delay: Duration,
    /// Type nothing unless the omp that runs is the version that was asked.
    only_same_version: bool,
}

impl RunJob {
    fn work(mut self) -> Result<ResponseResult, Refusal> {
        let _turn = Turn::take(&self.terminal)
            .ok_or_else(|| Refusal::not_ready("another command is running in this agent"))?;
        let (kind, argument) = self.look_up()?;
        let session = session_file(self.session.take());
        let asks = session
            .as_deref()
            .and_then(|session| crate::agent_transcript::pending_ask(session).ok()?)
            .is_some();
        if asks {
            return Err(Refusal::not_ready("the agent waits for an answer"));
        }
        let before = self.free_input()?;
        self.submit()?;
        let (status, output) = match self.watch(&before, kind, &argument, session.as_deref()) {
            Outcome::Done(output) => (AgentCommandRunStatus::Done, output),
            Outcome::Window => (AgentCommandRunStatus::Window, None),
            Outcome::Sent => (AgentCommandRunStatus::Sent, None),
        };
        Ok(ResponseResult::AgentCommandRun {
            status,
            output,
            current: in_use(session.as_deref()).choice,
        })
    }

    /// What kind of command this is, and its argument.
    fn look_up(&self) -> Result<(AgentCommandKind, String), Refusal> {
        for max_age in [MaxAge::Any, MaxAge::Now] {
            let omp = omp_of(self.shell_pid)?;
            let catalog = omp.catalog(max_age)?;
            if let Some((command, argument)) = catalog.find(&self.command) {
                // Only now: omp may be replaced while the second one starts.
                if self.only_same_version {
                    omp.runs_what_is_on_disk()?;
                }
                return Ok((command.kind, argument.to_owned()));
            }
        }
        Err(Refusal::for_good(
            "invalid_params",
            "the agent has no such command, or it only works in its terminal",
        ))
    }

    /// The screen once its input line is free.
    fn free_input(&self) -> Result<Screen, Refusal> {
        let deadline = Instant::now() + FREE_INPUT_WAIT;
        let mut input = Input::Absent;
        loop {
            if let Some(frame) = (self.frames)() {
                let screen = Screen::new(&frame);
                input = screen.input();
                if input == Input::Empty {
                    return Ok(screen);
                }
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err(Refusal::not_ready(match input {
            Input::Draft => "there is unsent text in the agent's terminal",
            _ => "the agent's terminal shows a window or a question",
        }))
    }

    /// Types the command and Enter, unless the input line is taken by then.
    fn submit(&mut self) -> Result<(), Refusal> {
        let (same_agent, frames) = (Arc::clone(&self.same_agent), Arc::clone(&self.frames));
        let free: Check = Arc::new(move || {
            // A frame half drawn says nothing; the last whole one was free.
            frames().is_none_or(|frame| Screen::new(&frame).input() == Input::Empty) && same_agent()
        });
        let typed = self
            .input
            .queue_user_input_submission_guarded(
                Bytes::from(std::mem::take(&mut self.text)),
                Bytes::from(std::mem::take(&mut self.enter)),
                self.delay,
                Some(Instant::now() + WRITE_TIMEOUT),
                Some(crate::pty::SubmissionGuard {
                    before_text: Some(free),
                    on_first_byte_written: None,
                    occupant_unchanged: Arc::clone(&self.same_agent),
                    watch: None,
                }),
            )
            .ok()
            .and_then(|typed| typed.recv_timeout(WRITE_TIMEOUT * 2).ok());
        match typed {
            Some(typed) if typed.result.is_ok() => Ok(()),
            Some(typed) if typed.text_written => Err(Refusal::not_ready(
                "the agent went away while the command was typed",
            )),
            _ => Err(Refusal::not_ready(
                "the agent's terminal did not take the command",
            )),
        }
    }

    fn watch(
        &self,
        before: &Screen,
        kind: AgentCommandKind,
        argument: &str,
        session: Option<&Path>,
    ) -> Outcome {
        let mut watch = Watch::new(before, &self.command);
        let start = Instant::now();
        let mut recorded = match kind {
            AgentCommandKind::Models | AgentCommandKind::Thinking if !argument.is_empty() => {
                Some(false)
            }
            _ => None,
        };
        while self.input.is_alive() && start.elapsed() < ANSWER_TIMEOUT {
            std::thread::sleep(SCREEN_POLL);
            if recorded == Some(false) {
                let in_use = in_use(session);
                recorded = Some(match kind {
                    AgentCommandKind::Models => in_use.is_model(argument),
                    _ => in_use.is_thinking(argument),
                });
            }
            let Some(frame) = (self.frames)() else {
                continue;
            };
            if let Some(outcome) = watch.step(&Screen::new(&frame), start.elapsed(), recorded) {
                return outcome;
            }
        }
        watch.finish()
    }
}

/// A terminal's turn to run a command: one at a time, so that each answer
/// belongs to its own command.
struct Turn(String);

static RUNNING: Mutex<Vec<String>> = Mutex::new(Vec::new());

impl Turn {
    fn take(terminal: &str) -> Option<Self> {
        let mut running = RUNNING.lock().unwrap_or_else(PoisonError::into_inner);
        if running.iter().any(|other| other == terminal) {
            return None;
        }
        running.push(terminal.to_owned());
        Some(Self(terminal.to_owned()))
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        RUNNING
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|terminal| *terminal != self.0);
    }
}

fn session_file(reported: Option<PathBuf>) -> Option<PathBuf> {
    reported
        .map(|path| crate::agent_transcript::omp_path::resolve_omp_session_path_or_original(&path))
}

#[derive(Default)]
struct InUse {
    choice: AgentModelChoice,
    /// omp picks the thinking level per turn.
    auto_thinking: bool,
}

/// What the agent uses, by its session file; unknown before it has one.
fn in_use(session: Option<&Path>) -> InUse {
    session
        .and_then(|session| crate::agent_transcript::model_selection(session).ok())
        .map(|selection| InUse {
            choice: AgentModelChoice {
                model: selection.model,
                thinking: selection.thinking,
            },
            auto_thinking: selection.auto_thinking,
        })
        .unwrap_or_default()
}

impl InUse {
    /// `/model` takes a thinking level after the model: `PROVIDER/ID:LEVEL`.
    fn is_model(&self, argument: &str) -> bool {
        self.choice
            .model
            .as_deref()
            .and_then(|model| argument.strip_prefix(model))
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'))
    }

    fn is_thinking(&self, argument: &str) -> bool {
        match argument {
            "auto" => self.auto_thinking,
            level => !self.auto_thinking && self.choice.thinking.as_deref() == Some(level),
        }
    }
}
