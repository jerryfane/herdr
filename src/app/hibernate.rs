//! Idle agent hibernation: stop an idle agent's processes while keeping its
//! pane, history and session, and relaunch it into the same session when input
//! arrives.
//!
//! The sweep runs from the server tick, never from rendering. A pane is
//! examined in two steps: cheap terminal-state checks for every runtime, then a
//! process-table read only for panes that passed them.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::api::schema::{
    AgentBackgroundWork, EventData, EventEnvelope, EventKind, Method, PaneSetHibernatePinParams,
    PaneTarget, ResponseResult,
};
use crate::config::HibernateConfig;
use crate::detect::AgentState;
use crate::platform::SessionProcess;
use crate::terminal::{Hibernation, HibernationPhase, TerminalId, TerminalState};

use super::api::responses::{encode_error, encode_success};
use super::App;

/// What herdr knows of an agent's in-process background work.
enum BackgroundWorkCheck {
    /// None runs, or herdr cannot count it for this agent.
    Clear,
    Running(AgentBackgroundWork),
    /// An omp/agy agent whose work has not been counted yet.
    Unknown,
    /// Counted, but whether some of it still runs is not known; that holds for so much longer.
    Unanswered(Duration),
}

mod helpers;

fn hibernation_pane_not_found(id: String, pane_id: &str) -> String {
    encode_error(id, "pane_not_found", format!("pane {pane_id} not found"))
}

/// How often idle panes are looked for.
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);
/// How long one relaunch may take until the relaunched agent reports any
/// status.
const WAKE_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(60);
/// Delay before the second and third relaunch attempts.
const WAKE_RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(20)];
const WAKE_ATTEMPTS: u8 = WAKE_RETRY_DELAYS.len() as u8 + 1;
/// How long after its stop grace a stopping terminal may take to report its
/// exit: the hang-up, terminate and kill steps that follow the grace, and the
/// exit's way back to the app. See [`drain_timeout`].
const DRAIN_MARGIN: Duration = Duration::from_secs(20);
const _: () = assert!(crate::pane::STOP_AFTER_GRACE.as_millis() < DRAIN_MARGIN.as_millis());
/// How long after a wake gave up a writer is told so instead of starting
/// another wake, so the writer's own retries cannot restart it.
const WAKE_FAILURE_HOLD: Duration = Duration::from_secs(30);

/// Error code for a write to a pane whose agent is still coming back.
pub(crate) const PANE_WAKING: &str = "pane_waking";
/// Error code for a write to a pane whose agent could not be woken.
pub(crate) const PANE_WAKE_FAILED: &str = "pane_wake_failed";

/// Sweep bookkeeping: when the next sweep is due, when each terminal last saw
/// user input, and which terminals are stopping or waking.
#[derive(Debug, Default)]
pub(crate) struct HibernateSweep {
    next_sweep_at: Option<Instant>,
    /// The runtime's user-input mark at the last sweep, and since when it has
    /// been unchanged.
    input_marks: HashMap<TerminalId, ((u64, u64), Instant)>,
    /// Terminals in `Waking` or `RetryWait`, so the tick touches only them.
    waking: HashSet<TerminalId>,
    /// Terminals in `Draining`, with what to kill if their exit never comes.
    draining: HashMap<TerminalId, DrainWatch>,
}

#[derive(Debug)]
struct DrainWatch {
    deadline: Instant,
    shell_pid: Option<u32>,
    agent_pid: Option<u32>,
    /// Keeps the two ids theirs until the deadline.
    _hold: crate::platform::ProcessHold,
}

/// One `Waking` phase, as [`App::check_wake_attempt`] reads it.
#[derive(Debug, Clone, Copy)]
struct WakeAttempt {
    attempt: u8,
    launched_at: Instant,
    agent_seen: bool,
    state_seq: u64,
}

/// Why a writer cannot reach a hibernated pane's agent yet: an API error
/// code ([`PANE_WAKING`] or [`PANE_WAKE_FAILED`]) and its message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WakeBlocked {
    pub(crate) code: &'static str,
    pub(crate) message: String,
}

/// How long a stopping terminal may take to report its exit before its
/// processes are killed and the pane counts as hibernated anyway: the
/// agent's whole stop grace, then [`DRAIN_MARGIN`].
fn drain_timeout(stop_grace: Duration) -> Duration {
    stop_grace.saturating_add(DRAIN_MARGIN)
}

/// What becomes of input a client typed into a waking pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeldWakeInputFate {
    /// The wake is under way: keep it.
    Hold,
    /// The agent is awake at its prompt: write it, in order, as if typed now.
    Deliver,
    /// The wake gave up, the pane is gone, its agent is gone again, or the
    /// resumed agent asks a question the input was not typed for: drop it.
    Discard,
}

/// Whether `terminal` may be hibernated by the idle sweep, judged from its
/// state alone. `background_work_running` is the agent's in-process work
/// (`AgentInfo.background_work`: subagents, reviews, CI checks), which an
/// omp agent runs while it shows idle. The agent's own count of the jobs it
/// runs in process (`TerminalState::reported_background_jobs`) must be zero;
/// an omp agent that has not reported one stays awake, since its jobs start
/// no process the later check could see. The process check comes after (see
/// [`has_blocking_processes`]).
pub(crate) fn hibernate_candidate(
    terminal: &TerminalState,
    public_pane_id: Option<&str>,
    input_quiet_for: Duration,
    now_unix_ms: u64,
    background_work_running: bool,
    config: &HibernateConfig,
) -> bool {
    if !config.enabled()
        || terminal.hibernation.is_some()
        || terminal.hibernate_pin
        || background_work_running
    {
        return false;
    }
    let pinned = |value: &str| config.pin.iter().any(|pin| pin == value);
    if terminal.agent_name.as_deref().is_some_and(pinned) || public_pane_id.is_some_and(pinned) {
        return false;
    }
    let Some(label) = terminal.effective_agent_label() else {
        return false;
    };
    if !config.agents.iter().any(|agent| agent == label) {
        return false;
    }
    match terminal.reported_background_jobs {
        Some(0) => {}
        Some(_) => return false,
        None if label == crate::detect::agent_label(crate::detect::Agent::Omp) => return false,
        None => {}
    }
    if terminal.state != AgentState::Idle || terminal.input_pending {
        return false;
    }
    let idle_for = Duration::from_secs(u64::from(config.idle_minutes) * 60);
    // A restored agent preset to idle has no stamp; the input window still
    // bounds it, as it starts at the first sweep that saw the pane.
    if terminal
        .agent_status_since_unix_ms
        .is_some_and(|since| now_unix_ms.saturating_sub(since) < idle_for.as_millis() as u64)
    {
        return false;
    }
    input_quiet_for >= idle_for
        && terminal.current_session_resume().is_some()
        && !terminal.managed_agent_launch_pending()
        && terminal.pending_agent_resume_plan.is_none()
        && !terminal.restart_in_flight()
        && terminal.session_transfer.is_none()
        && terminal.restore_error.is_none()
}

/// Whether the pane's session runs work that must keep its agent awake: any
/// process other than the shell, the agent and the agent's ancestors that is
/// not a helper. One of `helpers` names a helper by what it runs (see
/// [`helpers`]); a fork of the agent's own executable is named by its role
/// argument. A child running the same executable as a helper parent is a
/// helper too (worker forks), while anything else a helper starts (a kernel
/// running `cargo test`) is work.
pub(crate) fn has_blocking_processes(
    processes: &[SessionProcess],
    shell_pid: u32,
    agent_pid: u32,
    helpers: &[String],
) -> bool {
    let by_pid: HashMap<u32, &SessionProcess> = processes
        .iter()
        .map(|process| (process.pid, process))
        .collect();
    let mut exempt = HashSet::from([shell_pid, agent_pid]);
    let mut ancestor = by_pid.get(&agent_pid).map(|process| process.parent_pid);
    while let Some(pid) = ancestor.filter(|pid| exempt.insert(*pid)) {
        ancestor = by_pid.get(&pid).map(|process| process.parent_pid);
    }
    let executable = |command: &str| {
        command
            .split_whitespace()
            .next()
            .and_then(|program| program.rsplit(['/', '\\']).next())
            .unwrap_or_default()
            .to_string()
    };
    let agent_executable = by_pid
        .get(&agent_pid)
        .map(|agent| executable(&agent.command));
    let names_helper = |command: &str| {
        let agent_fork = agent_executable
            .as_deref()
            .is_some_and(|agent| agent == executable(command));
        helpers::ProcessIdentity::of(command).is_helper(helpers, agent_fork)
    };
    let mut helper_memo: HashMap<u32, bool> = HashMap::new();
    fn is_helper(
        pid: u32,
        by_pid: &HashMap<u32, &SessionProcess>,
        exempt: &HashSet<u32>,
        names_helper: &dyn Fn(&str) -> bool,
        executable: &dyn Fn(&str) -> String,
        memo: &mut HashMap<u32, bool>,
        depth: usize,
    ) -> bool {
        if let Some(known) = memo.get(&pid) {
            return *known;
        }
        let Some(process) = by_pid.get(&pid) else {
            return false;
        };
        let helper = names_helper(&process.command)
            || (depth < 64
                && !exempt.contains(&process.parent_pid)
                && by_pid.get(&process.parent_pid).is_some_and(|parent| {
                    executable(&parent.command) == executable(&process.command)
                        && is_helper(
                            parent.pid,
                            by_pid,
                            exempt,
                            names_helper,
                            executable,
                            memo,
                            depth + 1,
                        )
                }));
        memo.insert(pid, helper);
        helper
    }
    processes.iter().any(|process| {
        !exempt.contains(&process.pid)
            && !is_helper(
                process.pid,
                &by_pid,
                &exempt,
                &names_helper,
                &executable,
                &mut helper_memo,
                0,
            )
    })
}

impl App {
    /// The idle sweep, at most once per [`SWEEP_INTERVAL`].
    pub(crate) fn run_hibernate_sweep(&mut self, now: Instant) {
        if !self.hibernate_config.enabled() {
            self.hibernate_sweep.next_sweep_at = None;
            self.hibernate_sweep.input_marks.clear();
            return;
        }
        if self
            .hibernate_sweep
            .next_sweep_at
            .is_some_and(|due| now < due)
        {
            return;
        }
        self.hibernate_sweep.next_sweep_at = Some(now + SWEEP_INTERVAL);

        let candidates = self.hibernate_sweep_candidates(now, super::actions::current_unix_ms());
        for terminal_id in candidates {
            let Some(agent_pid) = self.idle_agent_pid(&terminal_id) else {
                continue;
            };
            if let Err(err) = self.hibernate_terminal(&terminal_id, Some(agent_pid)) {
                tracing::debug!(terminal = %terminal_id, err = %err, "idle agent not hibernated");
            }
        }
    }

    /// The sweep's first step: refresh each terminal's input-quiet mark and
    /// return the terminals whose state alone lets the sweep hibernate them
    /// ([`hibernate_candidate`]). Their processes are checked after.
    pub(super) fn hibernate_sweep_candidates(
        &mut self,
        now: Instant,
        now_unix_ms: u64,
    ) -> Vec<TerminalId> {
        let mut marks = std::mem::take(&mut self.hibernate_sweep.input_marks);
        let mut candidates = Vec::new();
        for (terminal_id, runtime) in self.terminal_runtimes.iter() {
            let mark = runtime.user_input_mark();
            let quiet_since = match marks.remove(terminal_id) {
                Some((previous, since)) if previous == mark => since,
                _ => now,
            };
            self.hibernate_sweep
                .input_marks
                .insert(terminal_id.clone(), (mark, quiet_since));
            let Some(terminal) = self.state.terminals.get(terminal_id) else {
                continue;
            };
            // Cheap gates before any id formatting.
            if terminal.state != AgentState::Idle || terminal.hibernation.is_some() {
                continue;
            }
            let Some((ws_idx, pane_id)) = self.state.pane_location_for_terminal(terminal_id) else {
                continue;
            };
            let public_pane_id = if self.hibernate_config.pin.is_empty() {
                None
            } else {
                self.public_pane_id(ws_idx, pane_id)
            };
            if hibernate_candidate(
                terminal,
                public_pane_id.as_deref(),
                now.saturating_duration_since(quiet_since),
                now_unix_ms,
                !matches!(
                    self.background_work_check(now, ws_idx, pane_id, terminal_id, terminal),
                    BackgroundWorkCheck::Clear
                ),
                &self.hibernate_config,
            ) {
                candidates.push(terminal_id.clone());
            }
        }
        candidates
    }

    /// The pid of the agent in `terminal_id` when its session runs nothing
    /// but the shell, the agent and helpers. `None` when anything else runs or
    /// the session cannot be read.
    fn idle_agent_pid(&self, terminal_id: &TerminalId) -> Option<u32> {
        let shell_pid = self.terminal_runtimes.get(terminal_id)?.child_pid()?;
        let (_, _, agent_pid) = crate::detect::identify_agent_process_in_job(
            &crate::detect::foreground_job(shell_pid)?,
        )?;
        let processes = crate::platform::session_process_commands(shell_pid)?;
        (!has_blocking_processes(
            &processes,
            shell_pid,
            agent_pid,
            &self.hibernate_config.helper_commands,
        ))
        .then_some(agent_pid)
    }

    /// The agent's in-process background work, from its newest count (kept
    /// current while hibernation or a client follows it). An omp/agy agent
    /// whose count is not known yet is [`BackgroundWorkCheck::Unknown`], so
    /// nothing hibernates it before its work is counted. A check of unknown
    /// status holds it back as well, but only for
    /// [`UnknownWork::hold_left`](super::background_work::UnknownWork::hold_left).
    fn background_work_check(
        &self,
        now: Instant,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
        terminal_id: &TerminalId,
        terminal: &TerminalState,
    ) -> BackgroundWorkCheck {
        let Some(session) = self.background_work_session(ws_idx, pane_id, terminal) else {
            return BackgroundWorkCheck::Clear;
        };
        match self
            .background_work
            .count_and_unknown(terminal_id, &session)
        {
            Some((work, _)) if work.total() > 0 => BackgroundWorkCheck::Running(work),
            Some((_, unknown)) => unknown
                .and_then(|unknown| unknown.hold_left(now))
                .map_or(BackgroundWorkCheck::Clear, BackgroundWorkCheck::Unanswered),
            None if self
                .background_work
                .answered_without_count(terminal_id, &session) =>
            {
                BackgroundWorkCheck::Clear
            }
            None => BackgroundWorkCheck::Unknown,
        }
    }

    /// The configured stop grace, and when a stop begun at `now` with it must have
    /// reported its exit.
    pub(super) fn stop_grace_and_deadline(&self, now: Instant) -> (Duration, Instant) {
        let grace = Duration::from_secs(u64::from(self.hibernate_config.stop_grace_seconds));
        (grace, now + drain_timeout(grace))
    }

    /// The agent pid an explicit `pane.hibernate` or a restart stops first, if one
    /// is found.
    pub(super) fn running_agent_pid(&self, terminal_id: &TerminalId) -> Option<u32> {
        let shell_pid = self.terminal_runtimes.get(terminal_id)?.child_pid()?;
        crate::detect::identify_agent_process_in_job(&crate::detect::foreground_job(shell_pid)?)
            .map(|(_, _, pid)| pid)
    }

    /// `pane.hibernate`: stop the agent in `terminal_id` now, whatever its
    /// child processes, as long as its session can be resumed.
    pub(crate) fn hibernate_terminal_now(
        &mut self,
        terminal_id: &TerminalId,
    ) -> Result<(), String> {
        let agent_pid = self.running_agent_pid(terminal_id);
        self.hibernate_terminal(terminal_id, agent_pid)
    }

    /// Snapshot the pane, record its hibernation, then stop its terminal in
    /// the background: SIGTERM to `agent_pid` and the configured grace period
    /// before the usual hang-up, terminate and kill.
    fn hibernate_terminal(
        &mut self,
        terminal_id: &TerminalId,
        agent_pid: Option<u32>,
    ) -> Result<(), String> {
        let Some(terminal) = self.state.terminals.get(terminal_id) else {
            return Err("pane not found".into());
        };
        if terminal.hibernation.is_some() {
            return Err("pane is already hibernated".into());
        }
        if terminal.pending_agent_resume_plan.is_some()
            || terminal.restart_in_flight()
            || terminal.session_transfer.is_some()
            || terminal.managed_agent_launch_pending()
        {
            return Err("the agent is being relaunched".into());
        }
        let Some(((source, agent, session_ref), reported)) = terminal.current_session_resume()
        else {
            return Err("the agent has no resumable session".into());
        };
        if !terminal.cwd.is_dir() {
            return Err(format!(
                "the agent's directory {} is missing",
                terminal.cwd.display()
            ));
        }
        // As `agent.restart` resumes: the agent's own command keeps its launch
        // flags unless Herdr picks the account or the build.
        let reported = reported
            .filter(|_| {
                terminal.agent_account.is_none()
                    && !super::agent_resume::topics_selects_build(agent)
            })
            .map(|resume| resume.plan(&terminal.cwd));
        let Some(plan) = reported.or_else(|| crate::agent_resume::plan(source, agent, session_ref))
        else {
            return Err("the agent has no resumable session for its harness".into());
        };
        let agent = agent.to_string();
        let Some(runtime) = self.terminal_runtimes.get(terminal_id) else {
            return Err("the pane has no running terminal".into());
        };
        let shell_pid = runtime.child_pid();
        let history = runtime.snapshot_history().and_then(|history| {
            crate::terminal::hibernation::truncate_history_tail(
                history,
                self.hibernate_config.history_max_bytes,
            )
        });

        let topics_enabled = self.resolve_launch_topics(terminal_id, None);
        let plan = self.topics_build_plan(plan, topics_enabled);
        let since_unix_ms = super::actions::current_unix_ms();
        if let Some(terminal) = self.state.terminals.get_mut(terminal_id) {
            // The woken agent counts its jobs afresh.
            terminal.reported_background_jobs = None;
            terminal.hibernation = Some(Hibernation::new(
                since_unix_ms,
                history,
                plan,
                HibernationPhase::Draining {
                    wake_requested: false,
                },
            ));
            terminal.revision = terminal.revision.saturating_add(1);
        }
        self.hibernate_sweep.input_marks.remove(terminal_id);
        let (grace, deadline) = self.stop_grace_and_deadline(Instant::now());
        let watched: Vec<u32> = shell_pid.into_iter().chain(agent_pid).collect();
        self.hibernate_sweep.draining.insert(
            terminal_id.clone(),
            DrainWatch {
                deadline,
                shell_pid,
                agent_pid,
                _hold: crate::platform::hold_processes(&watched),
            },
        );
        self.stop_terminal_runtime_gracefully(terminal_id, agent_pid.into_iter().collect(), grace);
        tracing::info!(terminal = %terminal_id, agent = %agent, "hibernating idle agent");

        if let Some((ws_idx, pane_id)) = self.state.pane_location_for_terminal(terminal_id) {
            if let Some(pane_public_id) = self.public_pane_id(ws_idx, pane_id) {
                self.emit_event(EventEnvelope {
                    event: EventKind::PaneHibernated,
                    data: EventData::PaneHibernated {
                        pane_id: pane_public_id,
                        workspace_id: self.public_workspace_id(ws_idx),
                        agent: Some(agent),
                        hibernated_since_unix_ms: since_unix_ms,
                    },
                });
            }
            self.emit_pane_updated(ws_idx, pane_id);
        }
        self.schedule_session_save();
        Ok(())
    }

    /// The pane's agent was stopped for hibernation and is not starting
    /// again: its own late reports are stale.
    pub(crate) fn pane_agent_is_stopped_for_hibernation(
        &self,
        pane_id: crate::layout::PaneId,
    ) -> bool {
        let Some((_, pane)) = self.find_pane(pane_id) else {
            return false;
        };
        self.state
            .terminals
            .get(&pane.attached_terminal_id)
            .and_then(|terminal| terminal.hibernation.as_ref())
            .is_some_and(|hibernation| {
                !matches!(hibernation.phase, HibernationPhase::Waking { .. })
            })
    }

    /// A hibernating pane's terminal exited: keep the pane, never relaunch a
    /// shell, never notify. Returns whether the exit was a hibernation's.
    pub(crate) fn absorb_hibernated_pane_exit(&mut self, pane_id: crate::layout::PaneId) -> bool {
        let Some((_, pane)) = self.find_pane(pane_id) else {
            return false;
        };
        let terminal_id = pane.attached_terminal_id.clone();
        let Some(phase) = self
            .state
            .terminals
            .get(&terminal_id)
            .and_then(|terminal| terminal.hibernation.as_ref())
            .map(|hibernation| hibernation.phase)
        else {
            return false;
        };
        // A relaunch that exited by itself is still registered.
        self.discard_terminal_runtime(&terminal_id);
        self.hibernate_sweep.draining.remove(&terminal_id);
        match phase {
            HibernationPhase::Draining { wake_requested } => {
                self.set_hibernation_phase(&terminal_id, HibernationPhase::Hibernated);
                if wake_requested {
                    self.start_wake_attempt(&terminal_id, 1, Instant::now());
                }
            }
            HibernationPhase::Waking { attempt, .. } => {
                self.fail_wake_attempt(
                    &terminal_id,
                    attempt,
                    "the agent exited while starting",
                    Instant::now(),
                );
            }
            HibernationPhase::Hibernated | HibernationPhase::RetryWait { .. } => {}
        }
        true
    }

    /// Start bringing a hibernated pane's agent back, for input that reached
    /// it (keys, attach, `pane.wake`). Returns whether the pane is hibernated.
    /// Callers check the caller's access first: a wake is a write.
    pub(crate) fn request_pane_wake(&mut self, terminal_id: &TerminalId, now: Instant) -> bool {
        let Some(phase) = self
            .state
            .terminals
            .get(terminal_id)
            .and_then(|terminal| terminal.hibernation.as_ref())
            .map(|hibernation| hibernation.phase)
        else {
            return false;
        };
        match phase {
            HibernationPhase::Draining { .. } => {
                self.set_hibernation_phase(
                    terminal_id,
                    HibernationPhase::Draining {
                        wake_requested: true,
                    },
                );
            }
            HibernationPhase::Hibernated => {
                if let Some(terminal) = self.state.terminals.get_mut(terminal_id) {
                    // New input retries a wake that gave up.
                    terminal.restore_error = None;
                    if let Some(hibernation) = terminal.hibernation.as_mut() {
                        hibernation.failed_at = None;
                    }
                }
                self.start_wake_attempt(terminal_id, 1, now);
            }
            HibernationPhase::Waking { .. } | HibernationPhase::RetryWait { .. } => {}
        }
        true
    }

    /// The wake chokepoint every API writer goes through, after its access
    /// check: `Ok` when the pane's agent runs and the write may go ahead;
    /// otherwise the wake is started (or is under way) and the writer gets
    /// [`PANE_WAKING`] to retry, or [`PANE_WAKE_FAILED`] once every relaunch
    /// failed. A wake that just gave up is reported, not restarted, so a
    /// writer's retries end instead of relaunching forever.
    pub(crate) fn wake_pane_for_writer(
        &mut self,
        terminal_id: &TerminalId,
        now: Instant,
    ) -> Result<(), WakeBlocked> {
        let Some(hibernation) = self
            .state
            .terminals
            .get(terminal_id)
            .and_then(|terminal| terminal.hibernation.as_ref())
        else {
            return Ok(());
        };
        let recently_failed = hibernation.phase == HibernationPhase::Hibernated
            && hibernation
                .failed_at
                .is_some_and(|at| now.saturating_duration_since(at) < WAKE_FAILURE_HOLD);
        if !recently_failed {
            self.request_pane_wake(terminal_id, now);
        }
        let Some(terminal) = self.state.terminals.get(terminal_id) else {
            return Ok(());
        };
        match terminal.hibernation.as_ref() {
            None => Ok(()),
            Some(hibernation) if hibernation.is_waking() => Err(WakeBlocked {
                code: PANE_WAKING,
                message: "the pane's agent is waking from hibernation; retry".into(),
            }),
            Some(_) => Err(WakeBlocked {
                code: PANE_WAKE_FAILED,
                message: terminal
                    .restore_error
                    .clone()
                    .unwrap_or_else(|| "the pane's agent could not be woken".into()),
            }),
        }
    }

    /// Whether the pane holding `terminal_id` is hibernated in any phase.
    pub(crate) fn terminal_is_hibernated(&self, terminal_id: &TerminalId) -> bool {
        self.state
            .terminals
            .get(terminal_id)
            .is_some_and(|terminal| terminal.hibernation.is_some())
    }

    /// Whether `pane_id`'s terminal is hibernated in any phase.
    pub(crate) fn pane_is_hibernated(&self, pane_id: crate::layout::PaneId) -> bool {
        self.find_pane(pane_id)
            .is_some_and(|(_, pane)| self.terminal_is_hibernated(&pane.attached_terminal_id))
    }

    /// What becomes of input a client typed into the pane holding
    /// `terminal_id` while its agent woke. A wake ends on any status the
    /// resumed agent reports, but the input was typed for its prompt: it is
    /// written only once the agent is idle, kept while the agent works, and
    /// dropped when the agent asks a question (a confirmation's default
    /// choice must not be picked by an Enter typed for the prompt) or is gone.
    pub(crate) fn held_wake_input_fate(&self, terminal_id: &TerminalId) -> HeldWakeInputFate {
        let Some(terminal) = self.state.terminals.get(terminal_id) else {
            return HeldWakeInputFate::Discard;
        };
        match terminal
            .hibernation
            .as_ref()
            .map(|hibernation| hibernation.phase)
        {
            None if self.terminal_runtimes.get(terminal_id).is_some() => match terminal.state {
                AgentState::Idle => HeldWakeInputFate::Deliver,
                AgentState::Working => HeldWakeInputFate::Hold,
                AgentState::Blocked | AgentState::Unknown => HeldWakeInputFate::Discard,
            },
            // The pane lost its process, or every relaunch failed: the input
            // was for an agent that never came back.
            None | Some(HibernationPhase::Hibernated) => HeldWakeInputFate::Discard,
            Some(
                HibernationPhase::Draining { .. }
                | HibernationPhase::Waking { .. }
                | HibernationPhase::RetryWait { .. },
            ) => HeldWakeInputFate::Hold,
        }
    }

    /// Advance waking panes: start due retries, finish attempts whose agent
    /// reported a status, fail attempts that stalled or lost the agent.
    pub(crate) fn progress_hibernation_wakes(&mut self, now: Instant) {
        self.expire_hibernation_drains(now);
        if self.hibernate_sweep.waking.is_empty() {
            return;
        }
        let waking: Vec<TerminalId> = self.hibernate_sweep.waking.iter().cloned().collect();
        for terminal_id in waking {
            let Some(hibernation) = self
                .state
                .terminals
                .get(&terminal_id)
                .and_then(|terminal| terminal.hibernation.as_ref())
            else {
                self.hibernate_sweep.waking.remove(&terminal_id);
                continue;
            };
            match hibernation.phase {
                HibernationPhase::RetryWait { next_attempt, at } if now >= at => {
                    self.start_wake_attempt(&terminal_id, next_attempt, now);
                }
                HibernationPhase::Waking {
                    attempt,
                    launched_at,
                    agent_seen,
                    state_seq,
                } => self.check_wake_attempt(
                    &terminal_id,
                    WakeAttempt {
                        attempt,
                        launched_at,
                        agent_seen,
                        state_seq,
                    },
                    now,
                ),
                HibernationPhase::RetryWait { .. } => {}
                HibernationPhase::Draining { .. } | HibernationPhase::Hibernated => {
                    self.hibernate_sweep.waking.remove(&terminal_id);
                }
            }
        }
    }

    /// A stopping terminal whose exit never came: kill what is left of it the
    /// way a pane close does, stop expecting its exit, and count the pane as
    /// hibernated, or start the wake asked for meanwhile.
    fn expire_hibernation_drains(&mut self, now: Instant) {
        if self.hibernate_sweep.draining.is_empty() {
            return;
        }
        let expired: Vec<TerminalId> = self
            .hibernate_sweep
            .draining
            .iter()
            .filter(|(_, watch)| now >= watch.deadline)
            .map(|(terminal_id, _)| terminal_id.clone())
            .collect();
        for terminal_id in expired {
            let Some(watch) = self.hibernate_sweep.draining.remove(&terminal_id) else {
                continue;
            };
            let Some(HibernationPhase::Draining { wake_requested }) = self
                .state
                .terminals
                .get(&terminal_id)
                .and_then(|terminal| terminal.hibernation.as_ref())
                .map(|hibernation| hibernation.phase)
            else {
                continue;
            };
            tracing::warn!(
                terminal = %terminal_id,
                "hibernating terminal did not exit in time; killing it"
            );
            let session = watch.shell_pid.map(crate::platform::hold_session);
            let (pids, _hold) = session.unzip();
            let mut pids = pids.unwrap_or_default();
            pids.extend(watch.shell_pid);
            pids.extend(watch.agent_pid);
            pids.sort_unstable();
            pids.dedup();
            crate::platform::signal_processes(&pids, crate::platform::Signal::Kill);
            // Its exit, if it ever comes, is now a retired runtime's.
            if let Some((_, pane_id)) = self.state.pane_location_for_terminal(&terminal_id) {
                self.expected_pane_exit_epochs.remove(&pane_id);
            }
            self.set_hibernation_phase(&terminal_id, HibernationPhase::Hibernated);
            if wake_requested {
                self.start_wake_attempt(&terminal_id, 1, now);
            }
        }
    }

    fn check_wake_attempt(&mut self, terminal_id: &TerminalId, wake: WakeAttempt, now: Instant) {
        let WakeAttempt {
            attempt,
            launched_at,
            agent_seen,
            state_seq,
        } = wake;
        let Some(terminal) = self.state.terminals.get(terminal_id) else {
            return;
        };
        let Some(agent_name) = terminal
            .hibernation
            .as_ref()
            .map(|hibernation| hibernation.plan.agent.clone())
        else {
            return;
        };
        // No runtime: the relaunch is still deferred, or its exit is being
        // handled by `absorb_hibernated_pane_exit`.
        let hosts_agent = self
            .terminal_runtimes
            .get(terminal_id)
            .is_some_and(|runtime| {
                crate::detect::parse_agent_label(&agent_name)
                    .is_some_and(|agent| super::agents::runtime_hosts_agent(runtime, agent))
            });
        // Only a status the relaunched agent reported counts: one changed
        // after the wake started, not the stopped agent's or the saved
        // screen's idle. Any status proves the agent is up: a resume can go
        // straight to `working` or ask a question (`blocked`), and from then
        // on the pane takes writes like any running agent's.
        let reported_since_wake = terminal
            .last_agent_state_change_seq
            .is_some_and(|seq| seq > state_seq);
        if hosts_agent
            && reported_since_wake
            && terminal.state != AgentState::Unknown
            && terminal.effective_agent_label() == Some(agent_name.as_str())
            && terminal.pending_agent_resume_plan.is_none()
            && !terminal.managed_agent_launch_pending()
        {
            self.finish_wake(terminal_id);
            return;
        }
        if agent_seen && !hosts_agent {
            self.fail_wake_attempt(terminal_id, attempt, "the agent exited after starting", now);
            return;
        }
        if now.saturating_duration_since(launched_at) >= WAKE_ATTEMPT_TIMEOUT {
            self.fail_wake_attempt(
                terminal_id,
                attempt,
                "the agent reported no status in time",
                now,
            );
            return;
        }
        if hosts_agent && !agent_seen {
            self.set_hibernation_phase(
                terminal_id,
                HibernationPhase::Waking {
                    attempt,
                    launched_at,
                    agent_seen: true,
                    state_seq,
                },
            );
        }
    }

    /// Relaunch the hibernated agent into its session (`attempt` is 1-based).
    fn start_wake_attempt(&mut self, terminal_id: &TerminalId, attempt: u8, now: Instant) {
        let Some((_, pane_id)) = self.state.pane_location_for_terminal(terminal_id) else {
            return;
        };
        let state_seq = self.state.next_agent_state_change_seq;
        let Some(terminal) = self.state.terminals.get_mut(terminal_id) else {
            return;
        };
        let Some(hibernation) = terminal.hibernation.as_mut() else {
            return;
        };
        hibernation.phase = HibernationPhase::Waking {
            attempt,
            launched_at: now,
            agent_seen: false,
            state_seq,
        };
        let plan = hibernation.plan.clone();
        // The relaunch is a restart: the seat's name, kind and owner survive it.
        terminal.arm_restart(plan);
        // The stopped agent's last status does not describe the relaunch; the
        // new process reports its own, and only that ends the wake.
        terminal.state = AgentState::Unknown;
        terminal.input_pending = false;
        terminal.screen_setup = None;
        terminal.setup_outside_run = false;
        terminal.revision = terminal.revision.saturating_add(1);
        self.hibernate_sweep.waking.insert(terminal_id.clone());
        tracing::info!(terminal = %terminal_id, attempt, "waking hibernated agent");

        use super::agent_resume::AgentResumeStart;
        match self.resume_pending_agent_for_pane(pane_id) {
            AgentResumeStart::Started | AgentResumeStart::Deferred => {
                if let Some(ws_idx) = self.find_pane(pane_id).map(|(ws_idx, _)| ws_idx) {
                    self.emit_pane_updated(ws_idx, pane_id);
                }
            }
            AgentResumeStart::Failed | AgentResumeStart::Declined => {
                // Only this terminal's own state can say why.
                let reason = self
                    .state
                    .terminals
                    .get(terminal_id)
                    .and_then(|terminal| terminal.restore_error.clone())
                    .unwrap_or_else(|| "the agent could not be relaunched".into());
                self.fail_wake_attempt(terminal_id, attempt, &reason, now);
            }
        }
    }

    /// One relaunch failed: stop what it started, then retry after the next
    /// delay, or give up and keep the pane hibernated with the reason.
    fn fail_wake_attempt(
        &mut self,
        terminal_id: &TerminalId,
        attempt: u8,
        reason: &str,
        now: Instant,
    ) {
        tracing::warn!(terminal = %terminal_id, attempt, reason, "hibernated agent wake attempt failed");
        // Its exit is expected, and absorbed as a hibernated pane's.
        self.stop_terminal_runtime_gracefully(terminal_id, Vec::new(), Duration::ZERO);
        let retry_at = WAKE_RETRY_DELAYS
            .get(usize::from(attempt.saturating_sub(1)))
            .map(|delay| now + *delay);
        let Some(terminal) = self.state.terminals.get_mut(terminal_id) else {
            return;
        };
        terminal.pending_agent_resume_plan = None;
        terminal.restore_dir_wait = None;
        let Some(hibernation) = terminal.hibernation.as_mut() else {
            return;
        };
        let agent = hibernation.plan.agent.clone();
        match retry_at.filter(|_| attempt < WAKE_ATTEMPTS) {
            Some(at) => {
                hibernation.phase = HibernationPhase::RetryWait {
                    next_attempt: attempt + 1,
                    at,
                };
                terminal.restore_error = None;
            }
            None => {
                hibernation.phase = HibernationPhase::Hibernated;
                hibernation.failed_at = Some(now);
                let error = format!(
                    "Could not wake the agent after {attempt} attempts: {reason}. Its history is kept; input tries again."
                );
                terminal.restore_error = Some(error.clone());
                terminal.revision = terminal.revision.saturating_add(1);
                self.hibernate_sweep.waking.remove(terminal_id);
                if let Some((ws_idx, pane_id)) = self.state.pane_location_for_terminal(terminal_id)
                {
                    if let Some(pane_public_id) = self.public_pane_id(ws_idx, pane_id) {
                        self.emit_event(EventEnvelope {
                            event: EventKind::PaneWakeFailed,
                            data: EventData::PaneWakeFailed {
                                pane_id: pane_public_id,
                                workspace_id: self.public_workspace_id(ws_idx),
                                agent: Some(agent),
                                error,
                                attempts: u32::from(attempt),
                            },
                        });
                    }
                    self.emit_pane_updated(ws_idx, pane_id);
                }
                self.schedule_session_save();
                return;
            }
        }
        terminal.revision = terminal.revision.saturating_add(1);
        if let Some((ws_idx, pane_id)) = self.state.pane_location_for_terminal(terminal_id) {
            self.emit_pane_updated(ws_idx, pane_id);
        }
    }

    /// The relaunched agent reported a status: the pane is awake.
    fn finish_wake(&mut self, terminal_id: &TerminalId) {
        let Some(terminal) = self.state.terminals.get_mut(terminal_id) else {
            return;
        };
        let agent = terminal
            .hibernation
            .take()
            .map(|hibernation| hibernation.plan.agent);
        terminal.restore_error = None;
        terminal.revision = terminal.revision.saturating_add(1);
        self.hibernate_sweep.waking.remove(terminal_id);
        // The idle window restarts from the wake.
        self.hibernate_sweep.input_marks.remove(terminal_id);
        tracing::info!(terminal = %terminal_id, "hibernated agent is awake");
        self.sync_direct_input_routes_for_terminal(terminal_id);
        if let Some((ws_idx, pane_id)) = self.state.pane_location_for_terminal(terminal_id) {
            if let Some(pane_public_id) = self.public_pane_id(ws_idx, pane_id) {
                self.emit_event(EventEnvelope {
                    event: EventKind::PaneWoke,
                    data: EventData::PaneWoke {
                        pane_id: pane_public_id,
                        workspace_id: self.public_workspace_id(ws_idx),
                        agent,
                    },
                });
            }
            self.emit_pane_updated(ws_idx, pane_id);
        }
        self.schedule_session_save();
    }

    /// The pane an API request writes to, when that pane is hibernated: the
    /// request must wake it before it runs. `pane.wake` counts as a write.
    pub(crate) fn hibernation_writer_target(&self, method: &Method) -> Option<TerminalId> {
        let terminal_id = match method {
            Method::PaneSendText(params) => self.pane_terminal_id_by_public_id(&params.pane_id)?,
            Method::PaneSendBracketedText(params) => {
                self.pane_terminal_id_by_public_id(&params.pane_id)?
            }
            Method::PaneSendKeys(params) => self.pane_terminal_id_by_public_id(&params.pane_id)?,
            Method::PaneSendInput(params) => self.pane_terminal_id_by_public_id(&params.pane_id)?,
            Method::PaneWake(target) => self.pane_terminal_id_by_public_id(&target.pane_id)?,
            Method::AgentSendKeys(params) => {
                let target = self.resolve_agent_target(&params.target).ok()?;
                self.state
                    .terminals
                    .get_key_value(target.terminal_id.as_str())?
                    .0
                    .clone()
            }
            _ => return None,
        };
        self.terminal_is_hibernated(&terminal_id)
            .then_some(terminal_id)
    }

    fn pane_terminal_id_by_public_id(&self, pane_id: &str) -> Option<TerminalId> {
        let (ws_idx, pane_id) = self.parse_pane_id(pane_id)?;
        self.pane_terminal_id(ws_idx, pane_id)
    }

    /// `pane.hibernate`: an owner stops the pane's agent now, whatever its
    /// child processes, unless it is in a turn or cannot be resumed.
    pub(crate) fn handle_pane_hibernate(&mut self, id: String, target: PaneTarget) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&target.pane_id) else {
            return hibernation_pane_not_found(id, &target.pane_id);
        };
        let Some(terminal_id) = self.pane_terminal_id(ws_idx, pane_id) else {
            return hibernation_pane_not_found(id, &target.pane_id);
        };
        let Some(terminal) = self.state.terminals.get(&terminal_id) else {
            return hibernation_pane_not_found(id, &target.pane_id);
        };
        if terminal.hibernation.is_none() {
            if matches!(terminal.state, AgentState::Working | AgentState::Blocked) {
                return encode_error(
                    id,
                    "hibernate_refused",
                    "the agent is busy; hibernate it once it is idle",
                );
            }
            if let Some(jobs) = terminal.reported_background_jobs.filter(|jobs| *jobs > 0) {
                return encode_error(
                    id,
                    "hibernate_refused",
                    format!(
                        "the agent is running {jobs} background job(s); hibernate it once they finish"
                    ),
                );
            }
            match self.background_work_check(
                Instant::now(),
                ws_idx,
                pane_id,
                &terminal_id,
                terminal,
            ) {
                BackgroundWorkCheck::Clear => {}
                BackgroundWorkCheck::Running(work) => {
                    return encode_error(
                        id,
                        "hibernate_refused",
                        format!(
                            "the agent has background work running ({} subagents, {} reviews, {} CI checks); hibernate it once it finishes",
                            work.subagents, work.reviews, work.ci_checks
                        ),
                    );
                }
                BackgroundWorkCheck::Unanswered(left) => {
                    // The hold is over only if its count is kept that long.
                    self.follow_background_work_for(left, Instant::now());
                    return encode_error(
                        id,
                        "hibernate_refused",
                        format!(
                            "herdrup does not know yet whether a review or CI check of the agent still runs; try again when it does, or in {} min at the latest",
                            left.as_secs().div_ceil(60)
                        ),
                    );
                }
                BackgroundWorkCheck::Unknown => {
                    // Nobody followed this agent's work: count it now, as an
                    // `agent.list` would, so a retry finds the count.
                    self.note_background_work_listed(Instant::now());
                    return encode_error(
                        id,
                        "hibernate_refused",
                        "the agent's background work is being counted; try again in a few seconds",
                    );
                }
            }
        }
        let already = self.terminal_is_hibernated(&terminal_id);
        if !already {
            if let Err(reason) = self.hibernate_terminal_now(&terminal_id) {
                return encode_error(id, "hibernate_refused", reason);
            }
        }
        match self.pane_info(ws_idx, pane_id) {
            Some(pane) => encode_success(id, ResponseResult::PaneInfo { pane }),
            None => hibernation_pane_not_found(id, &target.pane_id),
        }
    }

    /// `pane.wake`: the writer gate already woke the pane, so only an awake
    /// pane reaches here.
    pub(crate) fn handle_pane_wake(&mut self, id: String, target: PaneTarget) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&target.pane_id) else {
            return hibernation_pane_not_found(id, &target.pane_id);
        };
        match self.pane_info(ws_idx, pane_id) {
            Some(pane) => encode_success(id, ResponseResult::PaneInfo { pane }),
            None => hibernation_pane_not_found(id, &target.pane_id),
        }
    }

    /// `pane.set_hibernate_pin`.
    pub(crate) fn handle_pane_set_hibernate_pin(
        &mut self,
        id: String,
        params: PaneSetHibernatePinParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return hibernation_pane_not_found(id, &params.pane_id);
        };
        let Some(terminal_id) = self.pane_terminal_id(ws_idx, pane_id) else {
            return hibernation_pane_not_found(id, &params.pane_id);
        };
        self.set_terminal_hibernate_pin(&terminal_id, params.pinned);
        match self.pane_info(ws_idx, pane_id) {
            Some(pane) => encode_success(id, ResponseResult::PaneInfo { pane }),
            None => hibernation_pane_not_found(id, &params.pane_id),
        }
    }

    /// `pane.set_hibernate_pin`.
    pub(crate) fn set_terminal_hibernate_pin(&mut self, terminal_id: &TerminalId, pinned: bool) {
        let Some(terminal) = self.state.terminals.get_mut(terminal_id) else {
            return;
        };
        if terminal.hibernate_pin == pinned {
            return;
        }
        terminal.hibernate_pin = pinned;
        terminal.revision = terminal.revision.saturating_add(1);
        if let Some((ws_idx, pane_id)) = self.state.pane_location_for_terminal(terminal_id) {
            self.emit_pane_updated(ws_idx, pane_id);
        }
        self.schedule_session_save();
    }

    fn set_hibernation_phase(&mut self, terminal_id: &TerminalId, phase: HibernationPhase) {
        if let Some(hibernation) = self
            .state
            .terminals
            .get_mut(terminal_id)
            .and_then(|terminal| terminal.hibernation.as_mut())
        {
            hibernation.phase = phase;
        }
    }

    /// Drop a terminal runtime that already exited, without expecting another
    /// exit from it.
    fn discard_terminal_runtime(&mut self, terminal_id: &TerminalId) {
        #[cfg(unix)]
        self.agent_controls.remove(terminal_id.as_str());
        if let Some(registry) = self.direct_input.as_ref() {
            registry.unregister_terminal(terminal_id);
        }
        if let Some(runtime) = self.terminal_runtimes.remove(terminal_id) {
            runtime.shutdown_gracefully_in_background(Vec::new(), Duration::ZERO);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_resume::{AgentSessionRef, PersistedAgentSession};
    use crate::api::schema::Request;
    use crate::detect::Agent;
    use crate::events::AppEvent;
    use crate::layout::PaneId;
    use crate::platform::ChildExitReason;
    use crate::terminal::TerminalRuntime;

    const MINUTE: Duration = Duration::from_secs(60);

    fn enabled_config() -> HibernateConfig {
        HibernateConfig {
            idle_minutes: 30,
            ..HibernateConfig::default()
        }
    }

    /// Make `terminal` an idle omp seat named `seat` holding session `sess-1`
    /// that reported no background jobs running.
    fn make_idle_omp(terminal: &mut TerminalState) {
        terminal.cwd = std::env::temp_dir();
        terminal.set_agent_name("seat".into());
        terminal.set_detected_state(Some(Agent::Omp), AgentState::Idle);
        terminal.set_persisted_agent_session(PersistedAgentSession {
            source: "herdr:omp".into(),
            agent: "omp".into(),
            session_ref: AgentSessionRef::id("sess-1").unwrap(),
        });
        terminal.reported_background_jobs = Some(0);
    }

    fn test_app() -> (App, crate::api::EventHub) {
        let hub = crate::api::EventHub::default();
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &crate::config::Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            hub.clone(),
        );
        let workspace = crate::workspace::Workspace::test_new("hibernate");
        let area = ratatui::layout::Rect::new(0, 0, 100, 30);
        app.state.view.pane_infos = workspace.tabs[0].layout.panes(area);
        app.state.view.terminal_area = area;
        app.state.workspaces = vec![workspace];
        app.state.active = Some(0);
        app.state.ensure_test_terminals();
        (app, hub)
    }

    /// The root pane holds an idle omp seat with a live terminal. Returns the
    /// pane, its terminal and the terminal's runtime epoch.
    fn idle_omp_pane(app: &mut App) -> (PaneId, TerminalId, u64) {
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0]
            .terminal_id(pane_id)
            .cloned()
            .unwrap();
        make_idle_omp(app.state.terminals.get_mut(&terminal_id).unwrap());
        let (runtime, _rx) = TerminalRuntime::test_with_channel(80, 24);
        let epoch = runtime.epoch();
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);
        (pane_id, terminal_id, epoch)
    }

    fn report_exit(app: &mut App, pane_id: PaneId, epoch: u64) {
        app.handle_internal_event(AppEvent::PaneDied {
            pane_id,
            runtime_epoch: Some(epoch),
            exit_reason: ChildExitReason::Exited,
        });
    }

    /// An idle omp pane whose agent was stopped and whose terminal exited.
    fn hibernated_pane(app: &mut App) -> (PaneId, TerminalId) {
        let (pane_id, terminal_id, epoch) = idle_omp_pane(app);
        app.hibernate_terminal(&terminal_id, None).unwrap();
        report_exit(app, pane_id, epoch);
        assert_eq!(phase(app, &terminal_id), Some(HibernationPhase::Hibernated));
        (pane_id, terminal_id)
    }

    fn phase(app: &App, terminal_id: &TerminalId) -> Option<HibernationPhase> {
        app.state.terminals[terminal_id]
            .hibernation
            .as_ref()
            .map(|hibernation| hibernation.phase)
    }

    /// Relaunches of this terminal are refused before anything is spawned:
    /// its account cannot be resolved.
    fn refuse_relaunches(app: &mut App, terminal_id: &TerminalId) {
        app.state
            .terminals
            .get_mut(terminal_id)
            .unwrap()
            .agent_account = Some("missing-account".into());
    }

    fn events(hub: &crate::api::EventHub) -> Vec<EventData> {
        hub.events_after(0)
            .into_iter()
            .map(|(_, envelope)| envelope.data)
            .collect()
    }

    fn request(app: &mut App, method: Method) -> serde_json::Value {
        let request = Request {
            id: "req".into(),
            method,
        };
        serde_json::from_str(&app.handle_api_request(request)).unwrap()
    }

    fn error_code(response: &serde_json::Value) -> Option<&str> {
        response["error"]["code"].as_str()
    }

    #[test]
    fn an_omp_agent_is_a_candidate_only_once_it_reports_no_background_jobs() {
        let config = enabled_config();
        let now_unix_ms = 10 * 60 * 60 * 1000;
        let with_jobs = |jobs: Option<u32>| {
            let mut terminal = TerminalState::new(TerminalId::alloc(), std::env::temp_dir());
            make_idle_omp(&mut terminal);
            terminal.agent_status_since_unix_ms = Some(now_unix_ms - 31 * 60 * 1000);
            terminal.reported_background_jobs = jobs;
            terminal
        };
        let candidate = |terminal: &TerminalState| {
            hibernate_candidate(terminal, None, 31 * MINUTE, now_unix_ms, false, &config)
        };

        assert!(candidate(&with_jobs(Some(0))));
        // Jobs run inside the agent's process, where no process check sees them.
        assert!(!candidate(&with_jobs(Some(2))));
        // An omp agent that never counted its jobs (an older integration, or
        // no report yet) might be running some.
        assert!(!candidate(&with_jobs(None)));

        // Agents whose integrations count no jobs are judged as before.
        let mut claude = TerminalState::new(TerminalId::alloc(), std::env::temp_dir());
        claude.set_agent_name("seat".into());
        claude.set_detected_state(Some(Agent::Claude), AgentState::Idle);
        claude.set_persisted_agent_session(PersistedAgentSession {
            source: "herdr:claude".into(),
            agent: "claude".into(),
            session_ref: AgentSessionRef::id("sess-1").unwrap(),
        });
        claude.agent_status_since_unix_ms = Some(now_unix_ms - 31 * 60 * 1000);
        let claude_config = HibernateConfig {
            agents: vec!["claude".into()],
            ..enabled_config()
        };
        assert!(hibernate_candidate(
            &claude,
            None,
            31 * MINUTE,
            now_unix_ms,
            false,
            &claude_config
        ));
    }

    #[test]
    fn candidate_requires_every_condition() {
        let config = enabled_config();
        let now_unix_ms = 10 * 60 * 60 * 1000;
        let quiet = 31 * MINUTE;
        let base = || {
            let mut terminal = TerminalState::new(TerminalId::alloc(), std::env::temp_dir());
            make_idle_omp(&mut terminal);
            terminal.agent_status_since_unix_ms = Some(now_unix_ms - 31 * 60 * 1000);
            terminal
        };
        assert!(hibernate_candidate(
            &base(),
            Some("w1-p1"),
            quiet,
            now_unix_ms,
            false,
            &config
        ));
        // A restored agent without a status stamp is bounded by input alone.
        let mut unstamped = base();
        unstamped.agent_status_since_unix_ms = None;
        assert!(hibernate_candidate(
            &unstamped,
            None,
            quiet,
            now_unix_ms,
            false,
            &config
        ));

        // Subagents, reviews or CI checks still running keep an idle agent awake.
        assert!(!hibernate_candidate(
            &base(),
            Some("w1-p1"),
            quiet,
            now_unix_ms,
            true,
            &config
        ));

        let disabled = HibernateConfig::default();
        assert!(!hibernate_candidate(
            &base(),
            None,
            quiet,
            now_unix_ms,
            false,
            &disabled
        ));
        let pinned_by_name = HibernateConfig {
            pin: vec!["seat".into()],
            ..enabled_config()
        };
        assert!(!hibernate_candidate(
            &base(),
            Some("w1-p1"),
            quiet,
            now_unix_ms,
            false,
            &pinned_by_name
        ));
        let pinned_by_pane = HibernateConfig {
            pin: vec!["w1-p1".into()],
            ..enabled_config()
        };
        assert!(!hibernate_candidate(
            &base(),
            Some("w1-p1"),
            quiet,
            now_unix_ms,
            false,
            &pinned_by_pane
        ));
        let other_agents = HibernateConfig {
            agents: vec!["claude".into()],
            ..enabled_config()
        };
        assert!(!hibernate_candidate(
            &base(),
            None,
            quiet,
            now_unix_ms,
            false,
            &other_agents
        ));
        assert!(!hibernate_candidate(
            &base(),
            None,
            29 * MINUTE,
            now_unix_ms,
            false,
            &config
        ));

        type Change = fn(&mut TerminalState, u64);
        let changes: [(&str, Change); 12] = [
            ("already hibernated", |terminal, now| {
                terminal.hibernation = Some(Hibernation::new(
                    now,
                    None,
                    crate::agent_resume::AgentResumePlan {
                        agent: "omp".into(),
                        argv: vec!["omp".into()],
                        dedupe_key: "key".into(),
                    },
                    HibernationPhase::Hibernated,
                ));
            }),
            ("pinned pane", |terminal, _| terminal.hibernate_pin = true),
            ("working", |terminal, _| {
                terminal.state = AgentState::Working
            }),
            ("blocked", |terminal, _| {
                terminal.state = AgentState::Blocked
            }),
            ("input pending", |terminal, _| terminal.input_pending = true),
            ("idle too briefly", |terminal, now| {
                terminal.agent_status_since_unix_ms = Some(now - 29 * 60 * 1000);
            }),
            ("no session", |terminal, _| {
                terminal.persisted_agent_session = None;
            }),
            ("managed launch pending", |terminal, _| {
                terminal.begin_managed_agent(
                    "seat".into(),
                    Agent::Omp,
                    Instant::now(),
                    Duration::ZERO,
                    MINUTE,
                );
            }),
            ("resume armed", |terminal, _| {
                terminal.pending_agent_resume_plan = Some(crate::agent_resume::AgentResumePlan {
                    agent: "omp".into(),
                    argv: vec!["omp".into()],
                    dedupe_key: "key".into(),
                });
            }),
            ("restart in flight", |terminal, _| {
                terminal.arm_restart(crate::agent_resume::AgentResumePlan {
                    agent: "omp".into(),
                    argv: vec!["omp".into()],
                    dedupe_key: "key".into(),
                });
                terminal.pending_agent_resume_plan = None;
            }),
            ("restore error", |terminal, _| {
                terminal.restore_error = Some("failed".into());
            }),
            ("other agent", |terminal, _| {
                terminal.set_detected_state(Some(Agent::Claude), AgentState::Idle);
            }),
        ];
        for (name, change) in changes {
            let mut terminal = base();
            change(&mut terminal, now_unix_ms);
            assert!(
                !hibernate_candidate(&terminal, Some("w1-p1"), quiet, now_unix_ms, false, &config),
                "{name} must keep the pane awake"
            );
        }
    }

    fn process(pid: u32, parent_pid: u32, command: &str) -> SessionProcess {
        SessionProcess {
            pid,
            parent_pid,
            command: command.into(),
        }
    }

    #[test]
    fn helper_processes_do_not_keep_an_agent_awake() {
        let helpers = HibernateConfig::default().helper_commands;
        let helpers_only = vec![
            process(100, 1, "/bin/zsh"),
            process(150, 100, "bash -c omp"),
            process(200, 150, "omp"),
            process(300, 200, "node /opt/servers/mcp-server-git/index.js"),
            process(301, 300, "/usr/bin/node worker.js"),
            process(400, 200, "/home/u/.omp/bin/omp-python-runner --kernel"),
            process(500, 200, "rust-analyzer"),
            process(700, 200, "/usr/local/bin/omp __omp_worker_js_eval_process"),
        ];
        assert!(!has_blocking_processes(&helpers_only, 100, 200, &helpers));

        // Work whose arguments merely mention a helper keeps the agent awake.
        for work in [
            "pytest tests/test_mcp.py",
            "node /home/u/src/mcp-tools/build.js",
        ] {
            let mut with_work = helpers_only.clone();
            with_work.push(process(800, 200, work));
            assert!(
                has_blocking_processes(&with_work, 100, 200, &helpers),
                "{work} is work"
            );
        }

        let mut with_test = helpers_only.clone();
        with_test.push(process(401, 400, "cargo test --workspace"));
        assert!(has_blocking_processes(&with_test, 100, 200, &helpers));

        let mut with_build = helpers_only.clone();
        with_build.push(process(600, 200, "make -j8"));
        assert!(has_blocking_processes(&with_build, 100, 200, &helpers));

        // The same session with no helper list: its servers count as work.
        assert!(has_blocking_processes(&helpers_only, 100, 200, &[]));
    }

    #[tokio::test]
    async fn hibernation_keeps_the_pane_and_absorbs_its_exit() {
        let (mut app, hub) = test_app();
        let (pane_id, terminal_id, epoch) = idle_omp_pane(&mut app);
        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();
        let awake_info = serde_json::to_value(app.pane_info(0, pane_id).unwrap()).unwrap();
        assert!(awake_info.get("hibernated").is_none());
        let parsed: crate::api::schema::PaneInfo = serde_json::from_value(awake_info).unwrap();
        assert!(!parsed.hibernated);

        app.hibernate_terminal(&terminal_id, None).unwrap();

        assert_eq!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::Draining {
                wake_requested: false
            })
        );
        assert!(app.terminal_runtimes.get(&terminal_id).is_none());
        let plan = &app.state.terminals[&terminal_id]
            .hibernation
            .as_ref()
            .unwrap()
            .plan;
        assert_eq!(plan.argv.last().unwrap(), "--resume=sess-1");
        assert!(events(&hub).iter().any(|event| matches!(
            event,
            EventData::PaneHibernated { pane_id, agent: Some(agent), .. }
                if *pane_id == public_pane_id && agent == "omp"
        )));
        let info = serde_json::to_value(app.pane_info(0, pane_id).unwrap()).unwrap();
        assert_eq!(info["hibernated"], true);
        assert!(info["hibernated_since_unix_ms"].as_u64().is_some());
        let events_before_exit = hub.events_after(0).len();

        report_exit(&mut app, pane_id, epoch);

        assert!(app.find_pane(pane_id).is_some());
        assert!(app.terminal_runtimes.get(&terminal_id).is_none());
        assert_eq!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::Hibernated)
        );
        // Live, the next detection pass finds no agent process in the pane.
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .detected_agent = None;
        let hibernated_info = serde_json::to_value(app.pane_info(0, pane_id).unwrap()).unwrap();
        assert_eq!(
            hibernated_info["agent"], "omp",
            "a hibernated pane still names its agent: {hibernated_info}"
        );
        let terminal = &app.state.terminals[&terminal_id];
        assert_eq!(terminal.agent_name.as_deref(), Some("seat"));
        assert!(terminal.current_session().is_some());
        assert!(terminal.pending_agent_resume_plan.is_none());
        assert!(hub.events_after(0)[events_before_exit..]
            .iter()
            .all(|(_, envelope)| !matches!(
                envelope.data,
                EventData::PaneExited { .. }
                    | EventData::PaneClosed { .. }
                    | EventData::PaneAgentDetected { .. }
            )));
    }

    #[tokio::test]
    async fn a_wake_while_draining_relaunches_only_after_the_exit() {
        let (mut app, _hub) = test_app();
        let (pane_id, terminal_id, epoch) = idle_omp_pane(&mut app);
        app.hibernate_terminal(&terminal_id, None).unwrap();
        refuse_relaunches(&mut app, &terminal_id);

        let blocked = app
            .wake_pane_for_writer(&terminal_id, Instant::now())
            .unwrap_err();

        assert_eq!(blocked.code, PANE_WAKING);
        assert_eq!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::Draining {
                wake_requested: true
            })
        );
        assert!(app.state.terminals[&terminal_id]
            .account_resume_blocked
            .is_none());

        report_exit(&mut app, pane_id, epoch);

        assert_eq!(
            app.state.terminals[&terminal_id]
                .account_resume_blocked
                .as_deref(),
            Some("missing-account")
        );
        assert!(matches!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::RetryWait {
                next_attempt: 2,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn a_drain_that_never_reports_its_exit_ends_hibernated() {
        let (mut app, _hub) = test_app();
        let (pane_id, terminal_id, _) = idle_omp_pane(&mut app);
        app.hibernate_terminal(&terminal_id, None).unwrap();
        assert!(app.expected_pane_exit_epochs.contains_key(&pane_id));

        app.progress_hibernation_wakes(
            Instant::now() + default_drain_timeout() - Duration::from_secs(3),
        );
        assert_eq!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::Draining {
                wake_requested: false
            })
        );

        app.progress_hibernation_wakes(Instant::now() + default_drain_timeout());
        assert_eq!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::Hibernated)
        );
        assert!(!app.expected_pane_exit_epochs.contains_key(&pane_id));
    }

    /// Past the drain deadline of an agent with the default stop grace.
    fn default_drain_timeout() -> Duration {
        let grace = Duration::from_secs(u64::from(HibernateConfig::default().stop_grace_seconds));
        drain_timeout(grace) + Duration::from_secs(1)
    }

    #[tokio::test]
    async fn a_drain_never_kills_an_agent_still_inside_its_stop_grace() {
        let (mut app, _hub) = test_app();
        app.hibernate_config.stop_grace_seconds = 60;
        let (_, terminal_id, _) = idle_omp_pane(&mut app);
        let start = Instant::now();
        app.hibernate_terminal(&terminal_id, None).unwrap();
        let draining = Some(HibernationPhase::Draining {
            wake_requested: false,
        });

        app.progress_hibernation_wakes(start + Duration::from_secs(59));
        assert_eq!(phase(&app, &terminal_id), draining);

        // The grace is over, but the stop's own escalation still runs.
        app.progress_hibernation_wakes(start + Duration::from_secs(61));
        assert_eq!(phase(&app, &terminal_id), draining);

        app.progress_hibernation_wakes(
            Instant::now() + Duration::from_secs(60) + DRAIN_MARGIN + Duration::from_secs(1),
        );
        assert_eq!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::Hibernated)
        );
    }

    #[tokio::test]
    async fn a_wake_requested_during_a_stuck_drain_starts_when_it_times_out() {
        let (mut app, _hub) = test_app();
        let (_, terminal_id, _) = idle_omp_pane(&mut app);
        app.hibernate_terminal(&terminal_id, None).unwrap();
        refuse_relaunches(&mut app, &terminal_id);
        assert!(app.request_pane_wake(&terminal_id, Instant::now()));

        app.progress_hibernation_wakes(Instant::now() + default_drain_timeout());

        assert!(app.state.terminals[&terminal_id]
            .account_resume_blocked
            .is_some());
        assert!(matches!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::RetryWait { .. })
        ));
    }

    #[tokio::test]
    async fn writes_to_a_hibernated_pane_wake_it_unless_the_caller_is_refused() {
        let (mut app, _hub) = test_app();
        let (pane_id, terminal_id) = hibernated_pane(&mut app);
        refuse_relaunches(&mut app, &terminal_id);
        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();
        let send_text: Method = serde_json::from_value(serde_json::json!({
            "method": "pane.send_text",
            "params": {"pane_id": public_pane_id, "text": "hello"},
        }))
        .unwrap();

        let fenced = request(
            &mut app,
            Method::FenceScoped(crate::api::schema::FenceScopedParams {
                mount_namespace: 1,
                method: Box::new(send_text.clone()),
            }),
        );
        assert_eq!(error_code(&fenced), Some("fence_refused"), "{fenced}");
        assert_eq!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::Hibernated)
        );

        #[cfg(unix)]
        {
            let guest = request(
                &mut app,
                Method::GuestFolderScoped(crate::api::schema::GuestFolderScopedParams {
                    folder_id: "no-such-folder".into(),
                    folder_incarnation: "1".into(),
                    target: crate::api::schema::GuestFolderTarget::Terminal {
                        terminal_id: terminal_id.as_str().into(),
                        require_running: false,
                    },
                    method: Box::new(send_text.clone()),
                }),
            );
            assert_eq!(error_code(&guest), Some("guest_forbidden"), "{guest}");
            assert_eq!(
                phase(&app, &terminal_id),
                Some(HibernationPhase::Hibernated)
            );
        }

        let response = request(&mut app, send_text);
        assert_eq!(error_code(&response), Some(PANE_WAKING), "{response}");
        assert!(app.state.terminals[&terminal_id]
            .hibernation
            .as_ref()
            .unwrap()
            .is_waking());
    }

    #[tokio::test]
    async fn every_failed_attempt_leaves_the_pane_hibernated_with_the_error() {
        let (mut app, hub) = test_app();
        let (_, terminal_id) = hibernated_pane(&mut app);
        refuse_relaunches(&mut app, &terminal_id);
        let start = Instant::now();

        assert_eq!(
            app.wake_pane_for_writer(&terminal_id, start)
                .unwrap_err()
                .code,
            PANE_WAKING
        );
        let first_retry = start + WAKE_RETRY_DELAYS[0];
        assert_eq!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::RetryWait {
                next_attempt: 2,
                at: first_retry
            })
        );
        app.progress_hibernation_wakes(first_retry - Duration::from_millis(1));
        assert!(matches!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::RetryWait {
                next_attempt: 2,
                ..
            })
        ));
        app.progress_hibernation_wakes(first_retry);
        let second_retry = first_retry + WAKE_RETRY_DELAYS[1];
        assert_eq!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::RetryWait {
                next_attempt: 3,
                at: second_retry
            })
        );
        app.progress_hibernation_wakes(second_retry);

        assert_eq!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::Hibernated)
        );
        let terminal = &app.state.terminals[&terminal_id];
        assert!(terminal.hibernation.as_ref().unwrap().failed_at.is_some());
        assert!(terminal
            .restore_error
            .as_deref()
            .is_some_and(|error| error.contains("after 3 attempts")));
        assert!(!app.hibernate_sweep.waking.contains(&terminal_id));
        assert!(events(&hub)
            .iter()
            .any(|event| matches!(event, EventData::PaneWakeFailed { attempts: 3, .. })));

        // A writer retrying right after the failure does not restart it.
        let held = app
            .wake_pane_for_writer(&terminal_id, second_retry + WAKE_FAILURE_HOLD / 2)
            .unwrap_err();
        assert_eq!(held.code, PANE_WAKE_FAILED);
        assert_eq!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::Hibernated)
        );

        // Later input tries again.
        let retried = app
            .wake_pane_for_writer(&terminal_id, second_retry + WAKE_FAILURE_HOLD)
            .unwrap_err();
        assert_eq!(retried.code, PANE_WAKING);
        assert!(app.state.terminals[&terminal_id]
            .hibernation
            .as_ref()
            .unwrap()
            .is_waking());
    }

    #[tokio::test]
    async fn held_wake_input_is_written_only_at_the_resumed_agents_prompt() {
        let (mut app, _hub) = test_app();
        // The wake has finished: the relaunched agent runs and reported a status.
        let (_, terminal_id, _) = idle_omp_pane(&mut app);
        let fate_in = |app: &mut App, state: AgentState| {
            app.state
                .terminals
                .get_mut(&terminal_id)
                .unwrap()
                .set_detected_state(Some(Agent::Omp), state);
            app.held_wake_input_fate(&terminal_id)
        };

        assert_eq!(
            fate_in(&mut app, AgentState::Blocked),
            HeldWakeInputFate::Discard,
            "input typed for the prompt must not answer the resumed agent's question"
        );
        assert_eq!(
            fate_in(&mut app, AgentState::Working),
            HeldWakeInputFate::Hold
        );
        assert_eq!(
            fate_in(&mut app, AgentState::Idle),
            HeldWakeInputFate::Deliver
        );
        super::super::api::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn a_slow_wake_finishes_on_any_status_reported_after_the_relaunch() {
        let (mut app, hub) = test_app();
        let (_, terminal_id) = hibernated_pane(&mut app);
        let state_seq = 41;
        let launched_at = Instant::now();
        app.set_hibernation_phase(
            &terminal_id,
            HibernationPhase::Waking {
                attempt: 1,
                launched_at,
                agent_seen: false,
                state_seq,
            },
        );
        app.hibernate_sweep.waking.insert(terminal_id.clone());
        let (runtime, _rx) = TerminalRuntime::test_with_channel(80, 24);
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_detected_state(Some(Agent::Omp), AgentState::Idle);
        // The idle the old agent reported before it was stopped.
        terminal.last_agent_state_change_seq = Some(state_seq);

        app.progress_hibernation_wakes(launched_at + Duration::from_secs(1));
        assert!(matches!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::Waking { .. })
        ));
        // A slow resume is still the same attempt well past 20 seconds.
        app.progress_hibernation_wakes(launched_at + Duration::from_secs(45));
        assert!(matches!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::Waking { attempt: 1, .. })
        ));

        // The resumed agent goes straight to work: that ends the wake too.
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_detected_state(Some(Agent::Omp), AgentState::Working);
        terminal.last_agent_state_change_seq = Some(state_seq + 1);
        app.progress_hibernation_wakes(launched_at + Duration::from_secs(46));

        assert!(app.state.terminals[&terminal_id].hibernation.is_none());
        assert!(!app.hibernate_sweep.waking.contains(&terminal_id));
        assert!(events(&hub)
            .iter()
            .any(|event| matches!(event, EventData::PaneWoke { .. })));
        super::super::api::test_support::shutdown_test_runtimes(&mut app);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_wake_relaunches_the_saved_command_over_the_saved_history() {
        let (mut app, _hub) = test_app();
        let (pane_id, terminal_id) = hibernated_pane(&mut app);
        let hibernation = app
            .state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .hibernation
            .as_mut()
            .unwrap();
        hibernation.plan.argv = vec!["/bin/sh".into(), "-c".into(), "sleep 5".into()];
        hibernation.history = Some("hibernated-history-marker\r\n".into());

        assert!(app.request_pane_wake(&terminal_id, Instant::now()));

        assert!(matches!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::Waking { attempt: 1, .. })
        ));
        assert!(app.state.terminals[&terminal_id]
            .pending_agent_resume_plan
            .is_none());
        let runtime = app
            .terminal_runtimes
            .get(&terminal_id)
            .expect("the wake must spawn a terminal");
        assert!(runtime
            .snapshot_history()
            .is_some_and(|history| history.contains("hibernated-history-marker")));
        assert!(app.find_pane(pane_id).is_some());
        super::super::api::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn restored_hibernated_omp_and_agy_panes_keep_transcript_source_without_waking() {
        let (mut app, _hub) = test_app();
        let (_pane_id, terminal_id) = hibernated_pane(&mut app);
        let omp_path = std::env::temp_dir().join("restored-hibernated-omp.jsonl");
        let omp_ref = AgentSessionRef::path(omp_path.to_string_lossy().into_owned()).unwrap();
        let omp_plan = crate::agent_resume::plan("herdr:omp", "omp", &omp_ref).unwrap();
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            // Simulate a pane restored from a pre-fix session.json where
            // agent_session was null and only hibernation.plan survived.
            terminal.hook_authority = None;
            terminal.persisted_agent_session = None;
            terminal.detected_agent = None;
            terminal.hibernation = Some(Hibernation::new(
                1_797_660_686_821,
                Some("omp line\r\n".into()),
                omp_plan,
                HibernationPhase::Hibernated,
            ));
        }

        let omp_source = app
            .agent_transcript_source("seat")
            .expect("restored hibernated omp pane must resolve its transcript source");
        assert_eq!(
            omp_source.kind,
            crate::app::api::transcript::TranscriptKind::Omp { path: omp_path }
        );
        assert_eq!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::Hibernated)
        );

        // Same for a restored hibernated agy pane (no shell_pid, session id in plan).
        let agy_id = "354a2879-34e3-4608-ae48-48ff0ab1ed35";
        let agy_ref = AgentSessionRef::id(agy_id).unwrap();
        let agy_plan = crate::agent_resume::plan("herdr:antigravity_cli", "agy", &agy_ref).unwrap();
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.hook_authority = None;
            terminal.persisted_agent_session = None;
            terminal.detected_agent = None;
            terminal.hibernation = Some(Hibernation::new(
                1_797_660_686_821,
                Some("agy line\r\n".into()),
                agy_plan,
                HibernationPhase::Hibernated,
            ));
        }
        let agy_source = app
            .agent_transcript_source("seat")
            .expect("restored hibernated agy pane must resolve its transcript source");
        assert_eq!(
            agy_source.kind,
            crate::app::api::transcript::TranscriptKind::Agy {
                shell_pid: None,
                reported_session_id: Some(agy_id.to_string()),
                reported_session_path: None,
                direct_path: None,
            }
        );
        assert_eq!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::Hibernated)
        );
    }

    #[tokio::test]
    async fn agent_read_and_pane_read_return_hibernated_history_without_waking() {
        let (mut app, _hub) = test_app();
        let (pane_id, terminal_id) = hibernated_pane(&mut app);
        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();
        let since = 1_797_660_686_821u64;
        {
            let hibernation = app
                .state
                .terminals
                .get_mut(&terminal_id)
                .unwrap()
                .hibernation
                .as_mut()
                .unwrap();
            hibernation.since_unix_ms = since;
            hibernation.history = Some("\u{1b}[32mline 1\u{1b}[0m\r\nline 2\r\nline 3\r\n".into());
        }

        let agent_read_req = Request {
            id: "r1".into(),
            method: Method::AgentRead(crate::api::schema::AgentReadParams {
                target: "seat".into(),
                source: crate::api::schema::ReadSource::Recent,
                lines: Some(2),
                format: crate::api::schema::ReadFormat::Text,
                strip_ansi: true,
            }),
        };
        let agent_read: serde_json::Value =
            serde_json::from_str(&app.handle_api_request(agent_read_req)).unwrap();
        assert_eq!(agent_read["result"]["type"], "pane_read", "{agent_read}");
        assert_eq!(agent_read["result"]["read"]["text"], "line 2\nline 3\n");
        assert_eq!(agent_read["result"]["read"]["truncated"], true);
        assert_eq!(agent_read["result"]["read"]["hibernated"], true);
        assert_eq!(
            agent_read["result"]["read"]["hibernated_since_unix_ms"],
            since
        );

        let pane_read_req = Request {
            id: "r2".into(),
            method: Method::PaneRead(crate::api::schema::PaneReadParams {
                pane_id: public_pane_id,
                source: crate::api::schema::ReadSource::Visible,
                lines: None,
                format: crate::api::schema::ReadFormat::Ansi,
                strip_ansi: false,
                intent: crate::api::schema::ReadIntent::Passive,
            }),
        };
        let pane_read: serde_json::Value =
            serde_json::from_str(&app.handle_api_request(pane_read_req)).unwrap();
        assert_eq!(pane_read["result"]["type"], "pane_read", "{pane_read}");
        assert_eq!(
            pane_read["result"]["read"]["text"],
            "\u{1b}[32mline 1\u{1b}[0m\r\nline 2\r\nline 3\r\n"
        );
        assert_eq!(pane_read["result"]["read"]["hibernated"], true);
        assert_eq!(
            pane_read["result"]["read"]["hibernated_since_unix_ms"],
            since
        );
        assert_eq!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::Hibernated),
            "reads must never wake a hibernated pane"
        );
    }

    #[tokio::test]
    async fn agent_explain_on_hibernated_pane_returns_agent_hibernated() {
        let (mut app, _hub) = test_app();
        let (_pane_id, terminal_id) = hibernated_pane(&mut app);
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .hibernation
            .as_mut()
            .unwrap()
            .since_unix_ms = 1_797_660_686_821;

        let req = Request {
            id: "e1".into(),
            method: Method::AgentExplain(crate::api::schema::AgentTarget {
                target: "seat".into(),
            }),
        };
        let resp: serde_json::Value = serde_json::from_str(&app.handle_api_request(req)).unwrap();
        assert_eq!(resp["error"]["code"], "agent_hibernated", "{resp}");
        let msg = resp["error"]["message"].as_str().unwrap_or("");
        assert!(msg.contains("sleeping since"), "unexpected message: {msg}");
        assert!(msg.contains("wakes on input"), "unexpected message: {msg}");
        assert_eq!(
            phase(&app, &terminal_id),
            Some(HibernationPhase::Hibernated),
            "agent.explain must never wake a hibernated pane"
        );
    }
}
