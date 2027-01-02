use std::time::Instant;

use bytes::Bytes;
use ratatui::layout::Rect;

use super::App;

struct PendingAgentResumeCandidate {
    pane_id: crate::layout::PaneId,
    terminal_id: crate::terminal::TerminalId,
    cwd: std::path::PathBuf,
    plan: crate::agent_resume::AgentResumePlan,
    rows: u16,
    cols: u16,
    /// Set while the pane waits for its missing saved directory: not before this.
    retry_at: Option<Instant>,
}

/// When every pending candidate is waiting for its saved directory, the earliest
/// re-check; `None` when any candidate can start now (or there are none).
fn dir_wait_deadline(candidates: &[PendingAgentResumeCandidate]) -> Option<Instant> {
    candidates
        .iter()
        .try_fold(None, |earliest: Option<Instant>, candidate| {
            let at = candidate.retry_at?;
            Some(Some(earliest.map_or(at, |earliest| earliest.min(at))))
        })
        .flatten()
}

/// Outcome of trying to start a pane's pending agent resume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub(crate) enum AgentResumeStart {
    /// The agent's shell is running and the resume command was sent.
    Started,
    /// The resume failed for good; the pane now carries a `restore_error`.
    Failed,
    /// Waiting for a saved directory that was missing at restore (#477), or for the
    /// agent being restarted to exit: it is started later, so callers must not fall
    /// back to a plain shell.
    Deferred,
    /// Nothing was started and nothing is scheduled: no plan, no geometry, or a
    /// refusal that leaves the plan in place. Callers may fall back to a plain shell.
    Declined,
}

impl AgentResumeStart {
    /// Pane state changed in a way worth saving.
    pub(crate) fn changed(self) -> bool {
        matches!(self, Self::Started | Self::Failed)
    }
}

/// What environment a resumed agent should launch with — or that it must NOT launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ResumeLaunchEnv {
    /// Launch with this account env. Fully empty means the harness default, which is
    /// correct for a pane that never selected an account. Note a SELECTED account can
    /// carry an empty override set and a non-empty clear-list — see
    /// [`crate::config::AccountLaunchEnv`].
    Ready(crate::config::AccountLaunchEnv),
    /// The pane RECORDED an account that no longer resolves — removed from the registry,
    /// renamed, or its config-home gone.
    ///
    /// This must not fall back to the default. Falling back is precisely the incident: a
    /// seat switched to a secondary account came back on the primary and appended to the
    /// PRIMARY transcript, and the owner experienced that as one to two hours of history
    /// disappearing while the records sat intact in the other account's file.
    ///
    /// Between "never leave a pane unlaunchable" and "never write to the wrong transcript",
    /// the second wins: an unlaunched agent is visible and recoverable, whereas a divergent
    /// transcript branch is silent, is discovered late, and costs a manual reconstruction.
    Unresolvable { account_id: String },
}

impl App {
    pub(crate) fn has_pending_agent_resumes(&self) -> bool {
        self.state
            .terminals
            .values()
            .any(|terminal| terminal.pending_agent_resume_plan.is_some())
    }

    pub(crate) fn sync_pending_agent_resume_deadline(&mut self, now: Instant) {
        if !self.has_pending_agent_resumes() {
            self.pending_agent_resume_deadline = None;
            self.next_agent_resume_at = None;
            return;
        }
        let candidates = self.pending_agent_resume_candidates();
        if candidates.is_empty() {
            self.pending_agent_resume_deadline = None;
            return;
        }
        // Panes waiting for their directory must not make every tick due (#477).
        match (self.next_agent_resume_at, dir_wait_deadline(&candidates)) {
            (Some(next), Some(wait)) => self.pending_agent_resume_deadline = Some(next.max(wait)),
            (Some(next), None) | (None, Some(next)) => {
                self.pending_agent_resume_deadline = Some(next);
            }
            (None, None) => {
                self.pending_agent_resume_deadline
                    .get_or_insert(now + super::PENDING_AGENT_RESUME_THEME_WAIT);
            }
        }
    }

    pub(crate) fn pending_agent_resume_due(&self, now: Instant) -> bool {
        self.pending_agent_resume_deadline
            .is_some_and(|deadline| now >= deadline)
    }

    pub(crate) fn start_pending_agent_resumes(
        &mut self,
        now: Instant,
        allow_empty_theme: bool,
    ) -> bool {
        // Geometry/theme events can also enter here; they must not bypass spacing.
        if self.next_agent_resume_at.is_some_and(|next| now < next) {
            return false;
        }
        let pending = self.pending_agent_resume_candidates();
        let mut changed = false;
        for PendingAgentResumeCandidate {
            pane_id,
            terminal_id,
            cwd,
            plan,
            rows,
            cols,
            retry_at,
        } in pending
        {
            if self.terminal_runtimes.get(&terminal_id).is_some() {
                continue;
            }
            // Still backing off on a missing saved directory: skipped without
            // consuming the spacing, so it never delays the panes behind it.
            if retry_at.is_some_and(|at| now < at) {
                continue;
            }
            changed |= self
                .start_pending_agent_resume(
                    pane_id,
                    terminal_id,
                    cwd,
                    plan,
                    rows,
                    cols,
                    allow_empty_theme,
                    now,
                )
                .changed();
            if changed && !self.startup_per_agent_delay.is_zero() {
                self.next_agent_resume_at = Some(now + self.startup_per_agent_delay);
                self.pending_agent_resume_deadline = self.next_agent_resume_at;
                break;
            }
        }

        if changed {
            self.schedule_session_save();
        }
        let remaining = self.pending_agent_resume_candidates();
        if !self.has_pending_agent_resumes() || remaining.is_empty() {
            self.pending_agent_resume_deadline = None;
        } else if let Some(wait) = dir_wait_deadline(&remaining) {
            self.pending_agent_resume_deadline = Some(
                self.next_agent_resume_at
                    .map_or(wait, |next| next.max(wait)),
            );
        }
        if !self.has_pending_agent_resumes() {
            self.next_agent_resume_at = None;
        }
        changed
    }

    fn pending_agent_resume_candidates(&self) -> Vec<PendingAgentResumeCandidate> {
        let terminal_area = self.state.view.terminal_area;
        if terminal_area.width == 0 || terminal_area.height == 0 {
            return Vec::new();
        };

        let mut pending = Vec::new();
        for (ws_idx, ws) in self.state.workspaces.iter().enumerate() {
            for (tab_idx, tab) in ws.tabs.iter().enumerate() {
                for info in
                    self.pending_agent_resume_pane_infos(ws_idx, tab_idx, tab, terminal_area)
                {
                    let Some(pane) = tab.panes.get(&info.id) else {
                        continue;
                    };
                    // The agent being stopped for it still holds the session.
                    if self.relaunch_stops.contains_key(&info.id) {
                        continue;
                    }
                    if self
                        .terminal_runtimes
                        .get(&pane.attached_terminal_id)
                        .is_some()
                    {
                        continue;
                    }
                    let Some(terminal) = self.state.terminals.get(&pane.attached_terminal_id)
                    else {
                        continue;
                    };
                    let Some(plan) = terminal.pending_agent_resume_plan.clone() else {
                        continue;
                    };
                    // Already refused: its account does not resolve. Retrying would only
                    // re-refuse and re-log. Cleared when the accounts registry reloads.
                    if terminal.account_resume_blocked.is_some() {
                        continue;
                    }
                    pending.push(PendingAgentResumeCandidate {
                        pane_id: info.id,
                        terminal_id: pane.attached_terminal_id.clone(),
                        cwd: terminal.cwd.clone(),
                        plan,
                        rows: info.inner_rect.height,
                        cols: info.inner_rect.width,
                        retry_at: terminal.restore_dir_wait.and_then(|wait| wait.retry_at()),
                    });
                }
            }
        }
        pending
    }

    fn pending_agent_resume_pane_infos(
        &self,
        ws_idx: usize,
        tab_idx: usize,
        tab: &crate::workspace::Tab,
        terminal_area: Rect,
    ) -> Vec<crate::layout::PaneInfo> {
        let mut pane_infos = derived_pending_agent_resume_pane_infos(
            tab,
            terminal_area,
            self.state.pane_borders,
            self.state.pane_gaps,
            self.state.pane_outer_borders,
        );

        if self.state.active == Some(ws_idx)
            && self
                .state
                .workspaces
                .get(ws_idx)
                .is_some_and(|ws| tab_idx == ws.active_tab_index())
        {
            for visible_info in &self.state.view.pane_infos {
                if let Some(info) = pane_infos
                    .iter_mut()
                    .find(|info| info.id == visible_info.id)
                {
                    *info = visible_info.clone();
                } else {
                    pane_infos.push(visible_info.clone());
                }
            }
        }

        pane_infos
    }

    pub(crate) fn start_pending_agent_resume_for_terminal(
        &mut self,
        terminal_id: &crate::terminal::TerminalId,
        rows: u16,
        cols: u16,
        allow_empty_theme: bool,
    ) -> AgentResumeStart {
        if self.terminal_runtimes.get(terminal_id).is_some() {
            return AgentResumeStart::Declined;
        }
        let Some((pane_id, cwd, plan)) = self.state.workspaces.iter().find_map(|ws| {
            ws.tabs.iter().find_map(|tab| {
                tab.layout.pane_ids().into_iter().find_map(|pane_id| {
                    let pane = tab.panes.get(&pane_id)?;
                    if &pane.attached_terminal_id != terminal_id {
                        return None;
                    }
                    let terminal = self.state.terminals.get(terminal_id)?;
                    Some((
                        pane_id,
                        terminal.cwd.clone(),
                        terminal.pending_agent_resume_plan.clone()?,
                    ))
                })
            })
        }) else {
            return AgentResumeStart::Declined;
        };
        // The agent being stopped for this relaunch still holds its session; its exit
        // starts the relaunch.
        if self.relaunch_stops.contains_key(&pane_id) {
            return AgentResumeStart::Deferred;
        }

        let started = self.start_pending_agent_resume(
            pane_id,
            terminal_id.clone(),
            cwd,
            plan,
            rows,
            cols,
            allow_empty_theme,
            Instant::now(),
        );
        if started.changed() {
            self.schedule_session_save();
        }
        if !self.has_pending_agent_resumes() {
            self.pending_agent_resume_deadline = None;
        }
        started
    }

    /// The child environment a resumed agent must launch with: the env armed by
    /// `agent.restart`, or — when nothing is armed — one REBUILT from the account registry
    /// for the account this terminal belongs to.
    ///
    /// The rebuild is the part that matters. "Nothing armed" is the normal state after any
    /// restart, crash or staged update, and it used to mean the agent resumed under the
    /// harness DEFAULT. A seat switched to a secondary account then silently began
    /// appending to the PRIMARY transcript — which reads as hours of work vanishing, while
    /// the records sit intact in the other account's file.
    ///
    /// Only the account ID is persisted, so the config-home is resolved here against the
    /// live registry: a rotated config-home follows the registry, and no credential material
    /// is ever written to a snapshot. An id that no longer resolves yields an empty env,
    /// i.e. the pre-existing default behaviour rather than a failure.
    ///
    /// The returned env carries the config-home var, and `apply_pane_launch_env` clears the
    /// conflicting global auth token whenever it sees one — so routing cannot be overridden
    /// by a machine-global `CLAUDE_CODE_OAUTH_TOKEN`.
    pub(crate) fn resume_launch_env(
        &self,
        terminal_id: &crate::terminal::TerminalId,
        agent_kind: &str,
    ) -> ResumeLaunchEnv {
        let Some(terminal) = self.state.terminals.get(terminal_id) else {
            return ResumeLaunchEnv::Ready(crate::config::AccountLaunchEnv::unselected());
        };
        if !terminal.pending_launch_env.is_empty() {
            return ResumeLaunchEnv::Ready(crate::config::AccountLaunchEnv::from_resolved_vars(
                terminal.pending_launch_env.clone(),
            ));
        }
        let Some(account_id) = terminal.agent_account.as_deref() else {
            // No account was ever selected for this pane: the harness default is correct,
            // and this is the pre-existing behaviour, unchanged.
            return ResumeLaunchEnv::Ready(crate::config::AccountLaunchEnv::unselected());
        };
        match self.resolve_account_launch_env(account_id, agent_kind) {
            Ok(env) => ResumeLaunchEnv::Ready(env),
            // A pane that RECORDED an account and cannot resolve it must not come back on
            // the default one. See `ResumeLaunchEnv::Unresolvable`.
            Err(_) => ResumeLaunchEnv::Unresolvable {
                account_id: account_id.to_string(),
            },
        }
    }

    /// `plan` relaunched on the omp build the agent's Topics switch selects
    /// (`agent.topics.set_enabled`). Other agents, and an omp agent never switched
    /// on, keep their plan as it is.
    pub(crate) fn topics_build_plan(
        &self,
        mut plan: crate::agent_resume::AgentResumePlan,
        topics_enabled: bool,
    ) -> crate::agent_resume::AgentResumePlan {
        if topics_selects_build(&plan.agent) {
            plan.argv = self
                .topics_config
                .omp_launch_argv(&plan.argv, topics_enabled);
        }
        plan
    }

    fn start_pending_agent_resume(
        &mut self,
        pane_id: crate::layout::PaneId,
        terminal_id: crate::terminal::TerminalId,
        cwd: std::path::PathBuf,
        plan: crate::agent_resume::AgentResumePlan,
        rows: u16,
        cols: u16,
        allow_empty_theme: bool,
        now: Instant,
    ) -> AgentResumeStart {
        let host_terminal_theme = self.state.host_terminal_theme;
        if host_terminal_theme.is_empty() && !allow_empty_theme {
            return AgentResumeStart::Declined;
        }

        let transfer_resume = transfer_resume_replaces_shell(
            self.state
                .terminals
                .get(&terminal_id)
                .and_then(|terminal| terminal.session_transfer.as_ref())
                .map(|transfer| transfer.phase),
        );
        // Restore, unarchive and a plain restart keep the build the Topics switch chose;
        // a `when_idle` switch still pending applies here, since this launch cuts no turn.
        let topics_enabled = self.resolve_launch_topics(&terminal_id, None);
        let shell_config =
            crate::pane::PaneShellConfig::new(&self.state.default_shell, self.state.shell_mode);
        let shell_name = crate::pane::resolved_pane_shell(shell_config);
        let plan = self.topics_build_plan(plan, topics_enabled);
        let Some(resume_command) =
            crate::platform::managed_resume_shell_command(&plan.argv, &shell_name, transfer_resume)
        else {
            tracing::warn!(
                pane = pane_id.raw(),
                terminal = %terminal_id,
                agent = %plan.agent,
                shell = %shell_name,
                "failed to encode deferred agent resume command"
            );
            if self.begin_agent_session_transfer_rollback(
                &terminal_id,
                format!(
                    "could not encode the target harness resume command for shell {shell_name:?}"
                ),
            ) {
                return self.resume_pending_agent_for_pane(pane_id);
            }
            if self.fail_agent_session_transfer_rollback_launch(
                &terminal_id,
                format!(
                    "could not encode the source harness resume command for shell {shell_name:?}"
                ),
            ) {
                return AgentResumeStart::Declined;
            }
            return AgentResumeStart::Declined;
        };
        // Carry the account config-home env armed by `agent.restart`, and REBUILD it from
        // the account registry when it is absent.
        //
        // "Empty for a plain restore" used to be the whole story, and it is exactly how a
        // fleet loses its account routing: a restart, crash or staged update rebuilds panes
        // from the snapshot with no armed env, every agent resumes under the harness
        // default, and a seat that had been switched to a secondary account silently starts
        // appending to the PRIMARY transcript. That reads as hours of work vanishing when
        // the records are intact in the other account's file.
        //
        // The snapshot persists the account ID only, so the env is resolved HERE, from the
        // live registry — a rotated config-home follows the registry, and no credential
        // material is ever written to disk by us.
        //
        // AND IF THE RECORDED ACCOUNT NO LONGER RESOLVES, THE AGENT DOES NOT COME BACK AT
        // ALL. Resuming it on the default account is what wrote hours of work into the
        // wrong transcript; refusing leaves a shell the operator can see and fix.
        let extra_env = match self.resume_launch_env(&terminal_id, &plan.agent) {
            ResumeLaunchEnv::Ready(env) => env,
            ResumeLaunchEnv::Unresolvable { account_id } => {
                tracing::error!(
                    event = "agent.account_routing",
                    subsystem = "agents",
                    outcome = "refused_unresolved_account",
                    pane = pane_id.raw(),
                    terminal = %terminal_id,
                    account = %account_id,
                    session = %plan.argv.last().map(String::as_str).unwrap_or(""),
                    "refusing to resume: this pane's account no longer resolves, and resuming \
                     it on the default account would append to the wrong transcript"
                );
                // Record the refusal and stop retrying. The resume PLAN is deliberately
                // kept, so re-registering the account brings the agent back; without this
                // marker the pane stays a candidate and re-refuses on every tick, logging
                // an error each time and never becoming visible as a distinct state.
                if let Some(terminal) = self.state.terminals.get_mut(&terminal_id) {
                    terminal.account_resume_blocked = Some(account_id);
                }
                return AgentResumeStart::Declined;
            }
        };
        // Capture what we are about to apply, for the per-pane routing report below.
        // Read from the RECORDED account, never inferred from the env: an empty override
        // set means "this account needs no override", not "no account".
        let routed_account = self
            .state
            .terminals
            .get(&terminal_id)
            .and_then(|terminal| terminal.agent_account.clone());
        let routed_config_dir = extra_env
            .vars
            .iter()
            .find(|(key, _)| crate::config::kind_for_config_env_var(key).is_some())
            .map(|(_, value)| value.clone());
        let cleared_conflicting_auth = !extra_env.clear_vars.is_empty();

        let Some(launch_env) = self
            .find_pane(pane_id)
            .and_then(|(ws_idx, _)| self.pane_launch_env(ws_idx, pane_id, extra_env))
        else {
            return AgentResumeStart::Declined;
        };

        if !cwd.is_dir() {
            // Restore, `agent.restart` and unarchive arm a wait for a missing directory
            // (#477): keep waiting, whoever asks to start the pane, until the window
            // runs out. Without an armed wait the pane fails at once.
            let window = self.missing_dir_wait_window;
            let retry_at = self
                .state
                .terminals
                .get_mut(&terminal_id)
                .and_then(|terminal| terminal.restore_dir_wait.as_mut())
                .and_then(|wait| wait.missed(now, window));
            if let Some(retry_at) = retry_at {
                tracing::info!(
                    pane = pane_id.raw(),
                    terminal = %terminal_id,
                    agent = %plan.agent,
                    cwd = %cwd.display(),
                    retry_in_ms = retry_at.saturating_duration_since(now).as_millis() as u64,
                    "saved directory is missing; waiting for it before resuming the agent"
                );
                return AgentResumeStart::Deferred;
            }
            if let Some(terminal) = self.state.terminals.get_mut(&terminal_id) {
                terminal.restore_dir_wait = None;
            }
            tracing::warn!(
                pane = pane_id.raw(),
                terminal = %terminal_id,
                agent = %plan.agent,
                cwd = %cwd.display(),
                "saved directory is unavailable for deferred agent resume"
            );
            self.fail_pending_agent_resume(
                pane_id,
                &terminal_id,
                "Saved directory is unavailable. Restore the directory and restart this session."
                    .into(),
            );
            return AgentResumeStart::Failed;
        }

        if let Some(terminal) = self.state.terminals.get_mut(&terminal_id) {
            terminal.restore_dir_wait = None;
        }
        // A hibernated agent wakes into the history it was stopped with.
        let wake_history = self
            .state
            .terminals
            .get(&terminal_id)
            .and_then(|terminal| terminal.hibernation.as_ref())
            .filter(|hibernation| {
                matches!(
                    hibernation.phase,
                    crate::terminal::HibernationPhase::Waking { .. }
                )
            })
            .and_then(|hibernation| hibernation.history.clone());
        let runtime = match crate::terminal::TerminalRuntime::spawn_with_initial_history(
            pane_id,
            rows,
            cols,
            cwd,
            self.state.pane_scrollback_limit_bytes,
            host_terminal_theme,
            self.pane_host_terminal_appearance(),
            shell_config,
            &launch_env,
            wake_history.as_deref(),
            self.event_tx.clone(),
            self.render_notify.clone(),
            self.render_dirty.clone(),
        ) {
            Ok(runtime) => runtime,
            Err(err) => {
                tracing::warn!(
                    pane = pane_id.raw(),
                    terminal = %terminal_id,
                    agent = %plan.agent,
                    err = %err,
                    "failed to start shell for deferred agent resume"
                );
                if self.begin_agent_session_transfer_rollback(
                    &terminal_id,
                    format!("could not launch the target harness shell: {err}"),
                ) {
                    return self.resume_pending_agent_for_pane(pane_id);
                }
                if self.fail_agent_session_transfer_rollback_launch(
                    &terminal_id,
                    format!("could not launch the source harness shell: {err}"),
                ) {
                    return AgentResumeStart::Declined;
                }
                self.fail_pending_agent_resume(
                    pane_id,
                    &terminal_id,
                    format!("Could not start the saved shell: {err}. Fix the shell configuration and restart this session."),
                );
                return AgentResumeStart::Failed;
            }
        };

        let mut input = resume_command;
        input.push('\r');
        if let Err(err) = runtime.try_send_bytes(Bytes::from(input)) {
            tracing::warn!(
                pane = pane_id.raw(),
                terminal = %terminal_id,
                agent = %plan.agent,
                err = %err,
                "failed to send deferred agent resume command to shell"
            );
            runtime.shutdown();
            if self.begin_agent_session_transfer_rollback(
                &terminal_id,
                format!("could not submit the target harness resume command: {err}"),
            ) {
                return self.resume_pending_agent_for_pane(pane_id);
            }
            if self.fail_agent_session_transfer_rollback_launch(
                &terminal_id,
                format!("could not submit the source harness resume command: {err}"),
            ) {
                return AgentResumeStart::Declined;
            }
            return AgentResumeStart::Declined;
        }

        let launch_mark = runtime.user_input_mark();
        self.insert_terminal_runtime(terminal_id.clone(), runtime);
        self.topics_busy_input_mark
            .insert(terminal_id.clone(), launch_mark);
        if let Some(terminal) = self.state.terminals.get_mut(&terminal_id) {
            terminal.pending_agent_resume_plan = None;
            terminal.pending_launch_env.clear();
            // Transfer resumes replace the initialized shell so command-not-found and
            // early target exits become an immediate PaneDied. Keep shell respawn armed
            // so the pane survives both rollback failure and a later normal agent exit.
            // Ordinary restore/restart resumes retain the historical shell lifetime.
            terminal.respawn_shell_on_exit = transfer_resume;
            // Codex reports its session only with the next prompt, and a restarted
            // agent's exit cleared the saved one. The resumed chat stays readable
            // meanwhile. A transfer waits for the target's own report.
            if !transfer_resume && terminal.current_session().is_none() {
                if let Some((source, "codex", session_ref)) = plan.session() {
                    terminal.set_persisted_agent_session(
                        crate::agent_resume::PersistedAgentSession {
                            source: source.to_string(),
                            agent: "codex".to_string(),
                            session_ref,
                        },
                    );
                }
            }
            terminal.account_resume_blocked = None;
            // A restart after a failed restore: the pane runs again, so the old reason no
            // longer describes it.
            terminal.restore_error = None;
        }
        self.mark_session_transfer_runtime_launched(&terminal_id, &plan.agent);
        // Say which account this pane actually came back on. Emitted AFTER the runtime is
        // inserted, so it reports what launched rather than what was intended.
        crate::logging::agent_account_routing(
            pane_id.raw(),
            &terminal_id.to_string(),
            routed_account.as_deref(),
            routed_config_dir.as_deref(),
            cleared_conflicting_auth,
        );
        AgentResumeStart::Started
    }

    /// Give up on a deferred resume that cannot start: drop the plan, record why on the
    /// terminal, and announce the pane so subscribers see it stop reporting its restored
    /// state. While `restore_error` is set and no runtime exists, the pane reports
    /// `agent_status: unknown` (see `App::reported_agent_state`).
    fn fail_pending_agent_resume(
        &mut self,
        pane_id: crate::layout::PaneId,
        terminal_id: &crate::terminal::TerminalId,
        reason: String,
    ) {
        let ws_idx = self.find_pane(pane_id).map(|(ws_idx, _)| ws_idx);
        let previous_status = ws_idx
            .and_then(|ws_idx| self.pane_info(ws_idx, pane_id))
            .map(|pane| pane.agent_status);
        if let Some(terminal) = self.state.terminals.get_mut(terminal_id) {
            terminal.pending_agent_resume_plan = None;
            terminal.restore_error = Some(reason);
            terminal.revision = terminal.revision.saturating_add(1);
        }
        let Some(ws_idx) = ws_idx else {
            return;
        };
        self.emit_pane_updated(ws_idx, pane_id);
        let Some(pane) = self.pane_info(ws_idx, pane_id) else {
            return;
        };
        if previous_status != Some(pane.agent_status) {
            self.emit_event(crate::api::schema::EventEnvelope {
                event: crate::api::schema::EventKind::PaneAgentStatusChanged,
                data: crate::api::schema::EventData::PaneAgentStatusChanged {
                    pane_id: pane.pane_id,
                    workspace_id: pane.workspace_id,
                    agent_status: pane.agent_status,
                    input_pending: pane.input_pending,
                    input_prompt_kind: pane.input_prompt_kind,
                    stop_reason: pane.stop_reason,
                    provider_wait: pane.provider_wait,
                    provider_reset_unix_ms: pane.provider_reset_unix_ms,
                    setup_required: pane.setup_required,
                    agent: pane.agent,
                    title: pane.title,
                    display_agent: pane.display_agent,
                    state_labels: pane.state_labels,
                    turn: pane.turn,
                    turn_epoch: pane.turn_epoch,
                },
            });
        }
    }
}

/// Whether Herdr picks this agent's executable at launch: omp runs the build its
/// Topics switch selects (`[topics] omp_binary` or stock omp).
pub(crate) fn topics_selects_build(agent: &str) -> bool {
    agent == "omp"
}

fn transfer_resume_replaces_shell(
    phase: Option<crate::api::schema::AgentSessionTransferPhase>,
) -> bool {
    matches!(
        phase,
        Some(
            crate::api::schema::AgentSessionTransferPhase::LaunchingTarget
                | crate::api::schema::AgentSessionTransferPhase::RollingBack
        )
    )
}

fn derived_pending_agent_resume_pane_infos(
    tab: &crate::workspace::Tab,
    terminal_area: Rect,
    pane_borders: crate::config::PaneBordersConfig,
    pane_gaps: bool,
    pane_outer_borders: bool,
) -> Vec<crate::layout::PaneInfo> {
    crate::ui::apply_pane_chrome(
        tab.layout.panes(terminal_area),
        pane_borders,
        pane_gaps,
        pane_outer_borders,
    )
    .into_iter()
    .map(|mut info| {
        let pane_inner = crate::ui::pane_inner_rect(info.rect, info.borders);
        info.inner_rect = stable_terminal_inner_rect(pane_inner);
        info
    })
    .collect()
}

fn stable_terminal_inner_rect(pane_inner: Rect) -> Rect {
    if pane_inner.width <= 4 {
        return pane_inner;
    }

    Rect::new(
        pane_inner.x,
        pane_inner.y,
        pane_inner.width.saturating_sub(1),
        pane_inner.height,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // NOT `#[cfg(unix)]`: the PTY-spawning tests below are unix-only, but constructing an
    // `App` is portable (see `app_with_agent` in api/agents.rs, which is ungated). The
    // account-routing tests need this on every platform — the routing logic they cover is
    // not unix-specific, and gating them would drop Windows coverage of the exact bug that
    // sent a fleet's work to the wrong account.
    fn test_app() -> App {
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        App::new(
            &crate::config::Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        )
    }

    #[test]
    fn only_transfer_launches_replace_the_initialized_shell() {
        use crate::api::schema::AgentSessionTransferPhase as Phase;

        assert!(transfer_resume_replaces_shell(Some(Phase::LaunchingTarget)));
        assert!(transfer_resume_replaces_shell(Some(Phase::RollingBack)));
        for phase in [
            None,
            Some(Phase::Preparing),
            Some(Phase::Ready),
            Some(Phase::VerifyingCutover),
            Some(Phase::AwaitingTarget),
            Some(Phase::Completed),
            Some(Phase::RolledBack),
            Some(Phase::Failed),
        ] {
            assert!(
                !transfer_resume_replaces_shell(phase),
                "phase {phase:?} must not replace the pane shell"
            );
        }
    }

    #[tokio::test]
    async fn pending_agent_resume_spacing_survives_events_and_failed_restores() {
        for delay_ms in [100, 250, 0] {
            let config: crate::config::Config = toml::from_str(&format!(
                "[session]\nstartup_per_agent_delay_ms = {delay_ms}"
            ))
            .unwrap();
            let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
            let mut app = App::new(
                &config,
                crate::app::AppPolicy::TEST,
                None,
                api_rx,
                crate::api::EventHub::default(),
            );
            app.state.workspaces = (0..4)
                .map(|_| crate::workspace::Workspace::test_new("restore"))
                .collect();
            app.state.active = Some(0);
            app.state.view.terminal_area = Rect::new(0, 0, 100, 30);
            app.state.ensure_test_terminals();
            let missing = std::env::current_dir()
                .unwrap()
                .join("__missing_resume_cwd__");
            assert!(!missing.exists());
            for terminal in app.state.terminals.values_mut() {
                terminal.cwd = missing.clone();
                terminal.pending_agent_resume_plan = Some(crate::agent_resume::AgentResumePlan {
                    agent: "codex".into(),
                    argv: vec!["codex".into()],
                    dedupe_key: terminal.id.to_string(),
                });
            }
            let now = Instant::now();
            app.sync_pending_agent_resume_deadline(now);
            assert!(!app.start_pending_agent_resumes(now, false));
            assert!(app.start_pending_agent_resumes(now, true));
            if delay_ms != 0 {
                let next = now + std::time::Duration::from_millis(delay_ms);
                assert_eq!(
                    app.state
                        .terminals
                        .values()
                        .filter(|t| t.restore_error.is_some())
                        .count(),
                    1
                );
                // Geometry changes clear the wakeup, but must preserve the launch gap.
                app.pending_agent_resume_deadline = None;
                app.sync_pending_agent_resume_deadline(now);
                assert_eq!(app.pending_agent_resume_deadline, Some(next));
                assert!(!app
                    .start_pending_agent_resumes(next - std::time::Duration::from_millis(1), true));
                // A late wakeup must not release every overdue agent in a burst.
                for processed in 2..=4 {
                    let late = now + std::time::Duration::from_secs(processed * 10);
                    assert!(app.start_pending_agent_resumes(late, true));
                    assert_eq!(
                        app.state
                            .terminals
                            .values()
                            .filter(|t| t.restore_error.is_some())
                            .count(),
                        processed as usize
                    );
                }
            }
            assert!(!app.has_pending_agent_resumes());
            assert!(app.pending_agent_resume_deadline.is_none());
            assert!(app.next_agent_resume_at.is_none());
            assert_eq!(
                app.state
                    .terminals
                    .values()
                    .filter(|t| t.restore_error.is_some())
                    .count(),
                4
            );
        }
    }

    #[cfg(unix)]
    fn long_running_test_argv() -> Vec<String> {
        vec!["/bin/sh".into(), "-c".into(), "sleep 5".into()]
    }

    #[cfg(unix)]
    fn marker_resume_test_argv() -> Vec<String> {
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "printf '%s' 'restored agent: shell quoted | marker'; sleep 5".into(),
        ]
    }

    /// A resumed agent must launch under ITS OWN account, rebuilt from the registry.
    ///
    /// The armed env is only present right after `agent.restart`. Every other path —
    /// ordinary restore, crash recovery, staged update, pane respawn — has nothing armed,
    /// and that used to mean the agent resumed under the harness DEFAULT. A seat switched
    /// to a secondary account then silently appended to the PRIMARY transcript, which is
    /// what made hours of work look lost while the records sat intact elsewhere.
    #[test]
    fn a_resumed_agent_launches_under_its_own_account() {
        let mut app = test_app();
        app.state.workspaces = vec![crate::workspace::Workspace::test_new("agent")];
        app.state.ensure_test_terminals();
        app.loaded_accounts = vec![crate::config::AccountConfig {
            id: "claudecrazy".into(),
            kind: "claude".into(),
            label: "ClaudeCrazy".into(),
            config_dir: "/root/.claude-9".into(),
        }];
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();

        // Nothing armed and no account: the pre-existing default, unchanged.
        assert_eq!(
            app.resume_launch_env(&terminal_id, "claude"),
            ResumeLaunchEnv::Ready(crate::config::AccountLaunchEnv::unselected())
        );

        // Nothing armed, but the pane belongs to an account — rebuild from the registry.
        app.state
            .terminals
            .get_mut(&terminal_id)
            .expect("terminal")
            .agent_account = Some("claudecrazy".to_string());
        assert_eq!(
            app.resume_launch_env(&terminal_id, "claude"),
            ResumeLaunchEnv::Ready(crate::config::AccountLaunchEnv {
                vars: vec![(
                    "CLAUDE_CONFIG_DIR".to_string(),
                    "/root/.claude-9".to_string()
                )],
                clear_vars: vec!["CLAUDE_CODE_OAUTH_TOKEN".to_string()],
            }),
            "a resumed agent must be pointed at its own config-home, not the default"
        );

        // An armed env still wins — `agent.restart` is choosing deliberately.
        app.state
            .terminals
            .get_mut(&terminal_id)
            .expect("terminal")
            .pending_launch_env = vec![("CLAUDE_CONFIG_DIR".to_string(), "/armed".to_string())];
        assert_eq!(
            app.resume_launch_env(&terminal_id, "claude"),
            ResumeLaunchEnv::Ready(crate::config::AccountLaunchEnv {
                vars: vec![("CLAUDE_CONFIG_DIR".to_string(), "/armed".to_string())],
                clear_vars: vec!["CLAUDE_CODE_OAUTH_TOKEN".to_string()],
            })
        );
    }

    /// A REFUSAL MUST BE A STATE, NOT A LOOP.
    ///
    /// The fail-closed guard returned early WITHOUT clearing the pending resume plan, so
    /// the pane stayed a resume candidate: every tick re-refused it and logged another
    /// `error!`. A permanent condition (the account is gone) was being retried forever,
    /// which both floods the log and hides the one line that matters.
    ///
    /// It must refuse exactly once, record WHY, and keep the plan so re-registering the
    /// account can still bring the agent back.
    #[test]
    fn a_refused_resume_records_the_reason_and_stops_retrying() {
        let mut app = test_app();
        app.state.workspaces = vec![crate::workspace::Workspace::test_new("agent")];
        app.state.ensure_test_terminals();
        app.state.view.terminal_area = Rect::new(0, 0, 80, 24);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let plan = crate::agent_resume::AgentResumePlan {
            agent: "claude".to_string(),
            argv: vec![
                "claude".to_string(),
                "--resume".to_string(),
                "sess".to_string(),
            ],
            dedupe_key: "claude:sess".to_string(),
        };
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).expect("terminal");
            terminal.agent_account = Some("deleted-account".to_string());
            terminal.pending_agent_resume_plan = Some(plan.clone());
        }

        // Before: this pane is a resume candidate.
        assert_eq!(
            app.pending_agent_resume_candidates().len(),
            1,
            "precondition: the pane is pending a resume"
        );

        let started = app.start_pending_agent_resume(
            pane_id,
            terminal_id.clone(),
            std::path::PathBuf::from("/tmp"),
            plan,
            24,
            80,
            true,
            Instant::now(),
        );
        assert_eq!(
            started,
            AgentResumeStart::Declined,
            "an unresolvable account must not launch an agent"
        );

        let terminal = app.state.terminals.get(&terminal_id).expect("terminal");
        assert_eq!(
            terminal.account_resume_blocked.as_deref(),
            Some("deleted-account"),
            "the refusal must be recorded so it can be reported, not just logged and lost"
        );
        assert!(
            terminal.pending_agent_resume_plan.is_some(),
            "the resume plan must SURVIVE: re-registering the account has to be able to \
             bring this agent back, so refusing must not destroy its resume identity"
        );

        // After: it is no longer a candidate, so nothing re-refuses it every tick.
        assert!(
            app.pending_agent_resume_candidates().is_empty(),
            "a refused pane must stop being retried; re-refusing on every tick floods the \
             log with the same error and never becomes a distinct, visible state"
        );
    }

    /// Re-registering the account unblocks the pane, which is what makes the marker a
    /// recoverable state rather than a dead end until restart.
    #[test]
    fn reloading_the_accounts_registry_clears_a_block() {
        let mut app = test_app();
        app.state.workspaces = vec![crate::workspace::Workspace::test_new("agent")];
        app.state.ensure_test_terminals();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        app.state
            .terminals
            .get_mut(&terminal_id)
            .expect("terminal")
            .account_resume_blocked = Some("deleted-account".to_string());

        app.apply_config_from_disk(false);

        assert!(
            app.state
                .terminals
                .get(&terminal_id)
                .expect("terminal")
                .account_resume_blocked
                .is_none(),
            "an accounts reload must give a blocked pane another chance"
        );
    }

    /// THE DIVERGENT-BRANCH GUARD — the test that judges the SYMPTOM, not the mechanism.
    ///
    /// A pane that recorded an account which no longer resolves must NOT come back on the
    /// default account. That fallback is exactly the incident: eleven seats switched to a
    /// secondary account were restored onto the primary and began appending to the PRIMARY
    /// transcript, and the owner experienced it as one to two hours of history vanishing
    /// while the records sat intact in the other account's file.
    ///
    /// Note what this deliberately does NOT assert: not pane count, not that a session id
    /// survived, not that a process exists. All three of those PASSED during the incident.
    #[test]
    fn a_recorded_account_that_cannot_resolve_refuses_rather_than_re_homing() {
        let mut app = test_app();
        app.state.workspaces = vec![crate::workspace::Workspace::test_new("agent")];
        app.state.ensure_test_terminals();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        app.state
            .terminals
            .get_mut(&terminal_id)
            .expect("terminal")
            .agent_account = Some("deleted-account".to_string());

        assert_eq!(
            app.resume_launch_env(&terminal_id, "claude"),
            ResumeLaunchEnv::Unresolvable {
                account_id: "deleted-account".to_string()
            },
            "a recorded-but-unresolvable account must REFUSE, not silently resume on the \
             default account and write to the wrong transcript"
        );
        // And specifically: it must not produce a usable env. An empty env is the default
        // account, which is the failure being prevented.
        assert!(
            !matches!(
                app.resume_launch_env(&terminal_id, "claude"),
                ResumeLaunchEnv::Ready(_)
            ),
            "refusal must not degrade into Ready(empty) — that IS the default account"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_deferred_restore_keeps_session_reference_without_retrying_elsewhere() {
        for missing_shell in [false, true] {
            let mut app = test_app();
            let workspace = crate::workspace::Workspace::test_new("unavailable");
            let pane_id = workspace.tabs[0].root_pane;
            let terminal_id = workspace.terminal_id(pane_id).unwrap().clone();
            app.state.workspaces = vec![workspace];
            app.state.active = Some(0);
            app.state.ensure_test_terminals();
            if missing_shell {
                app.state.default_shell = "__herdr_missing_resume_shell__".into();
            }
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            if !missing_shell {
                terminal.cwd = std::env::current_dir()
                    .unwrap()
                    .join("__herdr_missing_resume_cwd__");
                assert!(!terminal.cwd.exists());
            }
            let session = crate::agent_resume::PersistedAgentSession {
                source: "herdr:codex".into(),
                agent: "codex".into(),
                session_ref: crate::agent_resume::AgentSessionRef::id("resume-test").unwrap(),
            };
            terminal.persisted_agent_session = Some(session.clone());
            terminal.pending_agent_resume_plan = Some(crate::agent_resume::AgentResumePlan {
                agent: "codex".into(),
                argv: long_running_test_argv(),
                dedupe_key: "resume-test".into(),
            });
            // No wait armed: a missing directory fails at once.
            assert_eq!(
                app.start_pending_agent_resume_for_terminal(&terminal_id, 24, 80, true),
                AgentResumeStart::Failed
            );
            assert!(app.terminal_runtimes.get(&terminal_id).is_none());
            let terminal = &app.state.terminals[&terminal_id];
            assert!(terminal.pending_agent_resume_plan.is_none());
            assert_eq!(terminal.persisted_agent_session.as_ref(), Some(&session));
            assert!(terminal.restore_error.is_some());
            assert!(!app.has_pending_agent_resumes());
            assert_eq!(
                app.start_pending_agent_resume_for_terminal(&terminal_id, 24, 80, true),
                AgentResumeStart::Declined
            );
        }
    }

    /// An explicit start of a pane still waiting for its saved directory (#477) reports
    /// `Deferred`, not `Declined`: callers such as unarchive and the pane-exit handler
    /// fall back to a plain shell only on `Declined`, and a shell here would replace the
    /// agent the scheduler is about to resume.
    #[cfg(unix)]
    #[tokio::test]
    async fn explicit_start_of_a_waiting_pane_is_deferred_not_declined() {
        let dir = missing_restore_dir("explicit");
        let (mut app, waiting, _healthy) = app_with_missing_dir_restore(&dir);

        assert_eq!(
            app.start_pending_agent_resume_for_terminal(&waiting, 24, 80, true),
            AgentResumeStart::Deferred
        );
        assert!(app.terminal_runtimes.get(&waiting).is_none());
        let terminal = &app.state.terminals[&waiting];
        assert!(terminal.restore_error.is_none());
        assert!(terminal.pending_agent_resume_plan.is_some());
        assert!(terminal
            .restore_dir_wait
            .and_then(|wait| wait.retry_at())
            .is_some());
    }

    /// Issue #477: `agent.restart` arms the same wait. When the restarted pane's
    /// directory is missing, the pane-exit relaunch reports `Deferred` (so no plain
    /// shell replaces the agent), and the agent starts once the directory appears.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_restart_waits_for_a_missing_directory() {
        let dir = missing_restore_dir("restart");
        let (mut app, waiting, _healthy) = app_with_missing_dir_restore(&dir);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal = app.state.terminals.get_mut(&waiting).unwrap();
        terminal.restore_dir_wait = None;
        let plan = terminal.pending_agent_resume_plan.take().unwrap();
        terminal.arm_restart(plan);

        assert_eq!(
            app.resume_pending_agent_for_pane(pane_id),
            AgentResumeStart::Deferred
        );
        assert!(app.terminal_runtimes.get(&waiting).is_none());
        assert!(app.state.terminals[&waiting].restore_error.is_none());

        std::fs::create_dir_all(&dir).unwrap();
        let started = app.resume_pending_agent_for_pane(pane_id);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(started, AgentResumeStart::Started);
        assert!(app.terminal_runtimes.get(&waiting).is_some());
        assert!(app.state.terminals[&waiting].restore_dir_wait.is_none());
    }

    /// Issue #1388: Codex reports a resumed chat only with the next prompt.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_restarted_codex_keeps_its_session_until_it_reports() {
        use crate::detect::{Agent, AgentState};

        let dir = missing_restore_dir("codex-session");
        std::fs::create_dir_all(&dir).unwrap();
        let (mut app, terminal_id, _healthy) = app_with_missing_dir_restore(&dir);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let session_ref = crate::agent_resume::AgentSessionRef::id("resume-test").unwrap();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_detected_state(Some(Agent::Codex), AgentState::Idle);
        terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
            source: "herdr:codex".into(),
            agent: "codex".into(),
            session_ref: session_ref.clone(),
        });
        terminal.arm_restart(crate::agent_resume::AgentResumePlan {
            agent: "codex".into(),
            argv: long_running_test_argv(),
            dedupe_key: crate::agent_resume::dedupe_key("herdr:codex", "codex", &session_ref),
        });
        terminal.set_detected_state_with_visible_blocker(
            Some(Agent::Codex),
            AgentState::Idle,
            false,
            false,
            true, // process_exited
        );

        let started = app.resume_pending_agent_for_pane(pane_id);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(started, AgentResumeStart::Started);

        // The new shell is seen first, then the resumed agent.
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_detected_state(None, AgentState::Unknown);
        terminal.set_detected_state(Some(Agent::Codex), AgentState::Idle);
        assert_eq!(
            terminal.current_session(),
            Some(("herdr:codex", "codex", &session_ref))
        );
    }

    /// A restored agent pane whose saved directory is missing (issue #477), plus a
    /// healthy agent pane in a second workspace. Returns both terminal ids.
    #[cfg(unix)]
    fn app_with_missing_dir_restore(
        missing: &std::path::Path,
    ) -> (
        App,
        crate::terminal::TerminalId,
        crate::terminal::TerminalId,
    ) {
        let mut app = test_app();
        app.startup_per_agent_delay = std::time::Duration::ZERO;
        app.missing_dir_wait_window = std::time::Duration::from_secs(60);
        let waiting = crate::workspace::Workspace::test_new("waiting");
        let healthy = crate::workspace::Workspace::test_new("healthy");
        let waiting_id = waiting
            .terminal_id(waiting.tabs[0].root_pane)
            .cloned()
            .unwrap();
        let healthy_id = healthy
            .terminal_id(healthy.tabs[0].root_pane)
            .cloned()
            .unwrap();
        let area = ratatui::layout::Rect::new(0, 0, 100, 30);
        app.state.view.pane_infos = waiting.tabs[0].layout.panes(area);
        app.state.workspaces = vec![waiting, healthy];
        app.state.active = Some(0);
        app.state.ensure_test_terminals();
        app.state.view.terminal_area = area;
        for (terminal_id, key) in [(&waiting_id, "waiting"), (&healthy_id, "healthy")] {
            let terminal = app.state.terminals.get_mut(terminal_id).unwrap();
            terminal.pending_agent_resume_plan = Some(crate::agent_resume::AgentResumePlan {
                agent: "codex".into(),
                argv: long_running_test_argv(),
                dedupe_key: key.into(),
            });
        }
        let terminal = app.state.terminals.get_mut(&waiting_id).unwrap();
        terminal.cwd = missing.to_path_buf();
        terminal.restore_dir_wait = Some(crate::terminal::RestoreDirWait::default());
        (app, waiting_id, healthy_id)
    }

    #[cfg(unix)]
    fn missing_restore_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "herdr-restore-dir-wait-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// Issue #477: the mount holding a pane's directory comes up after the server. The
    /// agent must start once the directory appears inside the window, and waiting for it
    /// must not hold up the other restored panes.
    #[cfg(unix)]
    #[tokio::test]
    async fn deferred_resume_starts_once_a_missing_directory_appears_within_the_window() {
        let dir = missing_restore_dir("appears");
        let (mut app, waiting, healthy) = app_with_missing_dir_restore(&dir);
        let start = Instant::now();

        assert!(app.start_pending_agent_resumes(start, true));
        assert!(
            app.terminal_runtimes.get(&healthy).is_some(),
            "a pane waiting for its directory must not delay the others"
        );
        assert!(app.terminal_runtimes.get(&waiting).is_none());
        let terminal = &app.state.terminals[&waiting];
        assert!(
            terminal.restore_error.is_none(),
            "failed before the window ran out"
        );
        assert!(terminal.pending_agent_resume_plan.is_some());

        // Backing off: the next tick does not re-check yet, and the wake-up is the retry.
        app.sync_pending_agent_resume_deadline(start);
        let retry_at = app
            .pending_agent_resume_deadline
            .expect("a retry is scheduled");
        assert!(retry_at > start);
        assert!(retry_at <= start + std::time::Duration::from_secs(60));

        std::fs::create_dir_all(&dir).unwrap();
        let later = start + std::time::Duration::from_secs(45);
        assert!(app.start_pending_agent_resumes(later, true));
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(
            app.terminal_runtimes.get(&waiting).is_some(),
            "the agent must restart once its directory appears"
        );
        let terminal = &app.state.terminals[&waiting];
        assert!(terminal.restore_error.is_none());
        assert!(terminal.pending_agent_resume_plan.is_none());
        assert!(terminal.restore_dir_wait.is_none());
    }

    /// Issue #477: a directory that never appears fails the pane with today's message,
    /// but only after the whole window.
    #[cfg(unix)]
    #[tokio::test]
    async fn deferred_resume_fails_with_the_existing_message_when_the_directory_never_appears() {
        let dir = missing_restore_dir("never");
        let (mut app, waiting, _healthy) = app_with_missing_dir_restore(&dir);
        let start = Instant::now();
        app.start_pending_agent_resumes(start, true);

        let mut now = start;
        let mut checks = 1;
        while let Some(retry_at) = app.state.terminals[&waiting]
            .restore_dir_wait
            .and_then(|wait| wait.retry_at())
        {
            assert!(
                app.state.terminals[&waiting].restore_error.is_none(),
                "failed {:?} into a 60 s window",
                now - start
            );
            assert!(retry_at > now, "backoff must move forward");
            now = retry_at;
            app.start_pending_agent_resumes(now, true);
            checks += 1;
            assert!(checks < 100, "the wait must be bounded");
        }

        assert!(now >= start + std::time::Duration::from_secs(60));
        assert!(
            checks < 20,
            "backoff must space the checks out, got {checks} in 60 s"
        );
        let terminal = &app.state.terminals[&waiting];
        assert!(app.terminal_runtimes.get(&waiting).is_none());
        assert!(terminal.pending_agent_resume_plan.is_none());
        assert_eq!(
            terminal.restore_error.as_deref(),
            Some("Saved directory is unavailable. Restore the directory and restart this session.")
        );
        assert!(!app.has_pending_agent_resumes());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pending_agent_resume_waits_for_host_theme_before_launch() {
        let mut app = test_app();
        let workspace = crate::workspace::Workspace::test_new("restored");
        let pane_id = workspace.tabs[0].root_pane;
        let terminal_id = workspace.terminal_id(pane_id).cloned().unwrap();
        let pane_infos = workspace.tabs[0]
            .layout
            .panes(ratatui::layout::Rect::new(0, 0, 100, 30));
        app.state.workspaces = vec![workspace];
        app.state.active = Some(0);
        app.state.ensure_test_terminals();
        app.state.view.terminal_area = ratatui::layout::Rect::new(0, 0, 100, 30);
        app.state.view.pane_infos = pane_infos;
        let terminal = app
            .state
            .terminals
            .get_mut(&terminal_id)
            .expect("test terminal should exist");
        terminal.pending_agent_resume_plan = Some(crate::agent_resume::AgentResumePlan {
            agent: "codex".into(),
            argv: marker_resume_test_argv(),
            dedupe_key: "herdr:codex\0codex\0Id\0codex-session".into(),
        });

        assert!(!app.start_pending_agent_resumes(Instant::now(), false));
        assert!(app.terminal_runtimes.get(&terminal_id).is_none());

        app.state.host_terminal_theme = crate::terminal_theme::TerminalTheme {
            foreground: Some(crate::terminal_theme::RgbColor {
                r: 220,
                g: 220,
                b: 220,
            }),
            background: Some(crate::terminal_theme::RgbColor {
                r: 20,
                g: 20,
                b: 20,
            }),
            ..Default::default()
        };

        assert!(app.start_pending_agent_resumes(Instant::now(), false));
        assert!(app.terminal_runtimes.get(&terminal_id).is_some());
        let terminal = app
            .state
            .terminals
            .get(&terminal_id)
            .expect("terminal should survive launch");
        assert!(terminal.pending_agent_resume_plan.is_none());
        assert!(!terminal.respawn_shell_on_exit);

        let runtime = app
            .terminal_runtimes
            .get(&terminal_id)
            .expect("pending resume should leave a shell runtime");
        let marker = "restored agent: shell quoted | marker";
        for _ in 0..20 {
            if runtime
                .snapshot_history()
                .is_some_and(|text| text.contains(marker))
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(
            runtime
                .snapshot_history()
                .expect("runtime should expose terminal history")
                .contains(marker),
            "deferred restore should inject the resume argv into the restored shell"
        );

        for (_, runtime) in app.terminal_runtimes.drain() {
            runtime.shutdown();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pending_agent_resume_can_launch_after_theme_wait_expires() {
        let mut app = test_app();
        let workspace = crate::workspace::Workspace::test_new("restored");
        let pane_id = workspace.tabs[0].root_pane;
        let terminal_id = workspace.terminal_id(pane_id).cloned().unwrap();
        app.state.view.pane_infos = workspace.tabs[0]
            .layout
            .panes(ratatui::layout::Rect::new(0, 0, 100, 30));
        app.state.view.terminal_area = ratatui::layout::Rect::new(0, 0, 100, 30);
        app.state.workspaces = vec![workspace];
        app.state.active = Some(0);
        app.state.ensure_test_terminals();
        app.state
            .terminals
            .get_mut(&terminal_id)
            .expect("test terminal should exist")
            .pending_agent_resume_plan = Some(crate::agent_resume::AgentResumePlan {
            agent: "codex".into(),
            argv: long_running_test_argv(),
            dedupe_key: "herdr:codex\0codex\0Id\0codex-session".into(),
        });

        app.sync_pending_agent_resume_deadline(std::time::Instant::now());
        assert!(!app.start_pending_agent_resumes(Instant::now(), false));
        assert!(app.start_pending_agent_resumes(Instant::now(), true));
        assert!(app.terminal_runtimes.get(&terminal_id).is_some());

        for (_, runtime) in app.terminal_runtimes.drain() {
            runtime.shutdown();
        }
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn pending_agent_resume_launches_hidden_panes_with_current_terminal_area() {
        let mut app = test_app();
        let active_workspace = crate::workspace::Workspace::test_new("active");
        let active_pane = active_workspace.tabs[0].root_pane;
        let active_terminal = active_workspace.terminal_id(active_pane).cloned().unwrap();
        let hidden_workspace = crate::workspace::Workspace::test_new("hidden");
        let hidden_pane = hidden_workspace.tabs[0].root_pane;
        let hidden_terminal = hidden_workspace.terminal_id(hidden_pane).cloned().unwrap();
        app.state.view.pane_infos = active_workspace.tabs[0]
            .layout
            .panes(ratatui::layout::Rect::new(0, 0, 100, 30));
        app.state.view.terminal_area = ratatui::layout::Rect::new(0, 0, 100, 30);
        app.state.workspaces = vec![active_workspace, hidden_workspace];
        app.state.active = Some(0);
        app.state.ensure_test_terminals();
        app.state.host_terminal_theme = crate::terminal_theme::TerminalTheme {
            foreground: Some(crate::terminal_theme::RgbColor {
                r: 220,
                g: 220,
                b: 220,
            }),
            background: Some(crate::terminal_theme::RgbColor {
                r: 20,
                g: 20,
                b: 20,
            }),
            ..Default::default()
        };
        for terminal_id in [&active_terminal, &hidden_terminal] {
            app.state
                .terminals
                .get_mut(terminal_id)
                .expect("test terminal should exist")
                .pending_agent_resume_plan = Some(crate::agent_resume::AgentResumePlan {
                agent: "codex".into(),
                argv: long_running_test_argv(),
                dedupe_key: format!("herdr:codex\0codex\0Id\0{terminal_id}"),
            });
        }
        app.pending_agent_resume_deadline =
            Some(std::time::Instant::now() - std::time::Duration::from_millis(1));

        let now = Instant::now();
        assert!(app.start_pending_agent_resumes(now, false));
        assert!(app.terminal_runtimes.get(&active_terminal).is_some());
        assert!(app.terminal_runtimes.get(&hidden_terminal).is_none());
        assert!(!app.start_pending_agent_resumes(now, true));
        assert!(
            app.start_pending_agent_resumes(now + std::time::Duration::from_millis(100), false,)
        );
        assert!(app.terminal_runtimes.get(&hidden_terminal).is_some());
        assert!(
            app.pending_agent_resume_deadline.is_none(),
            "launched pending resumes should clear the wakeup deadline"
        );

        for (_, runtime) in app.terminal_runtimes.drain() {
            runtime.shutdown();
        }
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn pending_agent_resume_launches_inactive_tab_panes_with_current_terminal_area() {
        let mut app = test_app();
        let mut workspace = crate::workspace::Workspace::test_new("tabs");
        let active_pane = workspace.tabs[0].root_pane;
        let inactive_tab = workspace.test_add_tab(Some("agents"));
        let inactive_pane = workspace.tabs[inactive_tab].root_pane;
        let inactive_terminal = workspace.tabs[inactive_tab]
            .terminal_id(inactive_pane)
            .cloned()
            .unwrap();
        app.state.view.pane_infos = workspace.tabs[0]
            .layout
            .panes(ratatui::layout::Rect::new(0, 0, 100, 30));
        app.state.view.terminal_area = ratatui::layout::Rect::new(0, 0, 100, 30);
        app.state.workspaces = vec![workspace];
        app.state.active = Some(0);
        app.state.ensure_test_terminals();
        assert!(app
            .state
            .workspaces
            .first()
            .and_then(|ws| ws.tabs[0].terminal_id(active_pane))
            .is_some());
        app.state.host_terminal_theme = crate::terminal_theme::TerminalTheme {
            foreground: Some(crate::terminal_theme::RgbColor {
                r: 220,
                g: 220,
                b: 220,
            }),
            background: Some(crate::terminal_theme::RgbColor {
                r: 20,
                g: 20,
                b: 20,
            }),
            ..Default::default()
        };
        app.state
            .terminals
            .get_mut(&inactive_terminal)
            .expect("inactive tab terminal should exist")
            .pending_agent_resume_plan = Some(crate::agent_resume::AgentResumePlan {
            agent: "codex".into(),
            argv: long_running_test_argv(),
            dedupe_key: "herdr:codex\0codex\0Id\0inactive-tab-session".into(),
        });

        assert!(app.start_pending_agent_resumes(Instant::now(), false));
        assert!(app.terminal_runtimes.get(&inactive_terminal).is_some());
        assert!(
            app.state
                .terminals
                .get(&inactive_terminal)
                .expect("inactive tab terminal should still exist")
                .pending_agent_resume_plan
                .is_none(),
            "inactive tab restored panes should not wait for tab focus"
        );

        for (_, runtime) in app.terminal_runtimes.drain() {
            runtime.shutdown();
        }
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn pending_agent_resume_launches_zoom_hidden_active_tab_panes() {
        let mut app = test_app();
        let mut workspace = crate::workspace::Workspace::test_new("zoomed");
        let hidden_pane = workspace.tabs[0].root_pane;
        let visible_pane = workspace.test_split(ratatui::layout::Direction::Horizontal);
        workspace.tabs[0].zoomed = true;
        let hidden_terminal = workspace.terminal_id(hidden_pane).cloned().unwrap();
        app.state.view.pane_infos = vec![crate::layout::PaneInfo {
            id: visible_pane,
            rect: ratatui::layout::Rect::new(0, 0, 100, 30),
            inner_rect: ratatui::layout::Rect::new(1, 1, 98, 28),
            scrollbar_rect: None,
            borders: ratatui::widgets::Borders::ALL,
            is_focused: true,
        }];
        app.state.view.terminal_area = ratatui::layout::Rect::new(0, 0, 100, 30);
        app.state.workspaces = vec![workspace];
        app.state.active = Some(0);
        app.state.ensure_test_terminals();
        app.state.host_terminal_theme = crate::terminal_theme::TerminalTheme {
            foreground: Some(crate::terminal_theme::RgbColor {
                r: 220,
                g: 220,
                b: 220,
            }),
            background: Some(crate::terminal_theme::RgbColor {
                r: 20,
                g: 20,
                b: 20,
            }),
            ..Default::default()
        };
        app.state
            .terminals
            .get_mut(&hidden_terminal)
            .expect("hidden zoom pane terminal should exist")
            .pending_agent_resume_plan = Some(crate::agent_resume::AgentResumePlan {
            agent: "codex".into(),
            argv: long_running_test_argv(),
            dedupe_key: "herdr:codex\0codex\0Id\0zoom-hidden-session".into(),
        });

        assert!(app.start_pending_agent_resumes(Instant::now(), false));
        assert!(app.terminal_runtimes.get(&hidden_terminal).is_some());
        assert!(
            app.state
                .terminals
                .get(&hidden_terminal)
                .expect("hidden zoom pane terminal should still exist")
                .pending_agent_resume_plan
                .is_none(),
            "zoom-hidden restored panes should not wait for pane focus"
        );

        for (_, runtime) in app.terminal_runtimes.drain() {
            runtime.shutdown();
        }
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn pending_agent_resume_uses_current_terminal_area_for_background_panes() {
        let mut app = test_app();
        let previous_workspace = crate::workspace::Workspace::test_new("previous");
        let previous_pane = previous_workspace.tabs[0].root_pane;
        let previous_terminal = previous_workspace
            .terminal_id(previous_pane)
            .cloned()
            .unwrap();
        let current_workspace = crate::workspace::Workspace::test_new("current");
        app.state.view.pane_infos = previous_workspace.tabs[0]
            .layout
            .panes(ratatui::layout::Rect::new(0, 0, 100, 30));
        app.state.view.terminal_area = ratatui::layout::Rect::new(0, 0, 80, 24);
        app.state.workspaces = vec![previous_workspace, current_workspace];
        app.state.active = Some(1);
        app.state.ensure_test_terminals();
        app.state.host_terminal_theme = crate::terminal_theme::TerminalTheme {
            foreground: Some(crate::terminal_theme::RgbColor {
                r: 220,
                g: 220,
                b: 220,
            }),
            background: Some(crate::terminal_theme::RgbColor {
                r: 20,
                g: 20,
                b: 20,
            }),
            ..Default::default()
        };
        app.state
            .terminals
            .get_mut(&previous_terminal)
            .expect("test terminal should exist")
            .pending_agent_resume_plan = Some(crate::agent_resume::AgentResumePlan {
            agent: "codex".into(),
            argv: long_running_test_argv(),
            dedupe_key: "herdr:codex\0codex\0Id\0codex-session".into(),
        });

        app.sync_pending_agent_resume_deadline(std::time::Instant::now());
        assert!(app.pending_agent_resume_deadline.is_some());
        assert!(app.start_pending_agent_resumes(Instant::now(), false));
        assert!(app.terminal_runtimes.get(&previous_terminal).is_some());
        assert!(
            app.state
                .terminals
                .get(&previous_terminal)
                .expect("previous terminal should still exist")
                .pending_agent_resume_plan
                .is_none(),
            "background restored panes should not wait for focus once terminal area is known"
        );

        for (_, runtime) in app.terminal_runtimes.drain() {
            runtime.shutdown();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pending_agent_resume_launches_with_inner_rect_size() {
        let mut app = test_app();
        let mut workspace = crate::workspace::Workspace::test_new("split");
        let pane_id = workspace.test_split(ratatui::layout::Direction::Horizontal);
        let terminal_id = workspace.terminal_id(pane_id).cloned().unwrap();
        app.state.view.pane_infos = vec![crate::layout::PaneInfo {
            id: pane_id,
            rect: ratatui::layout::Rect::new(0, 0, 100, 30),
            inner_rect: ratatui::layout::Rect::new(1, 1, 98, 28),
            scrollbar_rect: None,
            borders: ratatui::widgets::Borders::ALL,
            is_focused: true,
        }];
        app.state.view.terminal_area = ratatui::layout::Rect::new(0, 0, 100, 30);
        app.state.workspaces = vec![workspace];
        app.state.active = Some(0);
        app.state.ensure_test_terminals();
        app.state.host_terminal_theme = crate::terminal_theme::TerminalTheme {
            foreground: Some(crate::terminal_theme::RgbColor {
                r: 220,
                g: 220,
                b: 220,
            }),
            background: Some(crate::terminal_theme::RgbColor {
                r: 20,
                g: 20,
                b: 20,
            }),
            ..Default::default()
        };
        app.state
            .terminals
            .get_mut(&terminal_id)
            .expect("test terminal should exist")
            .pending_agent_resume_plan = Some(crate::agent_resume::AgentResumePlan {
            agent: "codex".into(),
            argv: long_running_test_argv(),
            dedupe_key: "herdr:codex\0codex\0Id\0codex-session".into(),
        });

        assert!(app.start_pending_agent_resumes(Instant::now(), false));
        assert_eq!(
            app.terminal_runtimes
                .get(&terminal_id)
                .expect("pending resume should launch")
                .current_size(),
            (28, 98)
        );

        for (_, runtime) in app.terminal_runtimes.drain() {
            runtime.shutdown();
        }
    }
}
