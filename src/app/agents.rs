use std::time::{Duration, Instant};

use bytes::Bytes;

use super::{terminal_targets::TerminalTargetError, App};
use crate::api::schema::AgentStartParams;

const DEFAULT_AGENT_START_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const MAX_AGENT_START_TIMEOUT: Duration = Duration::from_secs(300);
pub(crate) const AGENT_START_SETTLE_DELAY: Duration = Duration::from_secs(3);
const INVALID_AGENT_TIMEOUT_MESSAGE: &str =
    "agent start timeout must be greater than 3000ms and at most 300000ms";
const INVALID_AGENT_NAME_MESSAGE: &str = "agent name must start with a lowercase letter and contain only lowercase letters, digits, '-' or '_' (1-32 characters)";

fn valid_agent_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some('a'..='z'))
        && name.len() <= 32
        && chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '-' | '_'))
}

impl App {
    /// Discovers and caches the live Antigravity CLI (`agy`) conversation ID as a
    /// stable `agent_session` when an `agy` pane has not reported one via hooks.
    ///
    /// When `force` is true, re-inspects live process descriptors even when a
    /// session is already cached (e.g. `guest.invite` / guest probe).
    pub(super) fn refresh_agy_agent_session(
        &mut self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
        force: bool,
    ) {
        let Some(terminal_id) = self
            .state
            .workspaces
            .get(ws_idx)
            .and_then(|ws| ws.terminal_id(pane_id))
            .cloned()
        else {
            return;
        };
        let (is_agy, has_hook_session, has_session) = match self.state.terminals.get(&terminal_id) {
            Some(terminal) => (
                terminal.effective_known_agent() == Some(crate::detect::Agent::Antigravity),
                terminal
                    .hook_authority
                    .as_ref()
                    .and_then(|authority| authority.session_ref.as_ref())
                    .is_some(),
                super::creation::terminal_agent_session_info(terminal).is_some(),
            ),
            None => return,
        };
        if !is_agy || has_hook_session || (!force && has_session) {
            return;
        }
        let shell_pid = self
            .lookup_runtime(ws_idx, pane_id)
            .and_then(|(runtime, _)| runtime.child_pid());
        let Some(conv_id) =
            crate::agent_transcript::agy::resolve_conversation_id(shell_pid, None, None)
        else {
            return;
        };
        let Some(session_ref) = crate::agent_resume::AgentSessionRef::id(conv_id) else {
            return;
        };
        if let Some(terminal) = self.state.terminals.get_mut(&terminal_id) {
            let next = crate::agent_resume::PersistedAgentSession {
                source: "herdr:antigravity_cli".to_string(),
                agent: "agy".to_string(),
                session_ref,
            };
            if terminal.persisted_agent_session.as_ref() != Some(&next) {
                terminal.set_persisted_agent_session(next);
            }
        }
    }

    /// Populates missing `agy` `agent_session` entries across all local panes before
    /// answering `agent.list`, skipping panes that already have a session cached.
    pub(super) fn refresh_missing_agy_agent_sessions(&mut self) {
        let mut targets = Vec::new();
        for (ws_idx, ws) in self.state.workspaces.iter().enumerate() {
            for tab in &ws.tabs {
                for pane_id in tab.layout.pane_ids() {
                    let Some(terminal_id) = ws.terminal_id(pane_id) else {
                        continue;
                    };
                    let Some(terminal) = self.state.terminals.get(terminal_id) else {
                        continue;
                    };
                    let is_agy =
                        terminal.effective_known_agent() == Some(crate::detect::Agent::Antigravity);
                    let missing = super::creation::terminal_agent_session_info(terminal).is_none();
                    if is_agy && missing {
                        targets.push((ws_idx, pane_id));
                    }
                }
            }
        }
        for (ws_idx, pane_id) in targets {
            self.refresh_agy_agent_session(ws_idx, pane_id, false);
        }
    }

    pub(super) fn archived_agent_infos(
        &self,
    ) -> impl Iterator<Item = crate::api::schema::AgentInfo> + '_ {
        self.state
            .archived_agents
            .iter()
            .map(|record| archived_agent_info(record, &self.agent_avatars))
    }

    pub(crate) fn collect_agent_infos(&self) -> Vec<crate::api::schema::AgentInfo> {
        // Live agents derived from panes, then the paneless archived store. The
        // archived entries bypass the `is_agent_terminal` pane gate (they have no
        // pane) and carry the `archived` block that marks them; older clients that
        // ignore the field see them as ordinary idle agents.
        self.state
            .workspaces
            .iter()
            .enumerate()
            .flat_map(|(ws_idx, ws)| {
                ws.tabs.iter().flat_map(move |tab| {
                    tab.layout
                        .pane_ids()
                        .into_iter()
                        .filter_map(move |pane_id| self.listed_agent_info(ws_idx, pane_id))
                })
            })
            .chain(self.archived_agent_infos())
            .collect()
    }

    pub(super) fn reconcile_managed_agent_target(&mut self, target: &str) {
        let Ok(resolved) = self.resolve_agent_target(target) else {
            return;
        };
        let Some(terminal_id) = self
            .state
            .workspaces
            .get(resolved.ws_idx)
            .and_then(|workspace| workspace.terminal_id(resolved.pane_id))
            .cloned()
        else {
            return;
        };
        let changed = self
            .state
            .terminals
            .get_mut(&terminal_id)
            .is_some_and(|terminal| terminal.reconcile_managed_agent_at(Instant::now(), false));
        if changed {
            self.state.mark_session_dirty();
            self.schedule_session_save();
            self.emit_pane_updated(resolved.ws_idx, resolved.pane_id);
        }
    }

    pub(super) fn agent_info_for_target(
        &self,
        target: &str,
    ) -> Result<crate::api::schema::AgentInfo, TerminalTargetError> {
        let resolved = self.resolve_agent_target(target)?;
        self.agent_info(resolved.ws_idx, resolved.pane_id)
            .ok_or_else(|| TerminalTargetError::NotFound {
                target: target.to_string(),
            })
    }

    pub(super) fn focus_agent_target(
        &mut self,
        target: &str,
    ) -> Result<crate::api::schema::AgentInfo, TerminalTargetError> {
        let resolved = self.resolve_agent_target(target)?;
        self.state
            .focus_pane_in_workspace(resolved.ws_idx, resolved.pane_id);
        self.state.mark_active_tab_seen();
        self.state.mode = crate::app::Mode::Terminal;
        self.agent_info(resolved.ws_idx, resolved.pane_id)
            .ok_or_else(|| TerminalTargetError::NotFound {
                target: target.to_string(),
            })
    }

    pub(super) fn rename_agent_target(
        &mut self,
        params: crate::api::schema::AgentRenameParams,
    ) -> Result<crate::api::schema::AgentInfo, AgentRenameError> {
        let guarded = params.has_preconditions();
        let crate::api::schema::AgentRenameParams {
            target,
            name,
            expected_name,
            expect_inactive,
        } = params;
        let target = target.as_str();
        let resolved = self
            .resolve_agent_rename_target(target)
            .map_err(AgentRenameError::Target)?;
        // The caller's preconditions (#377), read in the same `&mut self` call
        // that applies the change, so a rename landing between the caller's
        // `agent.list` and this request is refused rather than overwritten.
        if guarded {
            let terminal = self
                .state
                .terminals
                .get(resolved.terminal_id.as_str())
                .ok_or_else(|| {
                    AgentRenameError::Target(TerminalTargetError::NotFound {
                        target: target.to_string(),
                    })
                })?;
            if let Some(expected) = expected_name {
                if terminal.agent_name.as_deref().unwrap_or_default() != expected {
                    return Err(AgentRenameError::NameChanged {
                        expected,
                        current: terminal.agent_name.clone(),
                    });
                }
            }
            // Live is what #364 does not take for an inactive claim.
            if expect_inactive == Some(true) && !terminal.holds_inactive_agent_claim() {
                return Err(AgentRenameError::Active);
            }
        }
        let normalized_name = match name {
            Some(name) if valid_agent_name(&name) => Some(name),
            Some(_) => return Err(AgentRenameError::InvalidName),
            None => None,
        };

        if let Some(name) = normalized_name.as_deref() {
            let conflicts = self.agent_name_conflicts(name, &resolved.terminal_id);
            if !conflicts.is_empty() {
                return Err(AgentRenameError::DuplicateName {
                    name: name.to_string(),
                    candidates: conflicts,
                });
            }
        }

        let Some(terminal) = self
            .state
            .terminals
            .values_mut()
            .find(|terminal| terminal.id.to_string() == resolved.terminal_id)
        else {
            return Err(AgentRenameError::Target(TerminalTargetError::NotFound {
                target: target.to_string(),
            }));
        };
        if terminal.managed_agent_launch_pending() {
            return Err(AgentRenameError::PendingLaunch);
        }
        // A pane restored without its agent still holds the agent's name and
        // session. Its owner may move the name or clear it; a clear forgets
        // the session too. Not while a restart or a session transfer is about
        // to relaunch the agent into it.
        let inactive = terminal.holds_inactive_agent_claim();
        if inactive
            && (terminal.pending_agent_resume_plan.is_some()
                || terminal
                    .session_transfer
                    .as_ref()
                    .is_some_and(|transfer| transfer.restart_owns_source()))
        {
            return Err(AgentRenameError::PendingLaunch);
        }
        let previous_name = terminal.agent_name.clone();
        let renaming_to_new = normalized_name.is_some();
        if renaming_to_new {
            terminal.begin_agent_rename_sync(previous_name.as_deref());
        }
        match normalized_name {
            Some(name) => terminal.set_agent_name(name),
            None if inactive => terminal.forget_inactive_agent_claim(),
            None => terminal.clear_agent_name(),
        }
        let new_name = terminal.agent_name.clone();
        self.state.mark_session_dirty();
        self.schedule_session_save();
        // The owner's folders and stars hold names: they move to the new
        // name, also when the agent is named again after a clear (#329). A
        // clear alone keeps them under the old name. A clear that forgot an
        // inactive claim remembers no name for this pane: the agent that
        // takes the old name next gets its folder and star.
        let terminals = self.agent_groups_terminals();
        let groups = if inactive && new_name.is_none() {
            self.agent_groups
                .forget_terminal(&resolved.terminal_id, |terminal_id| {
                    terminals.contains(terminal_id)
                })
        } else {
            self.agent_groups
                .follow_rename(
                    &resolved.terminal_id,
                    previous_name.as_deref(),
                    new_name.as_deref(),
                    |terminal_id| terminals.contains(terminal_id),
                )
                .map(drop)
        };
        if renaming_to_new {
            if let Some(terminal) = self.state.terminals.get(resolved.terminal_id.as_str()) {
                terminal.finish_agent_rename_sync();
            }
        }
        if let Err(err) = groups {
            tracing::warn!(err = %err, "agent groups did not follow the rename");
        }
        self.emit_pane_updated(resolved.ws_idx, resolved.pane_id);
        let agent = self
            .pane_agent_info(resolved.ws_idx, resolved.pane_id)
            .ok_or_else(|| {
                AgentRenameError::Target(TerminalTargetError::NotFound {
                    target: target.to_string(),
                })
            })?;
        // A guest's grant is this terminal's agent: it keeps the agent under
        // its new name, also when the agent had no name before (#327). An
        // inactive agent's grants follow under the kind its claim recorded.
        #[cfg(unix)]
        if let Some(new) = agent.name.as_deref() {
            let kind = agent.agent.as_deref().or_else(|| {
                self.state
                    .terminals
                    .get(resolved.terminal_id.as_str())
                    .and_then(|terminal| terminal.inactive_agent_kind())
            });
            if let Some(kind) = kind {
                crate::guest::follow_rename(
                    &agent.terminal_id,
                    previous_name.as_deref(),
                    new,
                    kind,
                );
            }
        }
        Ok(agent)
    }

    /// Terminal ids the agent groups store may remember a cleared name for:
    /// every live terminal and every archived agent's (unarchive keeps it).
    pub(super) fn agent_groups_terminals(&self) -> std::collections::HashSet<String> {
        self.state
            .terminals
            .keys()
            .map(ToString::to_string)
            .chain(
                self.state
                    .archived_agents
                    .iter()
                    .map(|record| record.terminal_id.clone()),
            )
            .collect()
    }

    /// Runs [`Self::follow_recreated_guest_agents`] once after terminals,
    /// agents or their sessions changed (and once at startup). The server
    /// loop calls it on every pass; changes since the last pass share one run.
    #[cfg(unix)]
    pub(crate) fn follow_recreated_guest_agents_if_changed(&mut self) {
        if std::mem::take(&mut self.state.agents_changed) {
            self.agent_messages.agents_changed();
            self.follow_recreated_guest_agents();
        }
    }

    /// A guest grant whose terminal is gone follows its agent's harness
    /// session to the one terminal now holding it, as when the owner recreated
    /// the agent with `herdr agent start` (see
    /// [`crate::guest::follow_recreated_agents`]). Every terminal holding a
    /// session counts, archived ones too; only a live local agent takes the
    /// grant.
    #[cfg(unix)]
    fn follow_recreated_guest_agents(&self) {
        let mut panes = std::collections::HashMap::new();
        for (ws_idx, ws) in self.state.workspaces.iter().enumerate() {
            for tab in &ws.tabs {
                for pane_id in tab.layout.pane_ids() {
                    if let Some(terminal_id) = tab.terminal_id(pane_id) {
                        panes.insert(terminal_id.as_str(), (ws_idx, pane_id));
                    }
                }
            }
        }
        let live = self
            .state
            .terminals
            .iter()
            .filter_map(|(terminal_id, terminal)| {
                let session = super::creation::terminal_agent_session_info(terminal)?;
                let agent = panes
                    .get(terminal_id.as_str())
                    .and_then(|&(ws_idx, pane_id)| self.agent_info(ws_idx, pane_id))
                    .filter(|agent| {
                        agent.machine_id.is_none()
                            && agent.archived.is_none()
                            && agent.session_transfer.is_none()
                    });
                Some(crate::guest::SessionHolder {
                    terminal_id: terminal_id.to_string(),
                    session,
                    kind: agent.as_ref().and_then(|agent| agent.agent.clone()),
                    name: agent.and_then(|agent| agent.name),
                })
            });
        let archived =
            self.state
                .archived_agents
                .iter()
                .map(|record| crate::guest::SessionHolder {
                    terminal_id: record.terminal_id.clone(),
                    session: crate::api::schema::AgentSessionInfo {
                        source: record.agent_session.source.clone(),
                        agent: record.agent_session.agent.clone(),
                        kind: record.agent_session.kind,
                        value: record.agent_session.value.clone(),
                    },
                    kind: None,
                    name: None,
                });
        let holders: Vec<_> = live.chain(archived).collect();
        crate::guest::follow_recreated_agents(&self.agent_groups_terminals(), &holders);
    }

    /// The agent in `terminal_id` took `name` without a rename (started or
    /// unarchived with it): a clear another terminal remembered for that name
    /// must not carry this agent's folder and star away.
    fn agent_groups_name_taken(&self, terminal_id: &str, name: &str) {
        let terminals = self.agent_groups_terminals();
        if let Err(err) = self
            .agent_groups
            .name_taken(terminal_id, name, |id| terminals.contains(id))
        {
            tracing::warn!(err = %err, "agent groups did not record the new name");
        }
    }

    /// Record the names agents took back when they resumed their session in
    /// their terminal (#480), as `agent start` and unarchive record theirs.
    pub(super) fn record_retaken_agent_names(&mut self) {
        for (terminal_id, name) in std::mem::take(&mut self.state.retaken_agent_names) {
            self.agent_groups_name_taken(terminal_id.as_str(), &name);
        }
    }

    /// The terminal id an `agent.avatar.*` target names: a live agent (as for
    /// `agent.rename`), an archived agent's name or terminal id, or the id of
    /// any terminal this server holds. The last keeps a paused guest grant,
    /// pinned by terminal id, able to fetch its picture.
    pub(super) fn avatar_terminal_id(
        &self,
        target: &str,
    ) -> Result<String, crate::api::schema::ErrorBody> {
        match self.resolve_agent_target(target) {
            Ok(resolved) => return Ok(resolved.terminal_id),
            Err(err @ TerminalTargetError::Ambiguous { .. }) => {
                return Err(self.agent_target_error_body(err))
            }
            Err(TerminalTargetError::NotFound { .. }) => {}
        }
        if let Some(record) = self
            .state
            .archived_agents
            .iter()
            .find(|record| archived_matches_target(record, target))
        {
            return Ok(record.terminal_id.clone());
        }
        if self.state.terminals.contains_key(target) {
            return Ok(target.to_string());
        }
        Err(self.agent_target_error_body(TerminalTargetError::NotFound {
            target: target.to_string(),
        }))
    }

    /// Archive an agent (issue #173): release its pane but preserve the session
    /// so it can be resumed later. Record-then-release — the resume identity is
    /// captured into `AppState.archived_agents` FIRST, then the process is
    /// released and the now-empty pane removed. Idempotent: archiving an
    /// already-archived name/terminal id is a no-op that returns the record.
    pub(super) fn archive_agent_target(
        &mut self,
        target: &str,
        reason: Option<String>,
        by: String,
        parked_work: Vec<serde_json::Value>,
        force: bool,
        at: String,
    ) -> Result<crate::api::schema::AgentInfo, AgentArchiveError> {
        // Idempotent no-op if already archived.
        if let Some(existing) = self
            .state
            .archived_agents
            .iter()
            .find(|record| archived_matches_target(record, target))
        {
            return Ok(archived_agent_info(existing, &self.agent_avatars));
        }

        let resolved = self
            .resolve_agent_target(target)
            .map_err(AgentArchiveError::Target)?;

        let info = self
            .agent_info(resolved.ws_idx, resolved.pane_id)
            .ok_or(AgentArchiveError::NotAgent)?;
        if !force && matches!(info.agent_status, crate::api::schema::AgentStatus::Working) {
            return Err(AgentArchiveError::Working);
        }

        let Some(terminal_id) = self
            .state
            .workspaces
            .get(resolved.ws_idx)
            .and_then(|workspace| workspace.terminal_id(resolved.pane_id))
            .cloned()
        else {
            return Err(AgentArchiveError::NotAgent);
        };

        // Capture the resume identity BEFORE anything is released, so dropping the
        // TerminalState below loses nothing.
        let terminal = self
            .state
            .terminals
            .get(&terminal_id)
            .ok_or(AgentArchiveError::NotAgent)?;
        let Some((source, agent, session_ref)) = Self::terminal_resume_source(terminal) else {
            return Err(AgentArchiveError::NoResumableSession);
        };
        let name = terminal.agent_name.clone();
        // The pane's user-facing label, captured so an unarchive can put it back.
        // It lives on the TERMINAL, but it identifies the PANE, and the pane is about
        // to be destroyed — so if it is not taken here it cannot be recovered at all.
        // Fleet tooling binds a role to its pane by this label, which is why losing it
        // silently unhooks a restored agent from the channel that addresses it.
        let pane_label = terminal.manual_label.clone();
        let fence = terminal.fence_identity.clone();
        let topics_enabled = terminal.agent_topics_enabled;
        // Kept pending: the unarchive's launch resolves it like any other launch.
        let topics_switch_pending = terminal.topics_switch_pending;
        let cwd = terminal.cwd.clone();
        let occupant_generation = terminal.occupant_generation;
        let kind = terminal
            .managed_agent_kind()
            .map(|agent| crate::detect::agent_label(agent).to_string())
            .unwrap_or_else(|| agent.clone());

        self.state
            .archived_agents
            .push(crate::persist::ArchivedAgentSnapshot {
                name,
                kind,
                terminal_id: terminal_id.to_string(),
                agent_session: crate::persist::PaneAgentSessionSnapshot {
                    source,
                    agent,
                    kind: session_ref.kind,
                    value: session_ref.value,
                },
                cwd,
                occupant_generation,
                archived: crate::persist::ArchivedAgentMeta { at, by, reason },
                parked_work,
                // Where it came from. `info` was built above from this very pane, so
                // both ids are already resolved public ids — the same strings
                // `parse_tab_id` / `parse_workspace_id` take back.
                origin_workspace_id: Some(info.workspace_id.clone()),
                origin_tab_id: Some(info.tab_id.clone()),
                pane_label,
                fence: Some(fence),
                topics_enabled,
                topics_switch_pending,
            });

        // Release the pane's process, then remove the now-empty pane. The session
        // was captured above, so this is a safe, non-`release_agent_with_mutation`
        // teardown.
        self.shutdown_terminal_runtime(terminal_id.clone());
        let removed_pane = self
            .state
            .removed_pane_record(resolved.ws_idx, resolved.pane_id);
        let should_close_workspace = self
            .state
            .workspaces
            .get_mut(resolved.ws_idx)
            .is_some_and(|workspace| workspace.close_pane(resolved.pane_id));
        self.state.cleanup_removed_panes([removed_pane]);
        if should_close_workspace {
            self.state.selected = resolved.ws_idx;
            self.state.close_selected_workspace();
        } else {
            self.state.remove_unattached_terminal_ids([terminal_id]);
        }
        self.shutdown_detached_terminal_runtimes();

        self.state.mark_session_dirty();
        self.schedule_session_save();

        let record = self
            .state
            .archived_agents
            .last()
            .ok_or(AgentArchiveError::NotAgent)?;
        Ok(archived_agent_info(record, &self.agent_avatars))
    }

    /// Unarchive an agent (issue #173): resume the stored session into a fresh
    /// pane, preserving the agent's terminal identity. Mirrors the restore path —
    /// a new terminal carries the resume plan and no runtime; the pending-resume
    /// loop spawns the shell and relaunches with the agent's resume command.
    ///
    /// When `fresh` is set, the resume plan is skipped entirely: the preserved
    /// terminal identity comes back hosting a clean agent of the archived
    /// `kind` in the archived `cwd`. This is the operator's escape hatch when
    /// the stored session is gone or unwanted.
    pub(super) fn unarchive_agent_target(
        &mut self,
        target: &str,
        fresh: bool,
    ) -> Result<crate::api::schema::AgentInfo, AgentUnarchiveError> {
        let Some(index) = self
            .state
            .archived_agents
            .iter()
            .position(|record| archived_matches_target(record, target))
        else {
            return Err(AgentUnarchiveError::NotFound);
        };

        // Build the resume plan before removing the record, so a plan failure —
        // or a lost session file — leaves the archive intact. `--fresh` skips
        // this entirely and starts a clean agent instead.
        let resume = if fresh {
            None
        } else {
            let record = &self.state.archived_agents[index];
            let Some(mut persisted) = crate::agent_resume::session_ref_from_snapshot(
                &record.agent_session.source,
                &record.agent_session.agent,
                record.agent_session.kind,
                &record.agent_session.value,
            ) else {
                return Err(AgentUnarchiveError::NoResumablePlan);
            };
            if persisted.session_ref.kind == crate::agent_resume::AgentSessionRefKind::Path
                && crate::detect::parse_agent_label(&record.agent_session.agent)
                    == Some(crate::detect::Agent::Omp)
            {
                if let crate::agent_transcript::omp_path::OmpSessionPathResolution::Relocated(
                    new_path,
                ) = crate::agent_transcript::omp_path::resolve_omp_session_path(
                    std::path::Path::new(&persisted.session_ref.value),
                ) {
                    if let Some(new_ref) = new_path
                        .to_str()
                        .and_then(crate::agent_resume::AgentSessionRef::path)
                    {
                        persisted.session_ref = new_ref;
                    }
                }
            }
            let Some(plan) = crate::agent_resume::plan(
                &record.agent_session.source,
                &record.agent_session.agent,
                &persisted.session_ref,
            ) else {
                return Err(AgentUnarchiveError::NoResumablePlan);
            };

            // Fail-loud existence probe for PATH-kind session refs only (pi/omp):
            // if the archived session file is gone, resuming it would silently
            // start a brand-new session, so refuse and point the operator at
            // `--fresh`. Runs after the plan is built and before the record is
            // removed, so a miss leaves the archive intact — mirroring the
            // plan-failure contract above.
            //
            // ID-kind refs (claude/codex/kimi and the other id-kind harnesses)
            // are not probed here — resume is attempted exactly as before.
            // H3: add a per-harness id->session-path locator (claude
            // ~/.claude/projects/<slug>/<id>.jsonl, codex/kimi dirs) so id-kind
            // harnesses also get this fail-loud probe.
            if persisted.session_ref.kind == crate::agent_resume::AgentSessionRefKind::Path
                && !std::path::Path::new(&persisted.session_ref.value).exists()
            {
                return Err(AgentUnarchiveError::SessionLost);
            }

            Some((persisted, plan))
        };

        // REFUSE A SECOND PROCESS ON ONE SESSION.
        //
        // Nothing else stops this: resuming a session a live agent already holds puts
        // two harness processes on one transcript, and it has happened on a real box —
        // one agent started as a workaround while its twin was archived, then the twin
        // was unarchived. Both then wrote org acknowledgements that could not be
        // attributed to either process.
        //
        // Checked BEFORE the record is removed, so a refusal leaves the archive intact
        // and retryable — the same fail-loud contract as the plan and session-file
        // checks above. Skipped for `fresh`, which resumes nothing and so cannot
        // duplicate anything.
        if let Some((_, plan)) = resume.as_ref() {
            let key = crate::agent_resume::dedupe_key(
                &self.state.archived_agents[index].agent_session.source,
                &plan.agent,
                &crate::agent_resume::AgentSessionRef {
                    kind: self.state.archived_agents[index].agent_session.kind,
                    value: self.state.archived_agents[index]
                        .agent_session
                        .value
                        .clone(),
                },
            );
            if let Some(pane) = self.live_pane_holding_session(&key) {
                return Err(AgentUnarchiveError::SessionInUse { pane });
            }
        }

        let record = self.state.archived_agents.remove(index);
        let terminal_id = crate::terminal::TerminalId::from_persisted(record.terminal_id.clone());
        let pane_id = crate::layout::PaneId::alloc();
        let initial_agent = crate::detect::parse_agent_label(match resume.as_ref() {
            Some((_, plan)) => plan.agent.as_str(),
            None => record.kind.as_str(),
        });

        let mut terminal =
            crate::terminal::TerminalState::new(terminal_id.clone(), record.cwd.clone())
                .with_occupant_generation(record.occupant_generation);
        terminal.fence_identity = record.fence_identity();
        terminal.agent_topics_enabled = record.topics_enabled;
        terminal.topics_switch_pending = record.topics_switch_pending;
        if let Some((persisted, plan)) = resume {
            terminal = terminal.with_pending_agent_resume_plan(plan);
            // An unarchive waits for a missing directory like a restore does (#477).
            terminal.restore_dir_wait = Some(crate::terminal::RestoreDirWait::default());
            terminal.set_persisted_agent_session(persisted);
        }
        match (
            record.name.clone(),
            crate::detect::parse_agent_label(&record.kind),
        ) {
            (Some(name), Some(agent_kind)) => terminal.restore_managed_agent(name, agent_kind),
            (Some(name), None) => terminal.set_agent_name(name),
            (None, _) => {}
        }
        if let Some(agent) = initial_agent {
            let _ = terminal.set_detected_state_with_screen_signals_at(
                Some(agent),
                crate::detect::AgentState::Idle,
                false,
                false,
                false,
                false,
                Instant::now(),
            );
        }
        self.state.terminals.insert(terminal_id.clone(), terminal);
        if let Some(name) = record.name.as_deref() {
            self.agent_groups_name_taken(&record.terminal_id, name);
        }

        // Re-apply the pane label BEFORE the pane is placed, so whichever branch below
        // takes it, the restored pane is addressable by the name it had. Fleet tooling
        // binds a role to its pane by this label; a restored agent without one looks
        // healthy and is unreachable on the channel that addresses it.
        if let Some(label) = record.pane_label.clone() {
            if let Some(terminal) = self.state.terminals.get_mut(&terminal_id) {
                terminal.set_manual_label(label);
            }
        }

        let moved = crate::workspace::MovedPane {
            pane_id,
            pane_state: crate::pane::PaneState::new(terminal_id.clone()),
        };

        // PUT IT BACK WHERE IT CAME FROM. Three tiers, most specific first, mirroring
        // `recover_failed_pane_move` — an archive can outlive its tab or its whole
        // workspace, so each tier must degrade rather than fail.
        let ws_idx = self.restore_archived_pane(&record, moved)?;
        self.state.remove_alias_shadowed_by_new_pane(pane_id);
        self.state.mode = crate::app::Mode::Terminal;

        // SPAWN THE RUNTIME NOW — an unarchived pane must never be advertised without
        // one.
        //
        // Everything above rebuilds pure state: a terminal, a pane, a workspace, an
        // armed resume plan. None of that is a live PTY, and the deferred launcher that
        // would have spawned one only collects candidates when `view.terminal_area` is
        // non-zero (`start_pending_agent_resumes`) — geometry a HEADLESS daemon never
        // has. So on a server with no rendering client the PTY was never spawned, while
        // `agent.list` and `pane.list` (which read state and treat the runtime as
        // optional) happily advertised the pane. Every path that needs a real terminal
        // — `pane.read`, `pane.stream`, `agent.read`, `pane.set_pty_size` — then
        // answered `pane_not_found` for a pane the same daemon had just listed, and a
        // client that opened it retried forever.
        //
        // Spawn eagerly on the same headless-safe terms `agent.restart` already uses:
        // `new_pane_size` (falls back to a headless size) and
        // `allow_empty_theme = true`, because an unarchive is an explicit operator
        // action that must not wait on a host theme a headless daemon may never report.
        let (rows, cols) = self
            .state
            .new_pane_size(crate::ui::NewPanePlacement::Existing {
                ws_idx,
                pane: pane_id,
            });
        let started = self.start_pending_agent_resume_for_terminal(&terminal_id, rows, cols, true);
        if started == super::AgentResumeStart::Declined {
            // No plan to resume (`fresh`), or the resume launcher declined. The pane
            // still has to be usable, so give it a plain shell in the archived cwd
            // rather than leave the dead pane this whole block exists to prevent.
            self.spawn_plain_runtime_for_unarchived_pane(ws_idx, pane_id, &terminal_id, rows, cols);
        }

        self.state.mark_session_dirty();
        self.schedule_session_save();

        // FAIL LOUD (#477): the pane is back either way, but a caller must learn when
        // its agent did not come back with it, rather than read a plain shell, a failed
        // pane or a pending wait as success.
        match started {
            super::AgentResumeStart::Started => {}
            super::AgentResumeStart::Declined if fresh => {}
            super::AgentResumeStart::Declined => return Err(AgentUnarchiveError::ResumeDeclined),
            super::AgentResumeStart::Failed => {
                let reason = self
                    .state
                    .terminals
                    .get(&terminal_id)
                    .and_then(|terminal| terminal.restore_error.clone())
                    .unwrap_or_default();
                return Err(AgentUnarchiveError::ResumeFailed { reason });
            }
            // The archived directory is missing for now: the resume scheduler starts the
            // agent once it appears, or fails the pane with a restore error (visible on
            // the pane, in `agent.list` and as a status event) when the wait runs out.
            super::AgentResumeStart::Deferred => {
                let dir = self
                    .state
                    .terminals
                    .get(&terminal_id)
                    .map(|terminal| terminal.cwd.display().to_string())
                    .unwrap_or_default();
                return Err(AgentUnarchiveError::WaitingForDirectory {
                    dir,
                    window: self.missing_dir_wait_window,
                });
            }
        }

        self.agent_info(ws_idx, pane_id)
            .ok_or(AgentUnarchiveError::NoResumablePlan)
    }

    /// Forget an archived agent (issue #291): drop its record from
    /// `AppState.archived_agents` and persist that, returning the record as
    /// `agent.list` rendered it. Only herdr's resume pointer goes; the harness
    /// transcript and session files on disk are deliberately left alone.
    ///
    /// Resolves exactly like `unarchive_agent_target` — the first archived record
    /// whose name or terminal id matches — so the two never disagree about which
    /// record a target names. A target that only matches a LIVE agent is refused:
    /// forgetting is for archived records, and a live agent has to be archived first.
    pub(super) fn forget_archived_agent(
        &mut self,
        target: &str,
    ) -> Result<crate::api::schema::AgentInfo, AgentForgetError> {
        let Some(index) = self
            .state
            .archived_agents
            .iter()
            .position(|record| archived_matches_target(record, target))
        else {
            let live = matches!(
                self.resolve_agent_target(target),
                Ok(_) | Err(TerminalTargetError::Ambiguous { .. })
            ) || self
                .state
                .terminals
                .get(target)
                .is_some_and(|terminal| terminal.is_agent_terminal());
            return Err(if live {
                AgentForgetError::Live
            } else {
                AgentForgetError::NotFound
            });
        };

        let record = self.state.archived_agents.remove(index);
        self.state.mark_session_dirty();
        self.schedule_session_save();

        let info = archived_agent_info(&record, &self.agent_avatars);
        // The picture goes with the record; its image too once unreferenced.
        if let Err(err) = self.agent_avatars.remove(&record.terminal_id) {
            tracing::warn!(terminal_id = %record.terminal_id, err = %err, "failed to drop a forgotten agent's avatar");
        }
        Ok(info)
    }

    /// The public id of a LIVE pane already running the given session, if any.
    ///
    /// Walks panes rather than `state.terminals`, because a terminal can linger detached
    /// after its pane is gone — matching one of those would refuse a legitimate
    /// unarchive, which is the more damaging direction to be wrong in.
    ///
    /// Identity is `agent_resume::dedupe_key`, the same key the restore path already
    /// uses to stop two panes launching one native session, so the two guards agree on
    /// what "the same session" means.
    fn live_pane_holding_session(&self, key: &str) -> Option<String> {
        for (ws_idx, workspace) in self.state.workspaces.iter().enumerate() {
            for tab in workspace.tabs.iter() {
                for pane_id in tab.layout.pane_ids() {
                    let Some(pane) = tab.panes.get(&pane_id) else {
                        continue;
                    };
                    let Some(terminal) = self.state.terminals.get(&pane.attached_terminal_id)
                    else {
                        continue;
                    };
                    if !terminal.is_agent_terminal() {
                        continue;
                    }
                    let Some((source, agent, session_ref)) = Self::terminal_resume_source(terminal)
                    else {
                        continue;
                    };
                    if crate::agent_resume::dedupe_key(&source, &agent, &session_ref) == key {
                        return self
                            .public_pane_id(ws_idx, pane_id)
                            .or_else(|| Some(pane_id.raw().to_string()));
                    }
                }
            }
        }
        None
    }

    /// Put an unarchived pane back where it came from, degrading in three tiers.
    ///
    /// An archive can outlive its tab and even its whole workspace, so each tier falls
    /// through rather than failing:
    ///   1. ORIGINAL TAB still exists -> insert alongside its panes.
    ///   2. ORIGINAL WORKSPACE exists but the tab is gone -> new tab in that workspace.
    ///   3. Neither exists (or the record predates this field) -> a new workspace, which
    ///      is exactly the old behaviour, so nothing regresses for old snapshots.
    ///
    /// Returns the workspace index the pane landed in, and focuses it.
    ///
    /// Reuses the same helpers `pane.move` and its recovery path use — notably
    /// `insert_moved_pane_into_tab`, which registers the public pane number that would
    /// otherwise have to be invented here.
    fn restore_archived_pane(
        &mut self,
        record: &crate::persist::ArchivedAgentSnapshot,
        moved: crate::workspace::MovedPane,
    ) -> Result<usize, AgentUnarchiveError> {
        let pane_id = moved.pane_id;

        // Tier 1: the original tab. `parse_tab_id` returns None if EITHER the workspace
        // or the tab is gone, so a hit here means both are live.
        if let Some((ws_idx, tab_idx)) = record
            .origin_tab_id
            .as_deref()
            .and_then(|tab_id| self.parse_tab_id(tab_id))
        {
            let target = self
                .state
                .workspaces
                .get(ws_idx)
                .and_then(|workspace| workspace.tabs.get(tab_idx))
                .map(|tab| tab.root_pane);
            if let Some(target) = target {
                let moved = match self.state.workspaces[ws_idx].insert_moved_pane_into_tab(
                    tab_idx,
                    target,
                    moved,
                    ratatui::layout::Direction::Horizontal,
                    0.5,
                    true,
                ) {
                    Ok(_) => {
                        self.state.switch_workspace_tab(ws_idx, tab_idx);
                        self.emit_restored_pane_created(ws_idx, pane_id);
                        self.emit_layout_updated_event(ws_idx, tab_idx);
                        return Ok(ws_idx);
                    }
                    // The layout rejected the target pane; fall through with the pane
                    // handed back intact rather than losing it.
                    Err(moved) => moved,
                };
                return self.restore_into_new_workspace(record, moved);
            }
        }

        // Tier 2: the workspace survived, the tab did not.
        if let Some(ws_idx) = record
            .origin_workspace_id
            .as_deref()
            .and_then(|ws_id| self.parse_workspace_id(ws_id))
        {
            let tab_idx = self.state.workspaces[ws_idx].create_tab_from_existing_pane(
                moved,
                record.name.clone(),
                self.event_tx.clone(),
                self.render_notify.clone(),
                self.render_dirty.clone(),
            );
            self.state.switch_workspace_tab(ws_idx, tab_idx);
            self.emit_tab_created_events(ws_idx, tab_idx);
            self.emit_restored_pane_created(ws_idx, pane_id);
            return Ok(ws_idx);
        }

        // Tier 3: nothing to go back to.
        self.restore_into_new_workspace(record, moved)
    }

    /// Announce a restored pane the same way `pane.split` announces a new one, so
    /// clients learn about it. The new-workspace tier does not need this — its
    /// `emit_workspace_open_events` already covers the pane.
    fn emit_restored_pane_created(&mut self, ws_idx: usize, pane_id: crate::layout::PaneId) {
        let Some(pane) = self.pane_info(ws_idx, pane_id) else {
            return;
        };
        self.emit_event(crate::api::schema::EventEnvelope {
            event: crate::api::schema::EventKind::PaneCreated,
            data: crate::api::schema::EventData::PaneCreated { pane },
        });
    }

    /// The pre-existing restore behaviour, kept as the last tier: a brand-new workspace
    /// for the restored pane. Reached when the origin is gone, or when the record was
    /// written before the origin was captured at all.
    fn restore_into_new_workspace(
        &mut self,
        record: &crate::persist::ArchivedAgentSnapshot,
        moved: crate::workspace::MovedPane,
    ) -> Result<usize, AgentUnarchiveError> {
        let workspace = crate::workspace::Workspace::from_existing_pane(
            record.name.clone(),
            None,
            record.cwd.clone(),
            moved,
            self.event_tx.clone(),
            self.render_notify.clone(),
            self.render_dirty.clone(),
        );
        self.state.workspaces.push(workspace);
        let ws_idx = self.state.workspaces.len() - 1;
        self.state.switch_workspace(ws_idx);
        self.emit_workspace_open_events(ws_idx);
        Ok(ws_idx)
    }

    /// Last-resort shell for a pane that unarchived without a resume plan, so the pane
    /// is openable instead of dead.
    ///
    /// Deliberately NOT `respawn_shell_for_launch_pane`: that path calls
    /// `clear_agent_runtime_identity_after_respawn`, which is right when a launch
    /// command exited and wrong here — preserving the archived agent's identity is the
    /// entire point of an unarchive. Returns whether a runtime was installed; a failure
    /// is logged rather than propagated, because the archive record is already gone and
    /// surfacing the agent without a shell still beats losing it.
    fn spawn_plain_runtime_for_unarchived_pane(
        &mut self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
        terminal_id: &crate::terminal::TerminalId,
        rows: u16,
        cols: u16,
    ) -> bool {
        if self.terminal_runtimes.get(terminal_id).is_some() {
            return true;
        }
        let cwd = match self.state.terminals.get(terminal_id) {
            Some(terminal) => terminal.cwd.clone(),
            None => return false,
        };
        let Some(launch_env) = self.pane_launch_env(
            ws_idx,
            pane_id,
            crate::config::AccountLaunchEnv::unselected(),
        ) else {
            return false;
        };
        let runtime = match crate::terminal::TerminalRuntime::spawn(
            pane_id,
            rows,
            cols,
            cwd,
            self.state.pane_scrollback_limit_bytes,
            self.state.host_terminal_theme,
            self.pane_host_terminal_appearance(),
            crate::pane::PaneShellConfig::new(&self.state.default_shell, self.state.shell_mode),
            &launch_env,
            self.event_tx.clone(),
            self.render_notify.clone(),
            self.render_dirty.clone(),
        ) {
            Ok(runtime) => runtime,
            Err(err) => {
                tracing::warn!(
                    pane = pane_id.raw(),
                    terminal = %terminal_id,
                    err = %err,
                    "unarchive could not spawn a shell for the restored pane"
                );
                return false;
            }
        };
        self.insert_terminal_runtime(terminal_id.clone(), runtime);
        true
    }

    pub(super) fn agent_archive_error_body(
        &self,
        err: AgentArchiveError,
    ) -> crate::api::schema::ErrorBody {
        match err {
            AgentArchiveError::Target(err) => self.agent_target_error_body(err),
            AgentArchiveError::NotAgent => crate::api::schema::ErrorBody {
                code: "agent_not_found".into(),
                message: "agent target does not currently host an agent".into(),
            },
            AgentArchiveError::Working => crate::api::schema::ErrorBody {
                code: "agent_working".into(),
                message: "agent is working / mid-turn; retry with force to archive anyway".into(),
            },
            AgentArchiveError::NoResumableSession => crate::api::schema::ErrorBody {
                code: "no_resumable_session".into(),
                message: "agent has no resumable session to preserve — not a herdrup-launched agent, or none reported".into(),
            },
        }
    }

    pub(super) fn agent_unarchive_error_body(
        &self,
        err: AgentUnarchiveError,
    ) -> crate::api::schema::ErrorBody {
        match err {
            AgentUnarchiveError::NotFound => crate::api::schema::ErrorBody {
                code: "archived_agent_not_found".into(),
                message: "no archived agent matches that name or terminal id".into(),
            },
            AgentUnarchiveError::NoResumablePlan => crate::api::schema::ErrorBody {
                code: "no_resumable_session".into(),
                message: "archived agent has no resumable session for its harness".into(),
            },
            AgentUnarchiveError::SessionLost => crate::api::schema::ErrorBody {
                code: "session_lost".into(),
                message: "archived session file no longer exists; retry with --fresh to start a clean agent"
                    .into(),
            },
            AgentUnarchiveError::SessionInUse { pane } => crate::api::schema::ErrorBody {
                code: "session_in_use".into(),
                message: format!(
                    "pane {pane} is already running this session; retire it first, or retry with --fresh to start a clean agent"
                ),
            },
            AgentUnarchiveError::WaitingForDirectory { dir, window } => {
                crate::api::schema::ErrorBody {
                    code: "agent_waiting_for_directory".into(),
                    message: format!(
                        "the pane is back, but its directory {dir} is missing; waiting up to {} s for it — the agent starts when it appears, otherwise the pane shows why it could not",
                        window.as_secs()
                    ),
                }
            }
            AgentUnarchiveError::ResumeFailed { reason } => crate::api::schema::ErrorBody {
                code: "agent_resume_failed".into(),
                message: format!("the pane is back, but its agent could not be resumed: {reason}"),
            },
            AgentUnarchiveError::ResumeDeclined => crate::api::schema::ErrorBody {
                code: "agent_resume_failed".into(),
                message: "the pane is back with a plain shell, but its agent could not be resumed; see the server log".into(),
            },
        }
    }

    pub(super) fn agent_forget_error_body(
        &self,
        err: AgentForgetError,
    ) -> crate::api::schema::ErrorBody {
        match err {
            AgentForgetError::NotFound => crate::api::schema::ErrorBody {
                code: "agent_not_found".into(),
                message: "no archived agent matches that name or terminal id".into(),
            },
            AgentForgetError::Live => crate::api::schema::ErrorBody {
                code: "archived_agent_not_found".into(),
                message: "that agent is live, not archived; only archived agents can be forgotten — archive it first".into(),
            },
        }
    }

    pub(super) fn start_agent(
        &mut self,
        params: AgentStartParams,
    ) -> Result<(crate::api::schema::AgentInfo, Vec<String>), AgentStartError> {
        let name = params.name;
        if !valid_agent_name(&name) {
            return Err(AgentStartError::InvalidName);
        }
        let Some(kind) = crate::detect::parse_agent_label(&params.kind) else {
            return Err(AgentStartError::UnsupportedKind(params.kind));
        };
        if params
            .args
            .iter()
            .any(|arg| arg.chars().any(char::is_control))
        {
            return Err(AgentStartError::InvalidArgument);
        }
        let persisted_agent_session =
            crate::agent_resume::persisted_session_from_launch_args(kind, &params.args);
        let conflicts = self.agent_name_conflicts(&name, "");
        if !conflicts.is_empty() {
            return Err(AgentStartError::DuplicateName {
                name,
                candidates: conflicts,
            });
        }
        let Some((ws_idx, pane_id)) = self.parse_current_public_pane_id(&params.pane_id) else {
            return Err(AgentStartError::TargetNotFound(params.pane_id));
        };
        let terminal_id = self
            .state
            .workspaces
            .get(ws_idx)
            .and_then(|workspace| workspace.terminal_id(pane_id))
            .cloned()
            .ok_or_else(|| AgentStartError::TargetNotFound(params.pane_id.clone()))?;
        let terminal = self
            .state
            .terminals
            .get(&terminal_id)
            .ok_or_else(|| AgentStartError::TargetNotFound(params.pane_id.clone()))?;
        if terminal.is_agent_terminal() || terminal.managed_agent_kind().is_some() {
            return Err(AgentStartError::TargetBusy(params.pane_id));
        }
        let runtime = self
            .terminal_runtimes
            .get(&terminal_id)
            .ok_or_else(|| AgentStartError::TargetUnavailable(params.pane_id.clone()))?;
        let shell_name = available_shell_name(runtime)
            .ok_or_else(|| AgentStartError::TargetBusy(params.pane_id.clone()))?;
        // The agent runs under its own `[fence.agents]` entry. Its command is typed into
        // the pane's shell, so a shell outside the fence the agent needs (or inside one
        // it is exempt from) is replaced first (docs/next/design/pane-fence.md, section 4).
        let fence = crate::fence::FenceIdentity::Agent(name.clone());
        let respawn_shell = crate::fence::shell_needs_respawn(runtime.child_pid(), &fence)
            .map_err(|err| AgentStartError::Fence(err.to_string()))?;

        // Resolve an optional credential/config-home account for this agent. The
        // pane's shell already exists, so the account env is prepended to the
        // typed command as an `env VAR=value ...` prefix (the value is a config
        // dir PATH, never a credential). No account keeps the argv byte-identical.
        let account_env = match params.account.as_deref() {
            Some(account_id) => {
                let env = self
                    .resolve_account_launch_env(account_id, crate::detect::agent_label(kind))
                    .map_err(AgentStartError::from_account_resolve)?;
                Some((account_id.to_string(), env))
            }
            None => None,
        };

        let argv = agent_launch_argv(
            account_env.as_ref().map(|(_, env)| env),
            crate::detect::interactive_agent_executable(kind),
            params.args,
        );
        let command = crate::platform::interactive_shell_command(&argv, &shell_name)
            .ok_or(AgentStartError::InvalidArgument)?;
        let timeout = Duration::from_millis(
            params
                .timeout_ms
                .unwrap_or(DEFAULT_AGENT_START_TIMEOUT.as_millis() as u64),
        );
        if timeout <= AGENT_START_SETTLE_DELAY || timeout > MAX_AGENT_START_TIMEOUT {
            return Err(AgentStartError::InvalidTimeout);
        }

        if respawn_shell {
            self.respawn_shell_with_fence(pane_id, &terminal_id, fence.clone())?;
        }
        let runtime = self
            .terminal_runtimes
            .get(&terminal_id)
            .ok_or_else(|| AgentStartError::TargetUnavailable(params.pane_id.clone()))?;
        let bytes = crate::app::api_helpers::encode_api_submission(runtime, &command);
        runtime
            .validate_input_submission(&bytes)
            .map_err(|err| AgentStartError::InputFailed(err.to_string()))?;

        let now = Instant::now();
        let terminal = self
            .state
            .terminals
            .get_mut(&terminal_id)
            .ok_or_else(|| AgentStartError::TargetUnavailable(params.pane_id.clone()))?;
        terminal.begin_managed_agent(name.clone(), kind, now, AGENT_START_SETTLE_DELAY, timeout);
        terminal.fence_identity = fence;
        if let Some((account_id, _)) = &account_env {
            terminal.agent_account = Some(account_id.clone());
        }
        if let Err(err) = runtime.try_send_bytes(Bytes::from(bytes)) {
            terminal.clear_agent_name();
            return Err(AgentStartError::InputFailed(err.to_string()));
        }
        let launch_mark = runtime.user_input_mark();
        if let Some(session) = persisted_agent_session {
            terminal.set_managed_agent_launch_session(session);
        }
        self.topics_busy_input_mark
            .insert(terminal_id.clone(), launch_mark);
        self.state.mark_session_dirty();
        self.schedule_session_save();
        self.agent_groups_name_taken(&terminal_id.to_string(), &name);

        let agent = self
            .agent_info(ws_idx, pane_id)
            .ok_or(AgentStartError::TargetUnavailable(params.pane_id))?;
        Ok((agent, argv))
    }

    /// Replace the pane's shell with one started under `fence`, and record `fence` as
    /// the terminal's identity once the new shell runs. The old shell keeps running
    /// until then, so a failed spawn leaves the pane and its identity as they were.
    fn respawn_shell_with_fence(
        &mut self,
        pane_id: crate::layout::PaneId,
        terminal_id: &crate::terminal::TerminalId,
        fence: crate::fence::FenceIdentity,
    ) -> Result<(), AgentStartError> {
        let runtime = match self.spawn_pane_shell(pane_id, Some(fence.clone())) {
            Some((_, _, Ok(runtime))) => runtime,
            failed => {
                let reason = match failed {
                    Some((_, _, Err(err))) => err.to_string(),
                    _ => "the pane is gone".into(),
                };
                return Err(AgentStartError::Fence(format!(
                    "could not restart the pane's shell under the agent's fence: {reason}"
                )));
            }
        };
        self.shutdown_terminal_runtime(terminal_id.clone());
        self.insert_terminal_runtime(terminal_id.clone(), runtime);
        if let Some(terminal) = self.state.terminals.get_mut(terminal_id) {
            terminal.fence_identity = fence;
        }
        Ok(())
    }

    pub(super) fn agent_start_error_body(
        &self,
        err: AgentStartError,
    ) -> crate::api::schema::ErrorBody {
        match err {
            AgentStartError::InvalidName => crate::api::schema::ErrorBody {
                code: "invalid_agent_name".into(),
                message: INVALID_AGENT_NAME_MESSAGE.into(),
            },
            AgentStartError::UnsupportedKind(kind) => crate::api::schema::ErrorBody {
                code: "unsupported_agent_kind".into(),
                message: format!("unsupported interactive agent kind {kind}"),
            },
            AgentStartError::InvalidArgument => crate::api::schema::ErrorBody {
                code: "invalid_agent_argument".into(),
                message: "agent arguments cannot be encoded safely for the target shell".into(),
            },
            AgentStartError::InvalidTimeout => crate::api::schema::ErrorBody {
                code: "invalid_agent_timeout".into(),
                message: INVALID_AGENT_TIMEOUT_MESSAGE.into(),
            },
            AgentStartError::TargetNotFound(target) => crate::api::schema::ErrorBody {
                code: "agent_pane_not_found".into(),
                message: format!("agent target pane {target} not found"),
            },
            AgentStartError::TargetBusy(target) => crate::api::schema::ErrorBody {
                code: "agent_pane_busy".into(),
                message: format!("agent target pane {target} is not an available shell"),
            },
            AgentStartError::TargetUnavailable(target) => crate::api::schema::ErrorBody {
                code: "agent_pane_unavailable".into(),
                message: format!("agent target pane {target} has no live terminal"),
            },
            AgentStartError::InputFailed(message) => crate::api::schema::ErrorBody {
                code: "agent_start_input_failed".into(),
                message,
            },
            AgentStartError::Fence(message) => crate::api::schema::ErrorBody {
                code: "agent_start_fence_failed".into(),
                message,
            },
            AgentStartError::UnknownAccount(account) => crate::api::schema::ErrorBody {
                code: "unknown_account".into(),
                message: format!(
                    "no configured account with id {account} for this agent kind"
                ),
            },
            AgentStartError::AccountKindMismatch {
                account,
                account_kind,
                agent_kind,
            } => crate::api::schema::ErrorBody {
                code: "account_kind_mismatch".into(),
                message: format!(
                    "account {account} is for kind {account_kind}, not {agent_kind}"
                ),
            },
            AgentStartError::DuplicateName { name, candidates } => crate::api::schema::ErrorBody {
                code: "agent_name_taken".into(),
                message: format!(
                    "agent name {name} is already used; candidates: {}",
                    candidates
                        .into_iter()
                        .map(|candidate| format!(
                            "terminal_id={} pane_id={} workspace_id={} tab_id={} cwd={} status={:?}",
                            candidate.terminal_id,
                            candidate.pane_id,
                            candidate.workspace_id,
                            candidate.tab_id,
                            candidate.cwd.unwrap_or_else(|| "unknown".into()),
                            candidate.agent_status,
                        ))
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
            },
        }
    }

    pub(super) fn agent_target_error_body(
        &self,
        err: TerminalTargetError,
    ) -> crate::api::schema::ErrorBody {
        match err {
            TerminalTargetError::NotFound { target } => crate::api::schema::ErrorBody {
                code: "agent_not_found".into(),
                message: format!("agent target {target} not found"),
            },
            TerminalTargetError::Ambiguous { target, candidates } => {
                crate::api::schema::ErrorBody {
                    code: "agent_target_ambiguous".into(),
                    message: format!(
                        "agent target {target} is ambiguous; candidates: {}",
                        candidates
                            .into_iter()
                            .map(|candidate| format!(
                                "terminal_id={} pane_id={} workspace_id={} tab_id={} cwd={} status={:?}",
                                candidate.terminal_id,
                                candidate.pane_id,
                                candidate.workspace_id,
                                candidate.tab_id,
                                candidate.cwd.unwrap_or_else(|| "unknown".into()),
                                candidate.agent_status,
                            ))
                            .collect::<Vec<_>>()
                            .join("; ")
                    ),
                }
            }
        }
    }

    pub(super) fn agent_rename_error_body(
        &self,
        err: AgentRenameError,
    ) -> crate::api::schema::ErrorBody {
        match err {
            AgentRenameError::Target(err) => self.agent_target_error_body(err),
            AgentRenameError::InvalidName => crate::api::schema::ErrorBody {
                code: "invalid_agent_name".into(),
                message: INVALID_AGENT_NAME_MESSAGE.into(),
            },
            AgentRenameError::PendingLaunch => crate::api::schema::ErrorBody {
                code: "agent_launch_pending".into(),
                message: "agent name cannot change while startup is pending".into(),
            },
            AgentRenameError::DuplicateName { name, candidates } => crate::api::schema::ErrorBody {
                code: "agent_name_taken".into(),
                message: format!(
                    "agent name {name} is already used; candidates: {}",
                    candidates
                        .into_iter()
                        .map(|candidate| format!(
                            "terminal_id={} pane_id={} workspace_id={} tab_id={} cwd={} status={:?}",
                            candidate.terminal_id,
                            candidate.pane_id,
                            candidate.workspace_id,
                            candidate.tab_id,
                            candidate.cwd.unwrap_or_else(|| "unknown".into()),
                            candidate.agent_status,
                        ))
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
            },
            AgentRenameError::NameChanged { expected, current } => {
                let expected = if expected.is_empty() {
                    "no name".to_string()
                } else {
                    format!("{expected:?}")
                };
                let current = match current {
                    Some(current) => format!("the current name is {current:?}"),
                    None => "the name is unset".to_string(),
                };
                crate::api::schema::ErrorBody {
                    code: "agent_name_changed".into(),
                    message: format!("agent name changed: expected {expected}, {current}"),
                }
            }
            AgentRenameError::Active => crate::api::schema::ErrorBody {
                code: "agent_active".into(),
                message: "a live agent runs in the target pane".into(),
            },
        }
    }

    /// One agent, read now.
    pub(super) fn agent_info(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
    ) -> Option<crate::api::schema::AgentInfo> {
        if !self.hosts_agent(ws_idx, pane_id)? {
            return None;
        }
        self.pane_agent_info(ws_idx, pane_id)
    }

    /// One agent as part of a listing of every agent, see
    /// [`PaneRead::Listed`](super::creation::PaneRead::Listed).
    pub(super) fn listed_agent_info(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
    ) -> Option<crate::api::schema::AgentInfo> {
        if !self.hosts_agent(ws_idx, pane_id)? {
            return None;
        }
        let pane = self.listed_pane_metadata(ws_idx, pane_id)?;
        self.pane_agent_info_from_pane(ws_idx, pane_id, &pane)
    }

    fn hosts_agent(&self, ws_idx: usize, pane_id: crate::layout::PaneId) -> Option<bool> {
        let pane_state = self.state.workspaces.get(ws_idx)?.pane_state(pane_id)?;
        let terminal = self.state.terminals.get(&pane_state.attached_terminal_id)?;
        Some(terminal.is_agent_terminal())
    }

    pub(super) fn agent_info_from_pane(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
        pane: &crate::api::schema::PaneInfo,
    ) -> Option<crate::api::schema::AgentInfo> {
        if !self.hosts_agent(ws_idx, pane_id)? {
            return None;
        }
        self.pane_agent_info_from_pane(ws_idx, pane_id, pane)
    }

    /// [`Self::agent_info`] for whatever the pane hosts, agent or not. A clear
    /// that forgot an inactive agent's claim answers with the shell it left.
    fn pane_agent_info(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
    ) -> Option<crate::api::schema::AgentInfo> {
        let pane = self.pane_metadata(ws_idx, pane_id, super::creation::PaneRead::Exact)?;
        self.pane_agent_info_from_pane(ws_idx, pane_id, &pane)
    }

    fn pane_agent_info_from_pane(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
        pane: &crate::api::schema::PaneInfo,
    ) -> Option<crate::api::schema::AgentInfo> {
        let ws = self.state.workspaces.get(ws_idx)?;
        let pane_state = ws.pane_state(pane_id)?;
        let terminal = self.state.terminals.get(&pane_state.attached_terminal_id)?;
        // Account routing, read from the RECORDED account and resolved against the live
        // registry. `account_config_dir` is None either because no account is recorded or
        // because the recorded one is gone; `account_unresolved` separates those.
        let account = terminal.agent_account.clone();
        let resolved_account = account.as_deref().and_then(|id| {
            self.loaded_accounts
                .iter()
                .find(|candidate| candidate.id == id)
        });
        let account_unresolved = account.is_some() && resolved_account.is_none();
        let account_config_dir = resolved_account.map(|entry| entry.config_dir.clone());
        let avatar = self.agent_avatars.get(&pane.terminal_id).cloned();
        let topics_enabled = self.agent_topics_enabled(terminal);
        Some(crate::api::schema::AgentInfo {
            terminal_id: pane.terminal_id.clone(),
            name: terminal.agent_name.clone(),
            agent: pane.agent.clone(),
            title: pane.title.clone(),
            terminal_title: pane.terminal_title.clone(),
            terminal_title_stripped: pane.terminal_title_stripped.clone(),
            display_agent: pane.display_agent.clone(),
            agent_status: pane.agent_status,
            input_pending: pane.input_pending,
            input_prompt_kind: pane.input_prompt_kind,
            composer: pane.composer.clone(),
            screen_detection_skipped: terminal.full_lifecycle_hook_authority_active(),
            stop_reason: pane.stop_reason,
            provider_wait: pane.provider_wait,
            provider_reset_unix_ms: pane.provider_reset_unix_ms,
            setup_required: pane.setup_required,
            state_labels: pane.state_labels.clone(),
            tokens: pane.tokens.clone(),
            agent_session: pane.agent_session.clone(),
            agent_incarnation: terminal.agent_incarnation_token(),
            last_completed_turn: pane.last_completed_turn,
            state_stale: pane.state_stale,
            turn: pane.turn,
            turn_epoch: pane.turn_epoch,
            workspace_id: pane.workspace_id.clone(),
            tab_id: pane.tab_id.clone(),
            pane_id: pane.pane_id.clone(),
            focused: pane.focused,
            launch_pending: terminal.managed_agent_launch_pending(),
            interactive_ready: terminal.managed_agent_interactive_ready(),
            state_change_seq: terminal.last_agent_state_change_seq.unwrap_or(0),
            status_since_unix_ms: terminal.agent_status_since_unix_ms,
            completion_seq: terminal.last_agent_completion_seq,
            cwd: pane.cwd.clone(),
            foreground_cwd: pane.foreground_cwd.clone(),
            revision: pane.revision,
            // Local agents carry no federation stamping; these serialize away.
            machine_id: None,
            machine_profile_id: None,
            machine_label: None,
            origin_machine_id: Some(crate::persist::machine::get_or_create()),
            reachability: None,
            last_known_status: None,
            gram_reachable: None,
            mailbox: None,
            // A live pane is never archived; the archived list is emitted
            // separately in `collect_agent_infos`.
            archived: None,
            parked_work: Vec::new(),
            account,
            account_config_dir,
            account_unresolved,
            restore_error: pane
                .restore_error
                .clone()
                .filter(|_| self.terminal_restore_failed(terminal)),
            hibernated: pane.hibernated,
            hibernated_since_unix_ms: pane.hibernated_since_unix_ms,
            session_transfer: terminal
                .session_transfer
                .as_ref()
                .map(|transfer| transfer.info()),
            avatar,
            // Filled from disk by `agent.list` and `agent.get` only, so the
            // other readers of agent info never touch the session file.
            topic_sessions: None,
            topics_enabled,
            topics_switch_pending: terminal.topics_switch_pending.is_some(),
            background_work: self.projected_background_work(
                ws_idx,
                pane_id,
                &pane_state.attached_terminal_id,
                terminal,
            ),
        })
    }

    /// The terminal's stored background work, only while it was counted from
    /// the session the terminal runs now; unknown (`None`) otherwise.
    fn projected_background_work(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
        terminal_id: &crate::terminal::TerminalId,
        terminal: &crate::terminal::TerminalState,
    ) -> Option<crate::api::schema::AgentBackgroundWork> {
        if !self.background_work.has_count(terminal_id) {
            return None;
        }
        let current = self.background_work_session(ws_idx, pane_id, terminal)?;
        self.background_work.count_for(terminal_id, &current)
    }

    /// Whether this terminal's agent is an omp agent (by its live or saved identity).
    pub(crate) fn terminal_runs_omp(terminal: &crate::terminal::TerminalState) -> bool {
        terminal
            .effective_agent_label()
            .or_else(|| {
                terminal
                    .persisted_agent_session
                    .as_ref()
                    .map(|session| session.agent.as_str())
            })
            .is_some_and(|agent| agent == "omp")
    }

    /// `topics_enabled` for an omp agent: switched onto the topics build, or
    /// offering a topics control right now. `None` for any other agent.
    pub(crate) fn agent_topics_enabled(
        &self,
        terminal: &crate::terminal::TerminalState,
    ) -> Option<bool> {
        if !Self::terminal_runs_omp(terminal) {
            return None;
        }
        #[cfg(unix)]
        let offers_control = self.agent_controls.contains(terminal.id.as_str());
        #[cfg(not(unix))]
        let offers_control = false;
        Some(terminal.agent_topics_enabled || offers_control)
    }

    fn agent_name_conflicts(
        &self,
        name: &str,
        except_terminal_id: &str,
    ) -> Vec<crate::api::schema::AgentInfo> {
        self.collect_agent_infos()
            .into_iter()
            .filter(|agent| {
                agent.name.as_deref() == Some(name) && agent.terminal_id != except_terminal_id
            })
            .collect()
    }
}

fn available_shell_name(runtime: &crate::terminal::TerminalRuntime) -> Option<String> {
    #[cfg(test)]
    if runtime.child_pid().is_none() {
        return Some("sh".into());
    }
    crate::platform::available_pane_shell(runtime.child_pid()?)
}

/// Build the argv typed into an `agent.start` pane's existing shell. When an
/// account is selected, its config-home env is applied via an `env VAR=value …`
/// prefix that exec-replaces itself with the agent, so detection still sees the
/// harness process. Without an account the argv is `[executable, ..args]`.
fn agent_launch_argv(
    account_env: Option<&crate::config::AccountLaunchEnv>,
    executable: &str,
    args: Vec<String>,
) -> Vec<String> {
    let mut argv = Vec::new();
    // Only a launch with NOTHING to set and NOTHING to clear is byte-identical to no
    // account. A primary account on the harness default config-home sets no override
    // (issue #94) but still has a token to clear, and treating that as "nothing to do"
    // let a machine-global token silently outrank an explicit account selection.
    if let Some(env) = account_env.filter(|env| !env.is_empty()) {
        argv.push("env".to_string());
        // Clear conflicting auth tokens FIRST so the account selection is
        // authoritative. A machine-global CLAUDE_CODE_OAUTH_TOKEN otherwise wins over
        // CLAUDE_CONFIG_DIR and the swap silently keeps the old authenticated account
        // (gitmoot workflow-note row 86147).
        for var in &env.clear_vars {
            argv.push("-u".to_string());
            argv.push(var.clone());
        }
        for (key, value) in &env.vars {
            argv.push(format!("{key}={value}"));
        }
    }
    argv.push(executable.to_string());
    argv.extend(args);
    argv
}

pub(super) fn runtime_hosts_agent(
    runtime: &crate::terminal::TerminalRuntime,
    expected: crate::detect::Agent,
) -> bool {
    #[cfg(test)]
    if runtime.child_pid().is_none() {
        return true;
    }
    live_runtime_agent(runtime) == Some(expected)
}

fn live_runtime_agent(runtime: &crate::terminal::TerminalRuntime) -> Option<crate::detect::Agent> {
    live_agent_for_pid(runtime.child_pid()?)
}

fn live_agent_for_pid(pid: u32) -> Option<crate::detect::Agent> {
    live_agent_in_job(&crate::detect::foreground_job(pid)?)
}

fn live_agent_in_job(job: &crate::platform::ForegroundJob) -> Option<crate::detect::Agent> {
    crate::detect::identify_agent_in_job(job)
        .map(|(agent, _)| agent)
        .or_else(|| {
            job.processes
                .iter()
                .find_map(|process| crate::platform::process_agent_hint(process.pid))
        })
}

/// Decides whether the pane still hosts the same agent process.
///
/// Split out from the guard closure deliberately: the closure short-circuits on
/// `child_pid() == None`, which is always the case in the harness, so the real
/// comparison had no test at all — a reviewer removed the `same_instance`
/// conjunction and every test still passed.
///
/// Both conditions are required. The kind is identical across a restart by
/// definition, so kind alone lets a restarted agent through. The group alone
/// would accept a different agent adopted into the same group. Neither is
/// sufficient, and together they are still only a narrowing — a wrapper that
/// restarts the agent inside the existing group defeats both (see #26 review).
pub(super) fn occupant_unchanged(
    expected_group: Option<u32>,
    expected: crate::detect::Agent,
    job: Option<&crate::platform::ForegroundJob>,
) -> bool {
    // No readable foreground job means we cannot confirm occupancy, and an
    // unconfirmed occupant must not receive a submitting key.
    let Some(job) = job else { return false };
    expected_group == Some(job.process_group_id) && live_agent_in_job(job) == Some(expected)
}

const FOREGROUND_JOB_PROBE_ATTEMPTS: usize = 3;
const FOREGROUND_JOB_PROBE_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(10);

fn probe_foreground_job_with_retry<F>(
    attempts: usize,
    retry_delay: std::time::Duration,
    mut probe: F,
) -> Option<crate::platform::ForegroundJob>
where
    F: FnMut() -> Option<crate::platform::ForegroundJob>,
{
    for attempt in 0..attempts.max(1) {
        if let Some(job) = probe() {
            return Some(job);
        }
        if attempt + 1 < attempts && !retry_delay.is_zero() {
            std::thread::sleep(retry_delay);
        }
    }
    None
}

/// Builds a guard that re-answers "is this still the SAME agent process?" at the
/// moment it is called.
///
/// Comparing agent *kind* is not enough. A pane whose agent exits and restarts
/// inside the delay window hosts a different process that identifies as the same
/// kind, so a kind-only check passes and the submitting key lands in a fresh
/// session that never received the prompt text. The foreground process group id
/// distinguishes instances: a restarted agent gets a new one.
pub(super) fn capture_occupant_group(runtime: &crate::terminal::TerminalRuntime) -> Option<u32> {
    let pid = runtime.child_pid()?;
    probe_foreground_job_with_retry(
        FOREGROUND_JOB_PROBE_ATTEMPTS,
        FOREGROUND_JOB_PROBE_RETRY_DELAY,
        || crate::detect::foreground_job(pid),
    )
    .map(|job| job.process_group_id)
}

pub(super) fn runtime_agent_guard(
    runtime: &crate::terminal::TerminalRuntime,
    expected: crate::detect::Agent,
    expected_group: Option<u32>,
) -> Box<dyn Fn() -> bool + Send + Sync> {
    let pid = runtime.child_pid();
    Box::new(move || match pid {
        Some(pid) => occupant_unchanged(
            expected_group,
            expected,
            probe_foreground_job_with_retry(
                FOREGROUND_JOB_PROBE_ATTEMPTS,
                FOREGROUND_JOB_PROBE_RETRY_DELAY,
                || crate::detect::foreground_job(pid),
            )
            .as_ref(),
        ),
        // Only the test harness has a runtime without a child pid; a real pane
        // always has one, so its absence in production cannot confirm occupancy.
        None => cfg!(test),
    })
}

pub(super) enum AgentStartError {
    InvalidName,
    UnsupportedKind(String),
    InvalidArgument,
    InvalidTimeout,
    TargetNotFound(String),
    TargetBusy(String),
    TargetUnavailable(String),
    InputFailed(String),
    /// `[fence]` failed to load, or the pane's shell could not be restarted under the
    /// agent's fence. The agent is not started.
    Fence(String),
    DuplicateName {
        name: String,
        candidates: Vec<crate::api::schema::AgentInfo>,
    },
    UnknownAccount(String),
    AccountKindMismatch {
        account: String,
        account_kind: String,
        agent_kind: String,
    },
}

impl AgentStartError {
    fn from_account_resolve(err: crate::app::api::accounts::AccountResolveError) -> Self {
        match err {
            crate::app::api::accounts::AccountResolveError::Unknown(account) => {
                AgentStartError::UnknownAccount(account)
            }
            crate::app::api::accounts::AccountResolveError::KindMismatch {
                account,
                account_kind,
                agent_kind,
            } => AgentStartError::AccountKindMismatch {
                account,
                account_kind,
                agent_kind,
            },
        }
    }
}

pub(super) enum AgentRenameError {
    Target(TerminalTargetError),
    InvalidName,
    PendingLaunch,
    DuplicateName {
        name: String,
        candidates: Vec<crate::api::schema::AgentInfo>,
    },
    /// `expected_name` did not match; `current` is the name the pane has.
    NameChanged {
        expected: String,
        current: Option<String>,
    },
    /// `expect_inactive` found a live agent in the pane.
    Active,
}

pub(super) enum AgentArchiveError {
    Target(TerminalTargetError),
    NotAgent,
    Working,
    NoResumableSession,
}

pub(super) enum AgentUnarchiveError {
    NotFound,
    NoResumablePlan,
    SessionLost,
    /// A LIVE agent already holds this session. Resuming would put two processes on
    /// one transcript; the pane holding it is named so the operator can act.
    SessionInUse {
        pane: String,
    },
    /// The pane was restored but its directory is missing for now; the resume waits
    /// for it (#477).
    WaitingForDirectory {
        dir: String,
        window: std::time::Duration,
    },
    /// The pane was restored but its agent failed to resume; `reason` is the pane's
    /// restore error.
    ResumeFailed {
        reason: String,
    },
    /// The pane was restored with a plain shell because the resume launcher declined.
    ResumeDeclined,
}

pub(super) enum AgentForgetError {
    /// Nothing — archived or live — answers to the target.
    NotFound,
    /// The target names a live agent, which has no archive record to forget.
    Live,
}

/// True when an archived record is addressed by `target` — its agent name or its
/// stored terminal id.
fn archived_matches_target(record: &crate::persist::ArchivedAgentSnapshot, target: &str) -> bool {
    record.name.as_deref() == Some(target) || record.terminal_id == target
}

/// Render an archived record as an [`AgentInfo`] for `agent.list`/archive
/// responses. It has no live pane, so the pane/workspace/tab ids are empty and
/// the status is idle; the `archived` block is the load-bearing signal.
fn archived_agent_info(
    record: &crate::persist::ArchivedAgentSnapshot,
    avatars: &crate::persist::agent_avatars::AgentAvatarStore,
) -> crate::api::schema::AgentInfo {
    crate::api::schema::AgentInfo {
        terminal_id: record.terminal_id.clone(),
        name: record.name.clone(),
        agent: Some(record.kind.clone()),
        title: None,
        terminal_title: None,
        terminal_title_stripped: None,
        display_agent: Some(record.kind.clone()),
        agent_status: crate::api::schema::AgentStatus::Idle,
        input_pending: false,
        input_prompt_kind: None,
        composer: Default::default(),
        screen_detection_skipped: false,
        stop_reason: None,
        provider_wait: None,
        provider_reset_unix_ms: None,
        setup_required: None,
        state_labels: Default::default(),
        tokens: Default::default(),
        agent_session: Some(crate::api::schema::AgentSessionInfo {
            source: record.agent_session.source.clone(),
            agent: record.agent_session.agent.clone(),
            kind: record.agent_session.kind,
            value: record.agent_session.value.clone(),
        }),
        agent_incarnation: None,
        last_completed_turn: None,
        state_stale: None,
        turn: None,
        turn_epoch: None,
        workspace_id: String::new(),
        tab_id: String::new(),
        pane_id: String::new(),
        focused: false,
        launch_pending: false,
        interactive_ready: false,
        state_change_seq: 0,
        status_since_unix_ms: None,
        completion_seq: None,
        cwd: Some(record.cwd.display().to_string()),
        foreground_cwd: None,
        revision: 0,
        machine_id: None,
        machine_profile_id: None,
        machine_label: None,
        origin_machine_id: None,
        reachability: None,
        last_known_status: None,
        gram_reachable: None,
        mailbox: None,
        archived: Some(crate::api::schema::AgentArchivedInfo {
            at: record.archived.at.clone(),
            by: record.archived.by.clone(),
            reason: record.archived.reason.clone(),
        }),
        parked_work: record.parked_work.clone(),
        // An archived agent has no live terminal, so no routing has been applied yet.
        // It resolves its account when it is unarchived and resumed.
        account: None,
        account_config_dir: None,
        account_unresolved: false,
        restore_error: None,
        hibernated: false,
        hibernated_since_unix_ms: None,
        session_transfer: None,
        avatar: avatars.get(&record.terminal_id).cloned(),
        topic_sessions: None,
        topics_enabled: (record.kind == "omp").then_some(record.topics_enabled),
        topics_switch_pending: record.topics_switch_pending.is_some(),
        // An archived agent runs nothing in the background.
        background_work: None,
    }
}

#[cfg(test)]
mod tests {

    use crate::platform::{ForegroundJob, ForegroundProcess};

    fn job(group: u32, pid: u32, name: &str) -> ForegroundJob {
        ForegroundJob {
            process_group_id: group,
            processes: vec![ForegroundProcess {
                pid,
                name: name.to_string(),
                argv0: Some(name.to_string()),
                argv: Some(vec![name.to_string()]),
                cmdline: Some(name.to_string()),
            }],
        }
    }

    /// The #26 guard's actual decision, which previously had NO test: the guard
    /// closure short-circuits on child_pid() == None, always true in the
    /// harness, so a reviewer deleted the same_instance conjunction and every
    /// test still passed.
    #[test]
    fn occupant_unchanged_requires_both_group_and_kind() {
        let agent = crate::detect::Agent::Claude;
        let original = job(4242, 4242, "claude");

        // Same group, same kind — the only case that may receive the key.
        assert!(super::occupant_unchanged(
            Some(4242),
            agent,
            Some(&original)
        ));

        // Agent restarted into a NEW group: same kind, different instance.
        // A kind-only check passes this; the guard must not.
        assert!(
            !super::occupant_unchanged(Some(4242), agent, Some(&job(5555, 5555, "claude"))),
            "a restarted agent in a new process group must not receive the key"
        );

        // A different agent adopted into the SAME group. A group-only check
        // passes this; the guard must not.
        assert!(
            !super::occupant_unchanged(Some(4242), agent, Some(&job(4242, 4242, "bash"))),
            "a different occupant in the same group must not receive the key"
        );
    }

    /// An unreadable foreground job is not permission to write. This is the
    /// fallback-platform path, where refusing is the safe answer.
    #[test]
    fn occupant_unchanged_refuses_when_the_job_cannot_be_read() {
        assert!(!super::occupant_unchanged(
            Some(4242),
            crate::detect::Agent::Claude,
            None
        ));
    }

    /// Nothing captured at schedule time means nothing to compare against.
    #[test]
    fn occupant_unchanged_refuses_without_a_captured_group() {
        assert!(!super::occupant_unchanged(
            None,
            crate::detect::Agent::Claude,
            Some(&job(4242, 4242, "claude"))
        ));
    }

    #[test]
    fn probe_foreground_job_retries_transient_none_without_retrying_mismatch() {
        let mut calls = 0usize;
        let recovered =
            super::probe_foreground_job_with_retry(3, std::time::Duration::ZERO, || {
                calls += 1;
                if calls == 1 {
                    None
                } else {
                    Some(job(4242, 4242, "claude"))
                }
            });
        assert_eq!(calls, 2);
        assert!(super::occupant_unchanged(
            Some(4242),
            crate::detect::Agent::Claude,
            recovered.as_ref()
        ));

        let mut persistent_none_calls = 0usize;
        let missing = super::probe_foreground_job_with_retry(3, std::time::Duration::ZERO, || {
            persistent_none_calls += 1;
            None
        });
        assert_eq!(persistent_none_calls, 3);
        assert!(!super::occupant_unchanged(
            Some(4242),
            crate::detect::Agent::Claude,
            missing.as_ref()
        ));

        let mut mismatch_calls = 0usize;
        let wrong = super::probe_foreground_job_with_retry(3, std::time::Duration::ZERO, || {
            mismatch_calls += 1;
            Some(job(4242, 4242, "bash"))
        });
        assert_eq!(mismatch_calls, 1);
        assert!(!super::occupant_unchanged(
            Some(4242),
            crate::detect::Agent::Claude,
            wrong.as_ref()
        ));
    }
    use super::{agent_launch_argv, valid_agent_name};

    #[test]
    fn agent_launch_argv_prefixes_account_env() {
        let env = crate::config::AccountLaunchEnv {
            vars: vec![("CODEX_HOME".to_string(), "/home/x/.codex-work".to_string())],
            clear_vars: Vec::new(),
        };
        assert_eq!(
            agent_launch_argv(Some(&env), "codex", vec!["--yolo".to_string()]),
            vec![
                "env".to_string(),
                "CODEX_HOME=/home/x/.codex-work".to_string(),
                "codex".to_string(),
                "--yolo".to_string(),
            ]
        );
    }

    #[test]
    fn agent_launch_argv_clears_claude_oauth_token_before_config_dir() {
        // A claude account override must clear the machine-global CLAUDE_CODE_OAUTH_TOKEN
        // (via `env -u`) so the config-home selects the account, not the inherited token
        // (workflow-note row 86147). The `-u` must precede the KEY=VALUE assignment.
        let env = crate::config::AccountLaunchEnv {
            vars: vec![(
                "CLAUDE_CONFIG_DIR".to_string(),
                "/root/.claude-2".to_string(),
            )],
            clear_vars: vec!["CLAUDE_CODE_OAUTH_TOKEN".to_string()],
        };
        assert_eq!(
            agent_launch_argv(
                Some(&env),
                "claude",
                vec!["--resume".to_string(), "abc".to_string()]
            ),
            vec![
                "env".to_string(),
                "-u".to_string(),
                "CLAUDE_CODE_OAUTH_TOKEN".to_string(),
                "CLAUDE_CONFIG_DIR=/root/.claude-2".to_string(),
                "claude".to_string(),
                "--resume".to_string(),
                "abc".to_string(),
            ]
        );
    }

    #[test]
    fn agent_launch_argv_does_not_clear_tokens_for_codex() {
        // codex has no token lever today, so its override must not gain a `-u` flag.
        let env = crate::config::AccountLaunchEnv {
            vars: vec![("CODEX_HOME".to_string(), "/home/x/.codex-work".to_string())],
            clear_vars: Vec::new(),
        };
        let argv = agent_launch_argv(Some(&env), "codex", vec![]);
        assert!(!argv.iter().any(|a| a == "-u"), "unexpected -u in {argv:?}");
    }

    #[test]
    fn agent_launch_argv_without_account_is_byte_identical() {
        assert_eq!(
            agent_launch_argv(None, "claude", vec!["--resume".to_string()]),
            vec!["claude".to_string(), "--resume".to_string()]
        );
    }

    /// A primary CLAUDE account on the default config-home injects no config-home
    /// override (issue #94) but MUST still clear the conflicting token.
    ///
    /// This test previously asserted the opposite — that such an account launches
    /// byte-identically to no account at all. That was the bug: `agent.start` on the
    /// primary account inherited a machine-global CLAUDE_CODE_OAUTH_TOKEN, which
    /// outranks config-home routing, so the agent authenticated as whichever account
    /// minted the token and wrote to ITS transcript. "Sets no override" and "has
    /// nothing to clear" are different facts and conflating them is what cost history.
    #[test]
    fn a_default_config_home_account_still_clears_a_conflicting_token() {
        let primary_claude = crate::config::AccountLaunchEnv {
            vars: Vec::new(),
            clear_vars: vec!["CLAUDE_CODE_OAUTH_TOKEN".to_string()],
        };
        assert_eq!(
            agent_launch_argv(
                Some(&primary_claude),
                "claude",
                vec!["--resume".to_string()]
            ),
            vec![
                "env".to_string(),
                "-u".to_string(),
                "CLAUDE_CODE_OAUTH_TOKEN".to_string(),
                "claude".to_string(),
                "--resume".to_string(),
            ],
            "a selected primary account must still strip a token that outranks it"
        );
        // No config-home override is injected, which is the half issue #94 cares about.
        assert!(
            !agent_launch_argv(Some(&primary_claude), "claude", vec![])
                .iter()
                .any(|arg| arg.starts_with("CLAUDE_CONFIG_DIR=")),
            "injecting the override on a default config-home strands ~/.claude.json"
        );
    }

    /// The genuinely byte-identical case: an account with nothing to set AND nothing to
    /// clear (a codex primary — codex has no token lever) launches exactly as no account.
    #[test]
    fn an_account_with_nothing_to_apply_is_byte_identical() {
        let primary_codex = crate::config::AccountLaunchEnv::default();
        assert_eq!(
            agent_launch_argv(Some(&primary_codex), "codex", vec!["--yolo".to_string()]),
            agent_launch_argv(None, "codex", vec!["--yolo".to_string()])
        );
    }

    #[test]
    fn agent_names_use_a_small_cli_safe_grammar() {
        for name in ["a", "reviewer-one", "reviewer_2", &"a".repeat(32)] {
            assert!(valid_agent_name(name), "expected {name:?} to be valid");
        }
        for name in [
            "",
            " reviewer",
            "reviewer ",
            "reviewer one",
            "Reviewer",
            "1reviewer",
            "reviewer.one",
            &"a".repeat(33),
        ] {
            assert!(!valid_agent_name(name), "expected {name:?} to be invalid");
        }
    }
}
