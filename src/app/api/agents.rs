use std::time::Duration;

use bytes::Bytes;

use crate::api::schema::{
    AgentArchiveParams, AgentForgetParams, AgentListParams, AgentMailbox, AgentPromptDelivery,
    AgentPromptParams, AgentRenameParams, AgentRestartParams, AgentSendKeysParams,
    AgentStartParams, AgentTarget, AgentTopicsSetEnabledParams, AgentUnarchiveParams,
    PaneReadResult, ResponseResult,
};
use crate::app::App;

use super::responses::{encode_error, encode_error_body, encode_success};
use super::topics::AgentListing;

const AGENT_PROMPT_SUBMIT_DELAY: Duration = Duration::from_millis(300);
const AGENT_PROMPT_SUBMIT_DELAY_MAX: Duration = Duration::from_millis(800);
const AGENT_PROMPT_SUBMIT_DELAY_STEP: Duration = Duration::from_millis(50);
const AGENT_PROMPT_SUBMIT_DELAY_BYTE_STEP: usize = 512;
const AGENT_PROMPT_SUBMIT_DELAY_MULTILINE_THRESHOLD: usize = 3;
const AGY_SURVEY_DISMISS_TIMEOUT: Duration = Duration::from_millis(1200);
const AGY_SURVEY_DISMISS_POLL_INTERVAL: Duration = Duration::from_millis(25);
const AGY_SURVEY_DISMISS_COOLDOWN: Duration = Duration::from_millis(1500);

/// Returns true when `text` ends with an `agy` `@`-mention token that opens
/// the `@` file picker (`↑/↓ Navigate · enter Select · tab Complete`) on paste,
/// causing a subsequent `Enter` to select the first match instead of submitting.
///
/// Verified against live `agy 1.5.27` in a PTY:
/// - `agy` inspects the last `@` in the final whitespace-delimited token and
///   opens the fuzzy file picker whenever the character immediately before that
///   `@` is absent or non-alphanumeric (`!prev.is_alphanumeric()`).
/// - Thus `check @AGENTS`, `check @`, `check (@Cargo`, `/plan @Cargo.toml`,
///   `email foo_@Cargo.toml`, `email foo+@example.org`, and
///   `email first.last-@example.org` all open the picker (and in a repo, fuzzy
///   subsequence matching matches workspace files even for `@example.org`) and
///   eat the following `Enter` unless a trailing space closes the mention token.
/// - Emails whose last `@` follows a letter or digit (`email foo@bar.com`,
///   `foo9@example.org`, `café@example.org`, `@foo@bar`) do not open the picker
///   and stay unpadded.
/// - Appending a single trailing space closes the mention token without risking
///   `Esc` (which would cancel a running turn).
fn agy_prompt_ends_with_at_mention(text: &str) -> bool {
    let Some(last_char) = text.chars().next_back() else {
        return false;
    };
    if last_char.is_whitespace() {
        return false;
    }
    let token_start = text.rfind(char::is_whitespace).map_or(0, |idx| {
        idx + text[idx..].chars().next().map_or(1, char::len_utf8)
    });
    let token = &text[token_start..];
    let Some(at_pos) = token.rfind('@') else {
        return false;
    };
    match token[..at_pos].chars().next_back() {
        None => true,
        Some(prev) => !prev.is_alphanumeric(),
    }
}

/// Returns true when pasting `text` into `agy` would cause the following
/// `Enter` to be eaten by either the `@` file picker or trailing-`\` line
/// continuation. Slash commands without a trailing `@`-mention (`/compact`,
/// `/model`, `/plan`, `/plan do work`) execute on the first `Enter` in `agy`
/// and stay untouched; slash commands ending in an `@`-mention such as
/// `/plan @Cargo.toml` open the `@` file picker and need the trailing space.
fn agy_prompt_needs_trailing_space(text: &str) -> bool {
    text.ends_with('\\') || agy_prompt_ends_with_at_mention(text)
}

/// Prepare already-sanitized prompt text for `expected_agent`'s wire format
/// (adding `agy`'s trailing-space guard against `@`-mention / trailing-`\`
/// Enter swallowing). Shared by production submission and fuzz tests.
fn prepare_agent_prompt_text<'a>(
    expected_agent: crate::detect::Agent,
    mut sanitized: crate::app::api_helpers::SanitizedPromptText<'a>,
) -> crate::app::api_helpers::SanitizedPromptText<'a> {
    if expected_agent == crate::detect::Agent::Antigravity
        && agy_prompt_needs_trailing_space(sanitized.as_str())
    {
        sanitized.push_space();
    }
    sanitized
}

/// Scales the paste-to-Enter submit delay gently for larger or multiline
/// prompts while preserving the 300ms baseline for short single-line prompts.
pub(super) fn agent_prompt_submit_delay(text: &str) -> Duration {
    let byte_steps = (text.len() / AGENT_PROMPT_SUBMIT_DELAY_BYTE_STEP) as u32;
    let line_count = text.lines().count();
    let line_steps = line_count
        .saturating_sub(AGENT_PROMPT_SUBMIT_DELAY_MULTILINE_THRESHOLD)
        .div_ceil(4) as u32;
    let extra_steps = byte_steps.max(line_steps);
    let delay = AGENT_PROMPT_SUBMIT_DELAY
        .saturating_add(AGENT_PROMPT_SUBMIT_DELAY_STEP.saturating_mul(extra_steps));
    delay.min(AGENT_PROMPT_SUBMIT_DELAY_MAX)
}

/// How long an armed `when_idle` Topics switch waits after the agent's idle
/// transition before it may relaunch: well past [`AGENT_PROMPT_SUBMIT_DELAY`], so
/// input arriving around a stale idle report moves the pane's input mark (or the
/// agent reports working) first, and the relaunch is called off.
const TOPICS_SWITCH_QUIET: Duration = Duration::from_millis(1500);
fn input_kind_suffix(kind: Option<crate::detect::InputPromptKind>) -> &'static str {
    match kind {
        Some(crate::detect::InputPromptKind::Confirm) => " (confirm)",
        Some(crate::detect::InputPromptKind::Select) => " (select)",
        Some(crate::detect::InputPromptKind::FreeText) => " (free text)",
        Some(crate::detect::InputPromptKind::Unknown) | None => "",
    }
}

// When Codex does not surface bracketed paste (always on Windows ConPTY, and on
// Unix whenever DECSET 2004 is not enabled), it detects rapid input as a "paste
// burst" and rewrites a following Enter into a newline while that burst is
// buffered. The burst only flushes after an idle timeout, so any size-based
// delay is a timing guess when PTY delivery lags it. Codex flushes a buffered
// burst synchronously when it receives a non-character key, so appending one
// after the paste gives the submission a deterministic paste boundary.
fn append_codex_paste_boundary(runtime: &crate::terminal::TerminalRuntime, text: &mut Vec<u8>) {
    let right = crossterm::event::KeyEvent::new(
        crossterm::event::KeyCode::Right,
        crossterm::event::KeyModifiers::NONE,
    );
    let key = runtime.encode_terminal_key(right.into());
    if !key.is_empty() {
        text.extend_from_slice(&key);
    }
}

fn encode_prompt_completion_response(
    id: String,
    agent: crate::api::schema::AgentInfo,
    result: Result<crate::pty::SubmissionAck, std::sync::mpsc::RecvError>,
) -> String {
    match result {
        Ok(ack) => match ack.result {
            Ok(()) => encode_success(
                id,
                ResponseResult::AgentPrompted {
                    agent,
                    delivery: Some(AgentPromptDelivery::WrittenToPty),
                },
            ),
            Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                encode_error(id, "timeout", err.to_string())
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted && ack.text_written => {
                encode_error(
                    id,
                    "agent_prompt_unsubmitted",
                    format!(
                        "prompt text was written to the terminal, but Enter was not sent: {err}"
                    ),
                )
            }
            Err(err) => encode_error(id, "agent_prompt_failed", err.to_string()),
        },
        Err(_) => encode_error(id, "agent_prompt_failed", "pty actor closed"),
    }
}

impl App {
    pub(super) fn handle_agent_list(&mut self, id: String, params: AgentListParams) -> String {
        self.agent_list(id, params).finish()
    }

    pub(super) fn agent_list(&mut self, id: String, params: AgentListParams) -> AgentListing {
        // Its client follows background work now; the counts listed are the
        // stored ones (`sync_background_work`), never read from disk here.
        self.note_background_work_listed(std::time::Instant::now());
        // Local agents first. Ordinary callers also receive the coordinator's
        // cached remote directory, while federation pollers explicitly request
        // local-only state so peers cannot recursively re-export aggregates.
        self.refresh_missing_agy_agent_sessions();
        let mut agents = self.collect_agent_infos();
        for agent in &mut agents {
            agent.mailbox = self.agent_mailbox(agent);
        }
        let session_files = agents
            .iter()
            .map(|agent| self.topic_session_file(&agent.terminal_id))
            .collect();
        if !params.local_only {
            let store = self
                .federation
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            // Stamped from the live relay policy at response time so a reload
            // takes effect on the next list; `gram.post` asks the same policy.
            agents.extend(store.merged_agents().into_iter().map(|mut agent| {
                agent.gram_reachable = Some(
                    agent
                        .machine_id
                        .as_deref()
                        .is_some_and(crate::api::gram_relay::gram_reachable),
                );
                agent
            }));
        }
        AgentListing {
            id,
            session_files,
            result: ResponseResult::AgentList {
                agents,
                origin_machine_id: Some(crate::persist::machine::get_or_create()),
                origin_boot_id: Some(crate::api::server_boot_id().to_owned()),
                origin_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
                origin_protocol: Some(crate::protocol::PROTOCOL_VERSION),
                origin_capabilities: crate::api::advertise_topics_switch(
                    crate::api::default_capabilities(),
                    self.topics_config.usable_omp_binary().is_some(),
                ),
            },
        }
    }

    /// Whether `agent` is an eligible live local member of `folder`: local
    /// (never federated), non-archived, not mid-transfer, named, and its
    /// current live name is listed in `folder.members`. A settled transfer
    /// record (kept only to report its outcome) does not make it ineligible.
    #[cfg(unix)]
    fn is_folder_agent_eligible(
        &self,
        folder: &crate::api::schema::AgentGroupFolder,
        agent: &crate::api::schema::AgentInfo,
    ) -> bool {
        agent.machine_id.is_none()
            && agent.archived.is_none()
            && !self
                .state
                .terminals
                .get(agent.terminal_id.as_str())
                .is_some_and(|terminal| terminal.session_transfer_active())
            && agent
                .name
                .as_deref()
                .is_some_and(|name| folder.members.iter().any(|member| member == name))
    }

    /// Internal guest-gate lookup. `running` is the same live-agent check
    /// `agent.prompt` applies: a known agent, no launch pending, and the agent
    /// still the pane's foreground process. When `folder_id` is set, checks
    /// folder membership and `folder_incarnation` atomically in the same app
    /// turn so target resolution cannot race with `agent.groups.set`.
    #[cfg(unix)]
    pub(super) fn handle_guest_agent_probe(
        &mut self,
        id: String,
        params: crate::api::schema::GuestAgentProbeParams,
    ) -> String {
        let folder = if let Some(folder_id) = params.folder_id.as_deref() {
            let Ok(snapshot) = self.agent_groups.try_get_snapshot() else {
                return encode_success(
                    id,
                    ResponseResult::GuestAgentProbed {
                        pane_id: String::new(),
                        agent: None,
                        running: false,
                        avatar: None,
                        folder_denied: true,
                    },
                );
            };
            let Some(folder) = snapshot
                .folder_matching(folder_id, params.folder_incarnation.as_deref())
                .cloned()
            else {
                return encode_success(
                    id,
                    ResponseResult::GuestAgentProbed {
                        pane_id: String::new(),
                        agent: None,
                        running: false,
                        avatar: None,
                        folder_denied: true,
                    },
                );
            };
            Some(folder)
        } else {
            None
        };
        let label = params
            .terminal_id
            .as_deref()
            .or(params.target.as_deref())
            .unwrap_or_default()
            .to_string();
        let resolved = match (&params.terminal_id, &params.target) {
            (Some(terminal_id), _) => self.terminal_target_for_terminal_id(terminal_id),
            (None, Some(target)) => self
                .resolve_agent_target(target)
                .ok()
                .or_else(|| self.terminal_target_for_terminal_id(target)),
            (None, None) => None,
        };
        let Some(resolved) = resolved else {
            if folder.is_some() && params.terminal_id.is_none() {
                return encode_success(
                    id,
                    ResponseResult::GuestAgentProbed {
                        pane_id: String::new(),
                        agent: None,
                        running: false,
                        avatar: None,
                        folder_denied: true,
                    },
                );
            }
            return agent_not_found(id, &label);
        };
        let Some(pane_id) = self.public_pane_id(resolved.ws_idx, resolved.pane_id) else {
            return agent_not_found(id, &label);
        };
        self.refresh_agy_agent_session(resolved.ws_idx, resolved.pane_id, true);
        let agent = self.listed_agent_info(resolved.ws_idx, resolved.pane_id);
        if let Some(folder) = &folder {
            match &agent {
                Some(agent) if self.is_folder_agent_eligible(folder, agent) => {}
                Some(_) => {
                    return encode_success(
                        id,
                        ResponseResult::GuestAgentProbed {
                            pane_id,
                            agent: None,
                            running: false,
                            avatar: None,
                            folder_denied: true,
                        },
                    );
                }
                None => {
                    // For stream watching (terminal_id lookup), an agent that
                    // exited to shell while its terminal's agent_name is still
                    // in the folder pauses; otherwise (or for target lookups)
                    // fail closed as `folder_denied`.
                    let still_named_in_folder = params.terminal_id.is_some()
                        && self
                            .state
                            .terminals
                            .get(resolved.terminal_id.as_str())
                            .and_then(|terminal| terminal.agent_name.as_deref())
                            .is_some_and(|name| folder.members.iter().any(|member| member == name));
                    if !still_named_in_folder {
                        return encode_success(
                            id,
                            ResponseResult::GuestAgentProbed {
                                pane_id,
                                agent: None,
                                running: false,
                                avatar: None,
                                folder_denied: true,
                            },
                        );
                    }
                }
            }
        }
        let running =
            agent.is_some() && self.guest_agent_available(resolved.ws_idx, resolved.pane_id);
        let avatar = self.agent_avatars.get(&resolved.terminal_id).cloned();
        encode_success(
            id,
            ResponseResult::GuestAgentProbed {
                pane_id,
                agent,
                running,
                avatar,
                folder_denied: false,
            },
        )
    }

    /// Internal: fetch `agent_groups` with server-maintained folder
    /// incarnations (and optionally resolve + ensure a folder's incarnation is
    /// persisted).
    #[cfg(unix)]
    pub(super) fn handle_guest_agent_groups_get(
        &mut self,
        id: String,
        params: crate::api::schema::GuestAgentGroupsGetParams,
    ) -> String {
        if let Some(folder_query) = params.ensure_folder_id {
            match self
                .agent_groups
                .ensure_folder_incarnation_matching(&folder_query, params.resolve_folder_name)
            {
                Ok(crate::persist::agent_groups::FolderEnsureOutcome::Found {
                    folder_id,
                    mut snapshot,
                }) => {
                    snapshot.folder_member_occupants =
                        Some(self.folder_member_occupants_map(&snapshot.groups.folders));
                    encode_success(
                        id,
                        ResponseResult::GuestAgentGroups {
                            snapshot,
                            resolved_folder_id: Some(folder_id),
                        },
                    )
                }
                Ok(crate::persist::agent_groups::FolderEnsureOutcome::Ambiguous) => encode_error(
                    id,
                    "folder_ambiguous",
                    format!("multiple folders named {folder_query:?}; pass the folder id instead"),
                ),
                Ok(crate::persist::agent_groups::FolderEnsureOutcome::NotFound) => encode_error(
                    id,
                    "folder_not_found",
                    format!("no folder with id {folder_query:?}"),
                ),
                Err(err) => encode_error(id, "guest_store_failed", err.to_string()),
            }
        } else {
            match self.agent_groups.try_get_snapshot() {
                Ok(mut snapshot) => {
                    snapshot.folder_member_occupants =
                        Some(self.folder_member_occupants_map(&snapshot.groups.folders));
                    encode_success(
                        id,
                        ResponseResult::GuestAgentGroups {
                            snapshot,
                            resolved_folder_id: None,
                        },
                    )
                }
                Err(err) => encode_error(id, "guest_store_failed", err.to_string()),
            }
        }
    }

    /// Snapshot live non-archived local agent occupants belonging to each
    /// folder (`folder_id -> Vec<FolderMemberOccupant>`), used by folder Gram
    /// history and push authorization so reusing an agent name on another
    /// terminal never leaks another terminal's Gram history and renaming a live
    /// folder member preserves its earlier history.
    #[cfg(unix)]
    pub(super) fn folder_member_occupants_map(
        &self,
        folders: &[crate::api::schema::AgentGroupFolder],
    ) -> std::collections::BTreeMap<String, Vec<crate::persist::agent_groups::FolderMemberOccupant>>
    {
        use crate::api::schema::OccupantIdentity;
        use crate::persist::agent_groups::FolderMemberOccupant;
        let mut map: std::collections::BTreeMap<String, Vec<FolderMemberOccupant>> = folders
            .iter()
            .map(|folder| (folder.id.clone(), Vec::new()))
            .collect();
        if folders.is_empty() {
            return map;
        }
        for workspace in &self.state.workspaces {
            for tab in &workspace.tabs {
                for pane_id in tab.layout.pane_ids() {
                    let Some(terminal_id) = workspace.terminal_id(pane_id) else {
                        continue;
                    };
                    let Some(terminal) = self.state.terminals.get(terminal_id) else {
                        continue;
                    };
                    if terminal.session_transfer_active() || !terminal.is_agent_terminal() {
                        continue;
                    }
                    let Some(agent_name) = terminal
                        .agent_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|name| !name.is_empty())
                    else {
                        continue;
                    };
                    for folder in folders {
                        if folder.members.iter().any(|member| member == agent_name) {
                            let occupant = OccupantIdentity {
                                terminal_id: terminal_id.to_string(),
                                agent: terminal
                                    .effective_agent_label()
                                    .or_else(|| terminal.inactive_agent_kind())
                                    .map(str::to_string),
                                session: crate::app::creation::terminal_agent_session_info(
                                    terminal,
                                ),
                                agent_incarnation: terminal.agent_incarnation_token(),
                            };
                            if let Some(entries) = map.get_mut(&folder.id) {
                                entries.push(FolderMemberOccupant {
                                    agent_name: agent_name.to_string(),
                                    occupant,
                                });
                            }
                        }
                    }
                }
            }
        }
        map
    }

    #[cfg(unix)]
    pub(super) fn live_folder_member_occupants(
        &self,
    ) -> Option<
        std::collections::BTreeMap<String, Vec<crate::persist::agent_groups::FolderMemberOccupant>>,
    > {
        let snapshot = self.agent_groups.try_get_snapshot().ok()?;
        Some(self.folder_member_occupants_map(&snapshot.groups.folders))
    }

    /// Internal: atomically check `(folder_id, folder_incarnation)` and return
    /// every eligible live local agent in the folder paired with its live
    /// foreground `running` status.
    #[cfg(unix)]
    pub(super) fn handle_guest_folder_agents(
        &mut self,
        id: String,
        params: crate::api::schema::GuestFolderAgentsParams,
    ) -> String {
        let Ok(snapshot) = self.agent_groups.try_get_snapshot() else {
            return encode_success(
                id,
                ResponseResult::GuestFolderAgents {
                    folder: None,
                    agents: Vec::new(),
                },
            );
        };
        let Some(folder) = snapshot
            .folder_matching(&params.folder_id, Some(&params.folder_incarnation))
            .cloned()
        else {
            return encode_success(
                id,
                ResponseResult::GuestFolderAgents {
                    folder: None,
                    agents: Vec::new(),
                },
            );
        };
        let pane_coords: Vec<(usize, crate::layout::PaneId)> = self
            .state
            .workspaces
            .iter()
            .enumerate()
            .flat_map(|(ws_idx, ws)| {
                ws.tabs.iter().flat_map(move |tab| {
                    tab.layout
                        .pane_ids()
                        .into_iter()
                        .map(move |pane_id| (ws_idx, pane_id))
                })
            })
            .collect();
        let mut visible = Vec::new();
        for (ws_idx, pane_id) in pane_coords {
            if !self.terminal_matches_folder(ws_idx, pane_id, &folder) {
                continue;
            }
            self.refresh_agy_agent_session(ws_idx, pane_id, true);
            let Some(agent) = self.listed_agent_info(ws_idx, pane_id) else {
                continue;
            };
            if !self.is_folder_agent_eligible(&folder, &agent) {
                continue;
            }
            let running = self.guest_agent_available(ws_idx, pane_id);
            visible.push((agent, running));
        }
        encode_success(
            id,
            ResponseResult::GuestFolderAgents {
                folder: Some(folder),
                agents: visible,
            },
        )
    }

    /// Internal: atomically verify folder membership and `folder_incarnation`
    /// right before executing a folder guest's protected operation in the app
    /// loop. Fails closed on missing/deleted folder, incarnation mismatch, or
    /// removed/ineligible target.
    #[cfg(unix)]
    pub(crate) fn check_guest_folder_scope(
        &mut self,
        id: &str,
        scoped: &crate::api::schema::GuestFolderScopedParams,
    ) -> Result<(), String> {
        use crate::api::schema::GuestFolderTarget;
        let forbidden = || {
            encode_error(
                id.to_string(),
                "guest_forbidden",
                "guests may not call this method",
            )
        };
        let paused = || {
            encode_error(
                id.to_string(),
                "guest_paused",
                "the shared agent is not running",
            )
        };
        let Ok(snapshot) = self.agent_groups.try_get_snapshot() else {
            return Err(forbidden());
        };
        let Some(folder) = snapshot
            .folder_matching(&scoped.folder_id, Some(&scoped.folder_incarnation))
            .cloned()
        else {
            return Err(forbidden());
        };
        match &scoped.target {
            GuestFolderTarget::Terminal {
                terminal_id,
                require_running,
            } => {
                let Some(resolved) = self.terminal_target_for_terminal_id(terminal_id) else {
                    return Err(forbidden());
                };
                if !self.terminal_matches_folder(resolved.ws_idx, resolved.pane_id, &folder) {
                    return Err(forbidden());
                }
                if *require_running
                    && !self.guest_agent_available(resolved.ws_idx, resolved.pane_id)
                {
                    return Err(paused());
                }
                Ok(())
            }
            GuestFolderTarget::AnyRunningMember => {
                let pane_coords: Vec<(usize, crate::layout::PaneId)> = self
                    .state
                    .workspaces
                    .iter()
                    .enumerate()
                    .flat_map(|(ws_idx, ws)| {
                        ws.tabs.iter().flat_map(move |tab| {
                            tab.layout
                                .pane_ids()
                                .into_iter()
                                .map(move |pane_id| (ws_idx, pane_id))
                        })
                    })
                    .collect();
                for (ws_idx, pane_id) in pane_coords {
                    if !self.terminal_matches_folder(ws_idx, pane_id, &folder) {
                        continue;
                    }
                    if self.guest_agent_available(ws_idx, pane_id) {
                        return Ok(());
                    }
                }
                Err(paused())
            }
            GuestFolderTarget::MemberOccupant { occupant } => {
                let members = self.folder_member_occupants_map(&[folder]);
                let matched = members.values().any(|entries| {
                    entries.iter().any(|entry| {
                        crate::guest::gram::folder_member_matches_sender(&entry.occupant, occupant)
                    })
                });
                if matched {
                    Ok(())
                } else {
                    Err(forbidden())
                }
            }
            GuestFolderTarget::PostRecipient {
                terminal_id,
                agent_name,
            } => {
                let members = self.folder_member_occupants_map(std::slice::from_ref(&folder));
                let live_entries = members.get(&folder.id).map(Vec::as_slice).unwrap_or(&[]);
                if let Some(tid) = terminal_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|tid| !tid.is_empty())
                {
                    if live_entries
                        .iter()
                        .any(|entry| entry.occupant.terminal_id == tid)
                    {
                        return Ok(());
                    }
                    // If the original terminal is still alive somewhere outside
                    // the folder, deny; if it exited, allow only while the name
                    // stays in the folder and no different live terminal holds it.
                    if self.state.terminals.contains_key(tid) {
                        return Err(forbidden());
                    }
                    let taken_by_other = live_entries.iter().any(|entry| {
                        entry.agent_name == *agent_name && entry.occupant.terminal_id != tid
                    });
                    if !taken_by_other && folder.members.iter().any(|m| m == agent_name) {
                        Ok(())
                    } else {
                        Err(forbidden())
                    }
                } else if folder.members.iter().any(|m| m == agent_name) {
                    Ok(())
                } else {
                    Err(forbidden())
                }
            }
        }
    }

    /// Cheap terminal-state pre-filter for folder queries: skips non-member,
    /// shell, and transferring panes before running `refresh_agy_agent_session`
    /// or building full `AgentInfo` payloads.
    #[cfg(unix)]
    fn terminal_matches_folder(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
        folder: &crate::api::schema::AgentGroupFolder,
    ) -> bool {
        let Some(terminal_id) = self
            .state
            .workspaces
            .get(ws_idx)
            .and_then(|workspace| workspace.terminal_id(pane_id))
        else {
            return false;
        };
        let Some(terminal) = self.state.terminals.get(terminal_id) else {
            return false;
        };
        !terminal.session_transfer_active()
            && terminal.is_agent_terminal()
            && terminal
                .agent_name
                .as_deref()
                .is_some_and(|name| folder.members.iter().any(|member| member == name))
    }

    /// The live-agent check every guest path applies, single-agent and folder
    /// grants alike: the agent is the pane's foreground program, or the pane
    /// is hibernated, since a prompt or wake brings the agent back.
    #[cfg(unix)]
    fn guest_agent_available(&self, ws_idx: usize, pane_id: crate::layout::PaneId) -> bool {
        if self
            .state
            .workspaces
            .get(ws_idx)
            .and_then(|workspace| workspace.terminal_id(pane_id))
            .is_some_and(|terminal_id| self.terminal_is_hibernated(terminal_id))
        {
            return true;
        }
        self.agent_pane_runs_agent(ws_idx, pane_id)
    }

    #[cfg(unix)]
    fn agent_pane_runs_agent(&self, ws_idx: usize, pane_id: crate::layout::PaneId) -> bool {
        let Some(terminal) = self
            .state
            .workspaces
            .get(ws_idx)
            .and_then(|workspace| workspace.terminal_id(pane_id))
            .and_then(|terminal_id| self.state.terminals.get(terminal_id))
        else {
            return false;
        };
        let Some(expected_agent) = terminal.effective_known_agent() else {
            return false;
        };
        if terminal.managed_agent_launch_pending() {
            return false;
        }
        self.lookup_runtime_sender(ws_idx, pane_id)
            .is_some_and(|runtime| {
                super::super::agents::runtime_hosts_agent(runtime, expected_agent)
            })
    }

    pub(super) fn handle_agent_get(&mut self, id: String, target: AgentTarget) -> String {
        match self.agent_get(id, target) {
            Ok(listing) => listing.finish(),
            Err(error) => error,
        }
    }

    pub(super) fn agent_get(
        &mut self,
        id: String,
        target: AgentTarget,
    ) -> Result<AgentListing, String> {
        self.reconcile_managed_agent_target(&target.target);
        if let Ok(resolved) = self.resolve_agent_target(&target.target) {
            self.refresh_agy_agent_session(resolved.ws_idx, resolved.pane_id, false);
        }
        let mut agent = match self.agent_info_for_target(&target.target) {
            Ok(agent) => agent,
            Err(err) => return Err(encode_error_body(id, self.agent_target_error_body(err))),
        };
        agent.mailbox = self.agent_mailbox(&agent).map(|mailbox| AgentMailbox {
            ready: Some(self.mailbox_ready(&agent)),
            ..mailbox
        });

        Ok(AgentListing {
            id,
            session_files: vec![self.topic_session_file(&agent.terminal_id)],
            result: ResponseResult::AgentInfo { agent },
        })
    }

    pub(super) fn handle_agent_focus(&mut self, id: String, target: AgentTarget) -> String {
        let agent = match self.focus_agent_target(&target.target) {
            Ok(agent) => agent,
            Err(err) => return encode_error_body(id, self.agent_target_error_body(err)),
        };

        encode_success(id, ResponseResult::AgentInfo { agent })
    }

    pub(super) fn handle_agent_rename(&mut self, id: String, params: AgentRenameParams) -> String {
        let agent = match self.rename_agent_target(params) {
            Ok(agent) => agent,
            Err(err) => return encode_error_body(id, self.agent_rename_error_body(err)),
        };

        encode_success(id, ResponseResult::AgentInfo { agent })
    }

    /// `agent.avatar.set` — choose, replace or clear an agent's picture, then
    /// announce the live agent's change like a rename does.
    pub(super) fn handle_agent_avatar_set(
        &mut self,
        id: String,
        params: crate::api::schema::AgentAvatarSetParams,
    ) -> String {
        use crate::api::schema::AgentAvatarChoice;
        use crate::persist::agent_avatars::{AvatarError, MAX_IMAGE_BYTES};

        let terminal_id = match self.avatar_terminal_id(&params.target) {
            Ok(terminal_id) => terminal_id,
            Err(body) => return encode_error_body(id, body),
        };
        let is_image = matches!(params.avatar, Some(AgentAvatarChoice::Image));
        if !is_image && (params.image_base64.is_some() || params.mime.is_some()) {
            return encode_error(
                id,
                "invalid_avatar",
                "image_base64 and mime are only valid with style image",
            );
        }
        let now = crate::app::actions::current_unix_ms();
        let result = match params.avatar {
            None => self
                .agent_avatars
                .remove(&terminal_id)
                .map(|_| None)
                .map_err(AvatarError::Io),
            Some(AgentAvatarChoice::Mascot { mascot }) => self
                .agent_avatars
                .set_mascot(&terminal_id, &mascot, now)
                .map(Some),
            Some(AgentAvatarChoice::Image) => {
                if let Some(mime) = params
                    .mime
                    .as_deref()
                    .filter(|mime| !matches!(*mime, "image/jpeg" | "image/png"))
                {
                    return encode_error(
                        id,
                        "invalid_avatar",
                        format!("mime must be image/jpeg or image/png, got {mime:?}"),
                    );
                }
                let Some(encoded) = params.image_base64.as_deref() else {
                    return encode_error(id, "invalid_avatar", "style image requires image_base64");
                };
                // Refuse an oversized payload before allocating its bytes.
                if encoded.len() / 4 * 3 > MAX_IMAGE_BYTES + 2 {
                    return encode_error(
                        id,
                        "avatar_too_large",
                        format!("image exceeds {MAX_IMAGE_BYTES} bytes"),
                    );
                }
                use base64::Engine as _;
                match base64::engine::general_purpose::STANDARD.decode(encoded) {
                    Ok(bytes) => self
                        .agent_avatars
                        .set_image(&terminal_id, &bytes, now)
                        .map(Some),
                    Err(err) => {
                        return encode_error(
                            id,
                            "invalid_avatar",
                            format!("image_base64 is not valid base64: {err}"),
                        )
                    }
                }
            }
        };
        let avatar = match result {
            Ok(avatar) => avatar,
            Err(AvatarError::Invalid(message)) => {
                return encode_error(id, "invalid_avatar", message)
            }
            Err(AvatarError::TooLarge(len)) => {
                return encode_error(
                    id,
                    "avatar_too_large",
                    format!("image is {len} bytes; the limit is {MAX_IMAGE_BYTES}"),
                )
            }
            Err(AvatarError::Io(err)) => {
                return encode_error(id, "avatar_save_failed", err.to_string())
            }
        };
        if let Some(target) = self.terminal_target_for_terminal_id(&terminal_id) {
            self.emit_pane_updated(target.ws_idx, target.pane_id);
        }
        encode_success(id, ResponseResult::AgentAvatarSet { avatar })
    }

    /// `agent.avatar.get` — the bytes of the target's CURRENT image. Any
    /// other hash is `avatar_not_found`, so a caller allowed one agent cannot
    /// read another agent's picture by its hash.
    pub(super) fn handle_agent_avatar_get(
        &mut self,
        id: String,
        params: crate::api::schema::AgentAvatarGetParams,
    ) -> String {
        let terminal_id = match self.avatar_terminal_id(&params.target) {
            Ok(terminal_id) => terminal_id,
            Err(body) => return encode_error_body(id, body),
        };
        let not_found = |id| {
            encode_error(
                id,
                "avatar_not_found",
                format!(
                    "agent target {} has no image {}",
                    params.target, params.sha256
                ),
            )
        };
        if self
            .agent_avatars
            .get(&terminal_id)
            .and_then(|avatar| avatar.sha256.as_deref())
            != Some(params.sha256.as_str())
        {
            return not_found(id);
        }
        match self.agent_avatars.image(&params.sha256) {
            Ok(Some((mime, bytes))) => {
                use base64::Engine as _;
                encode_success(
                    id,
                    ResponseResult::AgentAvatarImage {
                        mime: mime.to_string(),
                        data_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
                    },
                )
            }
            Ok(None) => not_found(id),
            Err(err) => encode_error(id, "avatar_read_failed", err.to_string()),
        }
    }

    /// `agent.groups.get` — the owner's folders and stars.
    pub(super) fn handle_agent_groups_get(&mut self, id: String) -> String {
        encode_success(id, groups_result(self.agent_groups.get()))
    }

    /// `agent.groups.set` — replace the folders and stars when the caller read
    /// the stored revision. A conflict carries the stored document in
    /// `error.current` so the client can merge and retry without a round trip.
    pub(super) fn handle_agent_groups_set(
        &mut self,
        id: String,
        params: crate::api::schema::AgentGroupsSetParams,
    ) -> String {
        use crate::persist::agent_groups::GroupsError;

        let terminals = self.agent_groups_terminals();
        match self.agent_groups.set(
            params.revision,
            params.folders,
            params.stars,
            |terminal_id| terminals.contains(terminal_id),
        ) {
            Ok(groups) => encode_success(id, groups_result(groups)),
            Err(GroupsError::Invalid(message)) => encode_error(id, "invalid_groups", message),
            Err(GroupsError::Conflict(current)) => serde_json::json!({
                "id": id,
                "error": {
                    "code": "groups_conflict",
                    "message": format!(
                        "agent groups changed: revision {} is stored, not {}",
                        current.revision, params.revision
                    ),
                    "current": current,
                },
            })
            .to_string(),
            Err(GroupsError::Io(err)) => encode_error(id, "groups_write_failed", err.to_string()),
        }
    }

    /// `agent.archive` — take an agent out of active rotation, preserving its
    /// session (issue #173).
    pub(super) fn handle_agent_archive(
        &mut self,
        id: String,
        params: AgentArchiveParams,
    ) -> String {
        let by = params.by.unwrap_or_else(|| "api".to_string());
        let at = now_rfc3339();
        match self.archive_agent_target(
            &params.target,
            params.reason,
            by,
            params.parked_work,
            params.force,
            at,
        ) {
            Ok(agent) => encode_success(id, ResponseResult::AgentInfo { agent }),
            Err(err) => encode_error_body(id, self.agent_archive_error_body(err)),
        }
    }

    /// `agent.unarchive` — resume a previously archived agent (issue #173).
    pub(super) fn handle_agent_unarchive(
        &mut self,
        id: String,
        params: AgentUnarchiveParams,
    ) -> String {
        match self.unarchive_agent_target(&params.target, params.fresh) {
            Ok(agent) => encode_success(id, ResponseResult::AgentInfo { agent }),
            Err(err) => encode_error_body(id, self.agent_unarchive_error_body(err)),
        }
    }

    /// `agent.forget` — drop an archived agent's record (issue #291).
    pub(super) fn handle_agent_forget(&mut self, id: String, params: AgentForgetParams) -> String {
        match self.forget_archived_agent(&params.target) {
            Ok(agent) => encode_success(id, ResponseResult::AgentInfo { agent }),
            Err(err) => encode_error_body(id, self.agent_forget_error_body(err)),
        }
    }

    pub(super) fn handle_agent_start(&mut self, id: String, params: AgentStartParams) -> String {
        let (agent, argv) = match self.start_agent(params) {
            Ok(started) => started,
            Err(err) => return encode_error_body(id, self.agent_start_error_body(err)),
        };

        encode_success(id, ResponseResult::AgentStarted { agent, argv })
    }

    #[cfg(any(test, not(unix)))]
    pub(crate) fn handle_deferred_agent_api_request(
        &mut self,
        request: crate::api::schema::Request,
        respond_to: std::sync::mpsc::Sender<String>,
    ) -> bool {
        #[cfg(unix)]
        {
            self.handle_deferred_agent_api_request_with_folder_scope(request, respond_to, None)
        }
        #[cfg(not(unix))]
        {
            self.handle_deferred_agent_api_request_inner(request, respond_to, None)
        }
    }

    #[cfg(unix)]
    pub(crate) fn handle_deferred_agent_api_request_with_folder_scope(
        &mut self,
        request: crate::api::schema::Request,
        respond_to: std::sync::mpsc::Sender<String>,
        folder_scope: Option<ActiveGuestFolderScope>,
    ) -> bool {
        self.handle_deferred_agent_api_request_inner(request, respond_to, folder_scope)
    }

    fn handle_deferred_agent_api_request_inner(
        &mut self,
        request: crate::api::schema::Request,
        respond_to: std::sync::mpsc::Sender<String>,
        #[cfg(unix)] folder_scope: Option<ActiveGuestFolderScope>,
        #[cfg(not(unix))] _folder_scope: Option<()>,
    ) -> bool {
        let params = match request.method {
            crate::api::schema::Method::AgentPrompt(params) => params,
            crate::api::schema::Method::AgentPromptPinned(params) => params.into(),
            _ => return false,
        };
        self.drain_direct_input_meta_at_api_boundary();
        // A hibernated agent wakes for a prompt only once the prompt's target
        // and `expected_occupant` check out; the caller's access was checked
        // before the request got here.
        let terminal_id = match self.resolve_agent_prompt_terminal(&request.id, &params) {
            Ok(terminal_id) => terminal_id,
            Err(response) => {
                let _ = respond_to.send(response);
                return true;
            }
        };
        if let Err(blocked) = self.wake_pane_for_writer(&terminal_id, std::time::Instant::now()) {
            let _ = respond_to.send(encode_error(request.id, blocked.code, blocked.message));
            return true;
        }
        let validated = match self.validate_resolved_agent_prompt(request.id, &params, terminal_id)
        {
            Ok(validated) => validated,
            Err(response) => {
                let _ = respond_to.send(response);
                return true;
            }
        };
        #[cfg(unix)]
        let folder_scope_check: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>> =
            folder_scope.map(|scope| {
                let groups_root = self.agent_groups.root().to_path_buf();
                let folder_id = scope.folder_id;
                let folder_incarnation = scope.folder_incarnation;
                let live_state = self
                    .state
                    .terminals
                    .get(validated.agent.terminal_id.as_str())
                    .map(|terminal| {
                        terminal.sync_live_folder_state();
                        terminal.live_folder_state()
                    });
                std::sync::Arc::new(move || -> bool {
                    let Some(live_state) = live_state.as_ref() else {
                        return false;
                    };
                    live_terminal_listed_in_folder(live_state, |name, renaming_from| {
                        let store = crate::persist::agent_groups::AgentGroupsStore::open(
                            groups_root.clone(),
                        );
                        let Ok(snapshot) = store.try_get_snapshot() else {
                            return false;
                        };
                        snapshot
                            .folder_matching(&folder_id, Some(&folder_incarnation))
                            .is_some_and(|folder| {
                                folder.members.iter().any(|member| {
                                    member == name || renaming_from == Some(member.as_str())
                                })
                            })
                    })
                }) as std::sync::Arc<dyn Fn() -> bool + Send + Sync>
            });
        #[cfg(not(unix))]
        let folder_scope_check: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>> = None;
        let guest_authority = GuestWriteAuthority::new(
            folder_scope_check,
            params
                .guest_prompt
                .as_ref()
                .map(|guest| guest.revoked.clone()),
        );
        let write_guard = guest_authority.as_ref().map(GuestWriteAuthority::check);
        // Start the completion waiter before submitting, so a refused thread
        // fails the request while nothing has been sent yet.
        let (handoff_tx, handoff_rx) = std::sync::mpsc::channel::<PromptSubmission>();
        let waiter_respond_to = respond_to.clone();
        let event_tx = self.event_tx.clone();
        let spawned = crate::thread_spawn::spawn_named("herdr-agent-prompt", move || {
            let Ok((id, mut agent, completion, outcome, prompt_log_entry)) = handoff_rx.recv()
            else {
                return;
            };
            let wait_result = match completion {
                PromptCompletion::Ready { rx, attribution } => PromptWaitResult::Completion {
                    result: rx.recv(),
                    attribution,
                },
                PromptCompletion::DismissAgySurveyThenSubmit(deferred) => {
                    wait_for_agy_survey_clear_and_submit(*deferred)
                }
            };
            // The completion is the submission's own report: Ok once Enter was
            // written. Anything else drops the handle, which reports failure.
            // Either way the record is resolved before the caller hears back.
            let delivered = matches!(
                &wait_result,
                PromptWaitResult::Completion {
                    result: Ok(ack),
                    ..
                } if ack.result.is_ok()
            );
            let tracked_delivery = delivered && outcome.is_some();
            match (outcome, delivered) {
                (Some(outcome), true) => outcome.delivered(),
                (outcome, _) => drop(outcome),
            }
            if let PromptWaitResult::Completion {
                result: Ok(ack),
                attribution,
            } = &wait_result
            {
                if ack.text_written {
                    // Build the response's composer section wholesale from the
                    // committed attempt and live screen instead of patching a
                    // stale pre-write snapshot (which could retain a prior
                    // attempt's `submit_abandoned = true`). Bound to `ack.write_seq`
                    // so a newer writer's draft is never claimed by this attempt.
                    // Note: `agent.agent_status` remains the validation-time
                    // snapshot here; `--wait` requires a post-prompt `agent.get`
                    // status sample before matching `until`.
                    agent.composer = attribution.fresh_composer(ack.write_seq);
                }
            }
            if tracked_delivery {
                let settled = crate::events::AppEvent::BrokeredPromptDelivered {
                    terminal_id: agent.terminal_id.clone(),
                };
                if event_tx.blocking_send(settled).is_err() {
                    tracing::debug!("app event channel closed before a brokered prompt settled");
                }
            }
            if let Some(entry_id) = prompt_log_entry {
                let settled = crate::events::AppEvent::PromptLogSubmissionSettled {
                    entry_id,
                    delivered,
                };
                if event_tx.blocking_send(settled).is_err() {
                    tracing::debug!("app event channel closed before a prompt log entry settled");
                }
            }
            let response =
                deferred_prompt_response(id, agent, wait_result, guest_authority.as_ref());
            let _ = waiter_respond_to.send(response);
        });
        if let Err(err) = spawned {
            tracing::warn!(err = %err, "failed to spawn agent prompt thread");
            let _ = respond_to.send(encode_error(
                validated.id,
                "agent_prompt_failed",
                format!("could not start prompt completion waiter: {err}"),
            ));
            return true;
        }
        match self.submit_agent_prompt(validated, &params, write_guard) {
            Ok(submission) => {
                if let Err(std::sync::mpsc::SendError(submission)) = handoff_tx.send(submission) {
                    // The waiter is gone: nobody will report this submission.
                    if let Some(entry_id) = submission.4 {
                        self.state.prompt_log.settle_chat_prompt(
                            &entry_id,
                            false,
                            crate::app::actions::current_unix_ms(),
                        );
                    }
                }
            }
            Err(response) => {
                let _ = respond_to.send(response);
            }
        }
        true
    }

    /// A tracked prompt reached the agent: settle the terminal's brokered
    /// prompts now so the snapshot saves the delivery and any forgotten span
    /// it widened.
    pub(crate) fn handle_brokered_prompt_delivered(&mut self, terminal_id: &str) {
        let Some(terminal) = self.state.terminals.get_mut(terminal_id) else {
            return;
        };
        if terminal.brokered_prompts.prune() {
            self.state.session_dirty = true;
        }
    }

    /// A guarded `agent.prompt` (ordinary or survey-deferred) positively wrote
    /// byte 0 to the PTY: commit its submit watch, composer authorship, and turn
    /// origin in strictly serialized write order (`write_seq`). Stale completions
    /// from a superseded PTY runtime or with `write_seq <= last_prompt_write_seq`
    /// are ignored.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_prompt_attribution_committed(
        &mut self,
        terminal_id: &str,
        runtime_epoch: Option<u64>,
        write_seq: u64,
        attempt_id: String,
        baseline_content_seq: u64,
        origin: crate::terminal::TurnOrigin,
        submit_watch: std::sync::Arc<crate::terminal::PromptSubmitWatch>,
    ) {
        if let Some(expected_epoch) = runtime_epoch {
            let terminal_key = crate::terminal::TerminalId::from_persisted(terminal_id.to_owned());
            let Some(runtime) = self.runtime_for_terminal_id(&terminal_key) else {
                return;
            };
            if runtime.epoch() != expected_epoch {
                return;
            }
        }
        let Some(terminal) = self.state.terminals.get_mut(terminal_id) else {
            return;
        };
        terminal.commit_prompt_attribution(
            write_seq,
            attempt_id,
            baseline_content_seq,
            origin,
            submit_watch,
        );
    }

    /// Why a Claude agent has no session, when the cause is a config home without
    /// herdr's integration: nothing there reports the session. `None` otherwise.
    fn missing_claude_integration_message(
        &self,
        terminal_id: &crate::terminal::TerminalId,
    ) -> Option<String> {
        let terminal = self.state.terminals.get(terminal_id)?;
        if terminal.effective_known_agent() != Some(crate::detect::Agent::Claude) {
            return None;
        }
        let dir = match terminal.agent_account.as_deref() {
            Some(account_id) => std::path::PathBuf::from(
                &self
                    .loaded_accounts
                    .iter()
                    .find(|account| account.id == account_id)?
                    .config_dir,
            ),
            None => crate::integration::claude_dir().ok()?,
        };
        if crate::integration::claude_session_hook_installed(&dir) {
            return None;
        }
        Some(format!(
            "the Claude integration is not installed in {}, so this agent never reported its session. Install it with `{}`, then start the agent again",
            dir.display(),
            crate::integration::claude_install_command(&dir)
        ))
    }

    /// Restart an agent in place: kill its harness process and reopen the same
    /// session with `--resume`, keeping the pane. The resume plan is built from
    /// the LIVE session identity already resident on the terminal (no
    /// session.json read). The kill fires exactly one `PaneDied`, which the
    /// resume-aware respawn path turns into a single `--resume` relaunch — no
    /// double-spawn, pane + agent identity preserved. Errors when the agent has
    /// no resumable session (not a herdr-launched agent, or none reported).
    pub(super) fn handle_agent_restart(
        &mut self,
        id: String,
        params: AgentRestartParams,
    ) -> String {
        match self.restart_agent(id.clone(), params, None) {
            Ok(agent) => encode_success(id, ResponseResult::AgentInfo { agent }),
            Err(response) => response,
        }
    }

    /// `agent.restart`, and the relaunch behind `agent.topics.set_enabled`:
    /// `topics` is the Topics switch to apply (persisted on the terminal before
    /// the relaunch); `None` keeps the agent's current choice. Returns the agent
    /// as it was before the kill, or the encoded error response.
    fn restart_agent(
        &mut self,
        id: String,
        params: AgentRestartParams,
        topics: Option<bool>,
    ) -> Result<crate::api::schema::AgentInfo, String> {
        let resolved = match self.resolve_agent_target(&params.target) {
            Ok(resolved) => resolved,
            Err(err) => return Err(encode_error_body(id, self.agent_target_error_body(err))),
        };
        let Some(terminal_id) = self
            .state
            .workspaces
            .get(resolved.ws_idx)
            .and_then(|workspace| workspace.terminal_id(resolved.pane_id))
            .cloned()
        else {
            return Err(agent_not_found(id, &params.target));
        };

        // The agent's own resume command keeps its launch flags (agy's
        // `--dangerously-skip-permissions`, #569), as restore does, but only when it
        // names the very session being restarted.
        let Some((source, agent, session_ref, reported_plan)) =
            self.state.terminals.get(&terminal_id).and_then(|terminal| {
                let ((source, agent, session_ref), reported) = terminal.current_session_resume()?;
                Some((
                    source.to_string(),
                    agent.to_string(),
                    session_ref.clone(),
                    reported.map(|resume| resume.plan(&terminal.cwd)),
                ))
            })
        else {
            return Err(encode_error(
                id,
                "no_resumable_session",
                self.missing_claude_integration_message(&terminal_id)
                    .unwrap_or_else(|| {
                        "agent has no resumable session — not a herdrup-launched agent, or no session was reported".to_string()
                    }),
            ));
        };
        // FAIL LOUD before tearing anything down (#477): the agent resumes in its
        // directory, so a missing one (a mount that dropped) would turn a live agent into
        // a pane waiting on a directory. Refuse and leave the agent running instead.
        if let Some(cwd) = self
            .state
            .terminals
            .get(&terminal_id)
            .map(|terminal| terminal.cwd.clone())
            .filter(|cwd| !cwd.is_dir())
        {
            return Err(encode_error(
                id,
                "agent_directory_unavailable",
                format!(
                    "the agent's directory {} is missing; the agent was left running — restart it once the directory is back",
                    cwd.display()
                ),
            ));
        }

        // Resolve which account to resume under: an explicit `account` param is a
        // swap; absent, default to the account this agent already runs under so a
        // plain restart stays on the same subscription.
        let remembered_account = self
            .state
            .terminals
            .get(&terminal_id)
            .and_then(|terminal| terminal.agent_account.clone());
        let selected_account = params.account.clone().or(remembered_account.clone());
        let account_env = match selected_account.as_deref() {
            Some(account_id) => match self.resolve_account_launch_env(account_id, &agent) {
                Ok(env) => Some((account_id.to_string(), env)),
                Err(err) => return Err(encode_error_body(id, err.into_error_body())),
            },
            None => None,
        };

        // Herdr's own launch choices beat the reported command: the account it routes
        // the restart through (the command may pin a config home the account no longer
        // uses), and the omp build the Topics switch selects.
        let reported_plan = reported_plan.filter(|_| {
            account_env.is_none() && !crate::app::agent_resume::topics_selects_build(&agent)
        });
        let Some(plan) =
            reported_plan.or_else(|| crate::agent_resume::plan(&source, &agent, &session_ref))
        else {
            return Err(encode_error(
                id,
                "no_resumable_session",
                "agent has no resumable session for its harness",
            ));
        };

        // FAIL CLOSED on a logged-out target: when this restart swaps to a DIFFERENT account, verify that
        // account actually holds credentials BEFORE we tear down the running process. A logged-out profile
        // (its `.credentials.json` deleted, e.g. by a `/logout`) would otherwise strand the seat at a login
        // screen once we kill it (gitmoot workflow-note row 86147). Only claude has this credential layout
        // today; other kinds skip the check. Checked here rather than by spawning `claude auth status` so the
        // request handler never blocks on a subprocess.
        if params.account.is_some() {
            if let Some(account_id) = selected_account.as_deref() {
                if let Some(account) = self
                    .loaded_accounts
                    .iter()
                    .find(|account| account.id == account_id)
                {
                    if account.kind == "claude" {
                        // The cwd the replacement will resume in — trust is per directory,
                        // so it can only be judged against this.
                        let cwd = self
                            .state
                            .terminals
                            .get(&terminal_id)
                            .map(|terminal| terminal.cwd.to_string_lossy().into_owned());
                        if let Some(blocker) =
                            claude_account_launch_blocker(&account.config_dir, cwd.as_deref())
                        {
                            return Err(encode_error(
                                id,
                                blocker.code(),
                                blocker.message(account_id),
                            ));
                        }
                    }
                }
            }
        }

        // SWAP SAFETY: when this restart moves the agent to a DIFFERENT account, its session transcript
        // only exists under the CURRENT account's config-home. Copy it into the target's first, or the
        // `--resume` under the new account can't find it and the seat breaks into a dead state (this
        // silently killed a coordinator). On any failure FAIL-LOUD: return an error and leave the agent
        // exactly as it is — never arm the resume / kill the runtime into a broken swap.
        // What the agent still saves while it stops is copied once it is gone.
        let mut session_copy = None;
        // Swapped back before the agent is gone, its transcript is where it was.
        let still_there =
            resolve_config_home(&self.loaded_accounts, selected_account.as_deref(), &agent)
                .is_some_and(|home| self.stopping_agent_saves_under(&terminal_id, &home));
        if params.account.is_some() && !still_there {
            match migrate_session_for_account_swap(
                &self.loaded_accounts,
                &agent,
                &session_ref,
                remembered_account.as_deref(),
                selected_account.as_deref(),
            ) {
                Ok(copy) => session_copy = copy,
                Err(reason) => {
                    return Err(encode_error(
                        id,
                        "session_migrate_failed",
                        format!(
                            "couldn't move this agent's session to the new account: {reason}; the agent was left on its current account"
                        ),
                    ));
                }
            }
        }

        // Snapshot the agent info to return before the process is killed.
        let mut agent_info = match self.agent_info_for_target(&params.target) {
            Ok(agent) => agent,
            Err(err) => return Err(encode_error_body(id, self.agent_target_error_body(err))),
        };

        // Arm the resume plan and guarantee the imminent PaneDied respawns the
        // pane (rather than closing it), then kill the process. The single
        // PaneDied drives one resume relaunch via the resume-aware respawn path.
        // The account env (if any) rides on `pending_launch_env`, read at that
        // relaunch's fresh-shell spawn; `agent_account` remembers the choice so a
        // later plain restart keeps it. The Topics choice goes through the launch-time
        // resolver: `topics` is an immediate switch, and a pending `when_idle` switch
        // applies here too, since a relaunch is what it was waiting for.
        let topics_enabled = self.resolve_launch_topics(&terminal_id, topics);
        // Report the build this relaunch runs on, not the one being killed.
        if agent_info.topics_enabled.is_some() {
            agent_info.topics_enabled = Some(topics_enabled);
        }
        agent_info.topics_switch_pending = false;
        let plan = self.topics_build_plan(plan, topics_enabled);
        if let Some(terminal) = self.state.terminals.get_mut(&terminal_id) {
            terminal.arm_restart(plan);
            terminal.respawn_shell_on_exit = true;
            match account_env {
                Some((account_id, env)) => {
                    // Store the override vars only. The clear-list is re-derived at resume:
                    // for a secondary account from the config-home key, and for a primary
                    // account (empty vars) from `agent_account` via the registry.
                    terminal.pending_launch_env = env.vars;
                    terminal.agent_account = Some(account_id);
                }
                None => terminal.pending_launch_env.clear(),
            }
        }
        self.stop_terminal_runtime_for_relaunch(&terminal_id, session_copy);
        Ok(agent_info)
    }

    /// `agent.topics.set_enabled`: relaunch one omp agent on the topics build
    /// (`[topics] omp_binary`, plus `--config <omp_config>`) or back on the stock
    /// omp, resuming the same session through `agent.restart`. The choice is
    /// recorded on the terminal and persisted, so every later relaunch keeps it.
    /// With `when_idle`, a working or blocked agent keeps its turn, and so do its
    /// topics, also while the agent has yet to tell which ones run: the choice
    /// waits as `topics_switch_pending`; [`Self::arm_idle_topics_switches`] arms it
    /// at the agent's next idle transition and [`Self::apply_due_topics_switches`]
    /// relaunches it once that stays quiet. Every call replaces a
    /// pending switch, and one asking for the state the agent runs now cancels it.
    pub(super) fn handle_agent_topics_set_enabled(
        &mut self,
        id: String,
        params: AgentTopicsSetEnabledParams,
    ) -> String {
        if params.enabled && self.topics_config.usable_omp_binary().is_none() {
            let detail = match self.topics_config.omp_binary.as_deref() {
                Some(binary) => format!("the topics build {} is not executable", binary.display()),
                None => "no topics build is configured ([topics] omp_binary)".to_string(),
            };
            return encode_error(id, "topics_build_missing", detail);
        }
        let resolved = match self.resolve_agent_target(&params.target) {
            Ok(resolved) => resolved,
            Err(err) => return encode_error_body(id, self.agent_target_error_body(err)),
        };
        let Some(terminal) = self
            .state
            .workspaces
            .get(resolved.ws_idx)
            .and_then(|workspace| workspace.terminal_id(resolved.pane_id))
            .and_then(|terminal_id| self.state.terminals.get(terminal_id))
        else {
            return agent_not_found(id, &params.target);
        };
        // `running` is what the agent runs now: switched on, or offering a topics
        // control. The saved choice is what every later relaunch follows.
        let Some(running) = self.agent_topics_enabled(terminal) else {
            return encode_error(id, "not_omp", "only omp agents have a Topics switch");
        };
        let saved = terminal.agent_topics_enabled;
        let pending = terminal.topics_switch_pending;
        let terminal_id = terminal.id.clone();
        if params.enabled == saved && params.enabled == running {
            // Already there: a pending switch away from it is cancelled.
            if pending.is_some() {
                self.set_topics_switch_pending(&terminal_id, None);
            }
            return self.topics_switched(id, &params.target, false, running, false);
        }
        if params.enabled && running {
            // Already on a topics build, never switched on: record the choice so a
            // later restart, restore or unarchive stays there. No relaunch needed.
            if let Some(terminal) = self.state.terminals.get_mut(&terminal_id) {
                terminal.agent_topics_enabled = true;
            }
            self.set_topics_switch_pending(&terminal_id, None);
            return self.topics_switched(id, &params.target, true, true, false);
        }
        if params.when_idle {
            #[cfg(unix)]
            self.learn_topics_for_switch(&terminal_id);
            // Mid-turn by the busy/idle signal agent status reports (working or
            // blocked), a prompt still being submitted, input typed since its turn
            // began, or a topic that is or may be running.
            let busy = self
                .state
                .terminals
                .get(&terminal_id)
                .is_some_and(|terminal| !self.topics_switch_quiet(terminal));
            if busy {
                // Never cut a running turn (Inbox or active topic worker): relaunch
                // once the agent and its topics are idle and quiet.
                self.set_topics_switch_pending(&terminal_id, Some(params.enabled));
                return self.topics_switched(id, &params.target, true, running, true);
            }
        }
        let restart = AgentRestartParams {
            target: params.target,
            account: None,
        };
        match self.restart_agent(id.clone(), restart, Some(params.enabled)) {
            Ok(agent) => {
                self.schedule_session_save();
                encode_success(
                    id,
                    ResponseResult::AgentTopicsSwitched {
                        agent,
                        changed: true,
                        topics_enabled: params.enabled,
                        scheduled: false,
                    },
                )
            }
            Err(response) => response,
        }
    }

    /// Record (or clear) a `when_idle` Topics switch, save it, and announce the
    /// agent's new `topics_switch_pending` with `pane.updated`. Any change disarms
    /// it: a switch is armed only at the agent's next idle transition.
    fn set_topics_switch_pending(
        &mut self,
        terminal_id: &crate::terminal::TerminalId,
        pending: Option<bool>,
    ) {
        let Some(terminal) = self.state.terminals.get_mut(terminal_id) else {
            return;
        };
        let changed = terminal.topics_switch_pending != pending;
        terminal.topics_switch_pending = pending;
        self.topics_switch_armed.remove(terminal_id);
        self.schedule_session_save();
        if changed {
            if let Some(target) = self.terminal_target_for_terminal_id(terminal_id.as_str()) {
                self.emit_pane_updated(target.ws_idx, target.pane_id);
            }
        }
    }

    /// The launch-time resolver behind every agent launch (`agent.restart`, a
    /// `when_idle` switch, a restore, an unarchive): `requested` is an immediate
    /// switch, otherwise a pending `when_idle` switch applies. Either way a pending
    /// switch is gone afterwards, so its end is saved and announced with
    /// `pane.updated`. Returns the build to run.
    pub(in crate::app) fn resolve_launch_topics(
        &mut self,
        terminal_id: &crate::terminal::TerminalId,
        requested: Option<bool>,
    ) -> bool {
        self.topics_switch_armed.remove(terminal_id);
        self.topics_busy_input_mark.remove(terminal_id);
        let Some(terminal) = self.state.terminals.get_mut(terminal_id) else {
            return requested.unwrap_or(false);
        };
        let had_pending = terminal.topics_switch_pending.is_some();
        let (topics_enabled, _) = terminal.resolve_launch_topics(requested);
        if had_pending {
            self.state.mark_session_dirty();
            if let Some(target) = self.terminal_target_for_terminal_id(terminal_id.as_str()) {
                self.emit_pane_updated(target.ws_idx, target.pane_id);
            }
        }
        topics_enabled
    }

    /// The agent's pane input mark now (see [`TerminalRuntime::user_input_mark`]):
    /// every user or API write to its PTY moves it, whichever path wrote it.
    ///
    /// [`TerminalRuntime::user_input_mark`]: crate::terminal::TerminalRuntime::user_input_mark
    fn topics_input_mark(&self, terminal_id: &crate::terminal::TerminalId) -> Option<(u64, u64)> {
        let target = self.terminal_target_for_terminal_id(terminal_id.as_str())?;
        self.state
            .runtime_for_pane_in_workspace(&self.terminal_runtimes, target.ws_idx, target.pane_id)
            .map(crate::terminal::TerminalRuntime::user_input_mark)
    }

    /// Whether a topic worker for `terminal_id` is, or may be, starting or
    /// running a turn.
    fn has_active_topic_workers(&self, terminal_id: &crate::terminal::TerminalId) -> bool {
        #[cfg(unix)]
        {
            self.agent_controls.has_active_topics(terminal_id.as_str())
        }
        #[cfg(not(unix))]
        {
            let _ = terminal_id;
            false
        }
    }

    /// Whether a Topics relaunch would cut nothing now: the agent reports idle, no
    /// prompt submission is unresolved (an `agent.prompt` whose delayed Enter is
    /// pending, or a brokered prompt), no topic worker is or may be starting or
    /// running, and nothing was written to its pane since it was last reported
    /// working or blocked. Such input may be a prompt the agent has not picked up
    /// yet, or text sitting unsent in its composer; either way the switch waits
    /// for the turn after it.
    pub(in crate::app) fn topics_switch_quiet(
        &self,
        terminal: &crate::terminal::TerminalState,
    ) -> bool {
        let submit_in_flight = terminal
            .prompt_submit_abandoned
            .as_ref()
            .is_some_and(|watch| {
                !watch.abandoned.load(std::sync::atomic::Ordering::SeqCst)
                    && !watch.submitted.load(std::sync::atomic::Ordering::SeqCst)
            });
        let input_mark = self.topics_input_mark(&terminal.id);
        // Never reported busy on this runtime: quiet only if nothing was ever written.
        let busy_mark = self
            .topics_busy_input_mark
            .get(&terminal.id)
            .copied()
            .or(input_mark.map(|(epoch, _)| (epoch, 0)));
        self.reported_agent_state(terminal) == crate::detect::AgentState::Idle
            && !submit_in_flight
            && !terminal.brokered_prompts.has_pending()
            && !self.has_active_topic_workers(&terminal.id)
            && input_mark == busy_mark
    }

    /// Reconcile a pending `when_idle` Topics switch after a topic change on
    /// `terminal_id`: a spawned/started topic (or any cached active topic)
    /// disarms an armed switch; once no topic is starting or running and the
    /// agent is otherwise quiet, a pending switch is armed (without resetting
    /// an already-armed quiet window).
    #[cfg(unix)]
    pub(in crate::app) fn sync_topics_switch_for_topic_change(
        &mut self,
        terminal_id: &str,
        reason: crate::api::schema::AgentTopicChangeReason,
    ) {
        let Some(terminal_id) = self
            .state
            .terminals
            .get(terminal_id)
            .map(|terminal| terminal.id.clone())
        else {
            return;
        };
        if matches!(
            reason,
            crate::api::schema::AgentTopicChangeReason::Spawned
                | crate::api::schema::AgentTopicChangeReason::TurnStarted
        ) || self.has_active_topic_workers(&terminal_id)
        {
            self.topics_switch_armed.remove(&terminal_id);
            return;
        }
        self.arm_pending_topics_switch_if_quiet(&terminal_id);
    }

    /// Arm a pending `when_idle` Topics switch on `terminal_id` when the agent
    /// is quiet and the switch is not already armed.
    #[cfg(unix)]
    pub(in crate::app) fn arm_pending_topics_switch_if_quiet(
        &mut self,
        terminal_id: &crate::terminal::TerminalId,
    ) {
        if self.topics_switch_armed.contains_key(terminal_id) {
            return;
        }
        let Some(terminal) = self.state.terminals.get(terminal_id) else {
            return;
        };
        if terminal.topics_switch_pending.is_none() || !self.topics_switch_quiet(terminal) {
            return;
        }
        if let Some(mark) = self.topics_input_mark(terminal_id) {
            self.topics_switch_armed
                .insert(terminal_id.clone(), (std::time::Instant::now(), mark));
        }
    }

    /// Track the agents in `updates`: one reported working or blocked records its
    /// pane input mark and loses any armed Topics switch; one that just went to
    /// idle (from working, blocked, or initial startup) with a `when_idle` switch
    /// waiting arms it, with the input mark of that moment, if
    /// [`Self::topics_switch_quiet`]. A prompt accepted before a stale idle report
    /// was processed moved the mark, so it arms nothing. An armed switch applies
    /// only after [`TOPICS_SWITCH_QUIET`] ([`Self::apply_due_topics_switches`]),
    /// never in this handler.
    pub(in crate::app) fn arm_idle_topics_switches(
        &mut self,
        updates: &[crate::app::actions::PaneStateUpdate],
    ) {
        let now = std::time::Instant::now();
        for update in updates {
            let Some(terminal_id) = self
                .state
                .workspaces
                .get(update.ws_idx)
                .and_then(|workspace| workspace.terminal_id(update.pane_id))
                .cloned()
            else {
                continue;
            };
            let busy = |state| {
                matches!(
                    state,
                    crate::detect::AgentState::Working | crate::detect::AgentState::Blocked
                )
            };
            if busy(update.state) {
                self.topics_switch_armed.remove(&terminal_id);
                if let Some(mark) = self.topics_input_mark(&terminal_id) {
                    self.topics_busy_input_mark.insert(terminal_id, mark);
                }
                continue;
            }
            if update.state != crate::detect::AgentState::Idle {
                self.topics_switch_armed.remove(&terminal_id);
                continue;
            }
            if update.previous_state == crate::detect::AgentState::Idle {
                continue;
            }
            // Initial idle after boot (`Unknown -> Idle`) on a runtime with no
            // recorded busy mark yet: pre-boot shell input (such as typing `omp`)
            // is not unsent composer input.
            if update.previous_state == crate::detect::AgentState::Unknown {
                if let Some(mark) = self.topics_input_mark(&terminal_id) {
                    let same_epoch = self
                        .topics_busy_input_mark
                        .get(&terminal_id)
                        .is_some_and(|(epoch, _)| *epoch == mark.0);
                    let has_pending_submission = self
                        .state
                        .terminals
                        .get(&terminal_id)
                        .is_some_and(|terminal| {
                            terminal.brokered_prompts.has_pending()
                                || terminal
                                    .prompt_submit_abandoned
                                    .as_ref()
                                    .is_some_and(|watch| {
                                        !watch.abandoned.load(std::sync::atomic::Ordering::SeqCst)
                                            && !watch
                                                .submitted
                                                .load(std::sync::atomic::Ordering::SeqCst)
                                    })
                        });
                    if !same_epoch && !has_pending_submission {
                        self.topics_busy_input_mark
                            .insert(terminal_id.clone(), mark);
                    }
                }
            }
            let Some(terminal) = self.state.terminals.get(&terminal_id) else {
                continue;
            };
            if terminal.topics_switch_pending.is_none() || !self.topics_switch_quiet(terminal) {
                continue;
            }
            if let Some(mark) = self.topics_input_mark(&terminal_id) {
                self.topics_switch_armed.insert(terminal_id, (now, mark));
            }
        }
    }

    /// When the next armed Topics switch is due.
    pub(crate) fn next_topics_switch_deadline(&self) -> Option<std::time::Instant> {
        self.topics_switch_armed
            .values()
            .map(|(armed, _)| *armed)
            .min()
            .map(|armed| armed + TOPICS_SWITCH_QUIET)
    }

    /// Armed `when_idle` Topics switches whose quiet window has elapsed at `now`,
    /// paired with the instant each was armed.
    pub(crate) fn due_topics_switches(
        &self,
        now: std::time::Instant,
    ) -> Vec<(crate::terminal::TerminalId, std::time::Instant)> {
        self.topics_switch_armed
            .iter()
            .filter(|(_, (armed, _))| now >= *armed + TOPICS_SWITCH_QUIET)
            .map(|(terminal_id, (armed, _))| (terminal_id.clone(), *armed))
            .collect()
    }

    /// Relaunch every agent whose armed `when_idle` Topics switch has been quiet
    /// for [`TOPICS_SWITCH_QUIET`]. Just before, it checks again that nothing would
    /// be cut: the agent still reports idle, no prompt submission is unresolved,
    /// and its pane input mark has not moved since the arm. Any of that failing
    /// drops the arm; the switch stays pending until the next transition from
    /// working or blocked to idle (never re-armed on a timer, so text left unsent
    /// in the composer is never lost). A relaunch that fails leaves it pending too.
    /// Returns whether any relaunched.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn apply_due_topics_switches(&mut self, now: std::time::Instant) -> bool {
        self.apply_due_topics_switches_matching(now, |_| true)
    }

    /// [`Self::apply_due_topics_switches`] restricted to terminals in `ready`.
    /// Used by the headless loop so a due switch waits until pre-deadline queued
    /// work beyond one bounded batch has been drained before checking input marks.
    pub(crate) fn apply_due_topics_switches_for(
        &mut self,
        now: std::time::Instant,
        ready: &std::collections::HashSet<crate::terminal::TerminalId>,
    ) -> bool {
        if ready.is_empty() {
            return false;
        }
        self.apply_due_topics_switches_matching(now, |terminal_id| ready.contains(terminal_id))
    }

    fn apply_due_topics_switches_matching(
        &mut self,
        now: std::time::Instant,
        mut allow: impl FnMut(&crate::terminal::TerminalId) -> bool,
    ) -> bool {
        let due: Vec<_> = self
            .topics_switch_armed
            .iter()
            .filter(|(terminal_id, (armed, _))| {
                now >= *armed + TOPICS_SWITCH_QUIET && allow(terminal_id)
            })
            .map(|(terminal_id, (_, mark))| (terminal_id.clone(), *mark))
            .collect();
        let mut relaunched = false;
        for (terminal_id, armed_mark) in due {
            self.topics_switch_armed.remove(&terminal_id);
            let Some(terminal) = self.state.terminals.get(&terminal_id) else {
                continue;
            };
            let Some(enabled) = terminal.topics_switch_pending else {
                continue;
            };
            if self.topics_input_mark(&terminal_id) != Some(armed_mark)
                || !self.topics_switch_quiet(terminal)
            {
                continue;
            }
            if enabled && self.topics_config.usable_omp_binary().is_none() {
                tracing::warn!(
                    terminal = %terminal_id,
                    "pending Topics switch waits: no usable topics build ([topics] omp_binary)"
                );
                continue;
            }
            let Some(target) = self
                .terminal_target_for_terminal_id(terminal_id.as_str())
                .and_then(|target| self.public_pane_id(target.ws_idx, target.pane_id))
            else {
                continue;
            };
            let restart = AgentRestartParams {
                target,
                account: None,
            };
            match self.restart_agent("topics-when-idle".into(), restart, None) {
                Ok(_) => {
                    self.schedule_session_save();
                    relaunched = true;
                }
                Err(response) => tracing::warn!(
                    terminal = %terminal_id,
                    %response,
                    "pending Topics switch could not relaunch the agent; it stays pending"
                ),
            }
        }
        relaunched
    }

    fn topics_switched(
        &self,
        id: String,
        target: &str,
        changed: bool,
        topics_enabled: bool,
        scheduled: bool,
    ) -> String {
        match self.agent_info_for_target(target) {
            Ok(agent) => encode_success(
                id,
                ResponseResult::AgentTopicsSwitched {
                    agent,
                    changed,
                    topics_enabled,
                    scheduled,
                },
            ),
            Err(err) => encode_error_body(id, self.agent_target_error_body(err)),
        }
    }

    /// The `(source, agent, session_ref)` needed to resume a terminal's agent,
    /// from the live hook authority, else the persisted session, else a
    /// hibernated pane's saved resume plan.
    pub(in crate::app) fn terminal_resume_source(
        terminal: &crate::terminal::TerminalState,
    ) -> Option<(String, String, crate::agent_resume::AgentSessionRef)> {
        terminal
            .current_session()
            .map(|(source, agent, session_ref)| {
                (source.to_string(), agent.to_string(), session_ref.clone())
            })
            .or_else(|| {
                terminal
                    .hibernation
                    .as_ref()
                    .and_then(|hibernation| hibernation.plan.session())
                    .map(|(source, agent, session_ref)| {
                        (source.to_string(), agent.to_string(), session_ref)
                    })
            })
    }

    /// Runs every check that can reject a prompt without touching the pane.
    #[cfg(test)]
    fn validate_agent_prompt<'a>(
        &self,
        id: String,
        params: &'a AgentPromptParams,
    ) -> Result<ValidatedAgentPrompt<'a>, String> {
        let terminal_id = self.resolve_agent_prompt_terminal(&id, params)?;
        self.validate_resolved_agent_prompt(id, params, terminal_id)
    }

    /// The terminal an `agent.prompt` goes to: non-empty text, a target that
    /// resolves, and a live occupant matching `expected_occupant`.
    pub(super) fn resolve_agent_prompt_terminal(
        &self,
        id: &str,
        params: &AgentPromptParams,
    ) -> Result<crate::terminal::TerminalId, String> {
        let id = id.to_owned();
        if params.text.is_empty() {
            return Err(encode_error(
                id,
                "empty_agent_prompt",
                "agent prompt must not be empty",
            ));
        }
        // Always resolve the destination strictly from `params.target`.
        // `expected_occupant` is a read-only precondition verified against the
        // already-resolved pane — never an alternate routing destination (e.g.
        // a guest prompt must never redirect outside its granted terminal).
        let resolved = match self.resolve_agent_target(&params.target) {
            Ok(resolved) => resolved,
            Err(err) => return Err(encode_error_body(id, self.agent_target_error_body(err))),
        };
        let Some(terminal_id) = self
            .state
            .workspaces
            .get(resolved.ws_idx)
            .and_then(|workspace| workspace.terminal_id(resolved.pane_id))
            .cloned()
        else {
            return Err(agent_not_found(id, &params.target));
        };
        let Some(terminal) = self.state.terminals.get(&terminal_id) else {
            return Err(agent_not_found(id, &params.target));
        };
        if let Some(expected) = params.expected_occupant.as_ref() {
            let actual = crate::api::schema::OccupantIdentity {
                terminal_id: terminal_id.to_string(),
                agent: terminal.effective_agent_label().map(str::to_string),
                session: crate::app::creation::terminal_agent_session_info(terminal),
                agent_incarnation: terminal.agent_incarnation_token(),
            };
            if let Err(mismatch) = expected.verify_live(&actual, terminal.is_agent_terminal()) {
                let message = match mismatch {
                    crate::api::schema::OccupantMismatch::UnverifiableExpected => {
                        "expected_occupant has no verifiable identity"
                    }
                    crate::api::schema::OccupantMismatch::TerminalChanged => {
                        "originating pane now hosts a different terminal"
                    }
                    crate::api::schema::OccupantMismatch::NotRunningAgent => {
                        "originating pane is no longer running an agent"
                    }
                    crate::api::schema::OccupantMismatch::AgentOrSessionChanged => {
                        "originating pane now hosts a different agent or session"
                    }
                };
                return Err(encode_error(id, "agent_not_found", message));
            }
        }
        Ok(terminal_id)
    }

    pub(super) fn validate_resolved_agent_prompt<'a>(
        &self,
        id: String,
        params: &'a AgentPromptParams,
        terminal_id: crate::terminal::TerminalId,
    ) -> Result<ValidatedAgentPrompt<'a>, String> {
        let Some(terminal) = self.state.terminals.get(&terminal_id) else {
            return Err(agent_not_found(id, &params.target));
        };
        let Some((ws_idx, pane_id)) = self.state.pane_location_for_terminal(&terminal_id) else {
            return Err(agent_not_found(id, &params.target));
        };
        if self.terminal_restore_failed(terminal) {
            // Listed by `agent.list`, so "not found" alone reads as a transient miss, and
            // the readiness guards below would answer `agent_not_ready` for a cold restore
            // that never detected the agent. Say why nothing can take the prompt; the code
            // stays `agent_not_found`, which callers already treat as "nothing was sent".
            return Err(encode_error(
                id,
                "agent_not_found",
                format!(
                    "agent target {} has no running process: {}",
                    params.target,
                    terminal.restore_error.as_deref().unwrap_or_default()
                ),
            ));
        }
        // A wait for the provider asks nothing, and the agent queues what is typed meanwhile,
        // unless a sign-in screen has taken the place of its input line.
        if terminal.state == crate::detect::AgentState::Blocked
            && (terminal.provider_wait().is_none() || terminal.setup_required().is_some())
        {
            return Err(encode_error(
                id,
                "agent_blocked",
                format!(
                    "agent {} is blocked and requires interactive input",
                    params.target
                ),
            ));
        }
        let Some(expected_agent) = terminal.effective_known_agent() else {
            return Err(agent_not_ready(id, &params.target));
        };
        if terminal.managed_agent_launch_pending() {
            return Err(agent_not_ready(id, &params.target));
        }
        if terminal.input_pending {
            return Err(encode_error(
                id,
                "agent_input_pending",
                format!(
                    "agent input is pending{}; answer it before prompting again",
                    input_kind_suffix(terminal.input_prompt_kind)
                ),
            ));
        }
        let Some(runtime) = self.lookup_runtime_sender(ws_idx, pane_id) else {
            return Err(agent_not_found(id, &params.target));
        };
        let bracketed = runtime.bracketed_paste_enabled();
        let sanitized = crate::app::api_helpers::SanitizedPromptText::new(&params.text, bracketed);
        if sanitized.is_empty() {
            return Err(encode_error(
                id,
                "empty_agent_prompt",
                "agent prompt must not be empty",
            ));
        }
        let sanitized_text = sanitized;
        if !super::super::agents::runtime_hosts_agent(runtime, expected_agent) {
            return Err(encode_error(
                id,
                "agent_not_ready",
                format!(
                    "agent {} is no longer the pane foreground process",
                    params.target
                ),
            ));
        }
        let Some(agent) = self.agent_info(ws_idx, pane_id) else {
            return Err(agent_not_found(id, &params.target));
        };
        Ok(ValidatedAgentPrompt {
            id,
            ws_idx,
            pane_id,
            expected_agent,
            sanitized_text,
            agent,
        })
    }

    fn submit_agent_prompt<'a>(
        &mut self,
        validated: ValidatedAgentPrompt<'a>,
        params: &'a AgentPromptParams,
        folder_scope_check: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
    ) -> Result<PromptSubmission, String> {
        let ValidatedAgentPrompt {
            id,
            ws_idx,
            pane_id,
            expected_agent,
            sanitized_text,
            agent,
        } = validated;
        // Every brokered prompt is recorded before anything is written, with
        // who sent it, and its record resolves from this submission's own
        // outcome: delivered by the completion waiter, failed if the handle is
        // dropped on any other path. A non-owner prompt herdr cannot track is
        // refused; the owner's is sent untracked, its turn left unmarked.
        let origin = crate::app::creation::input_origin(params.input_source);
        let outcome = match self.admit_pane_brokered_prompt(ws_idx, pane_id, &params.text, origin) {
            Ok(outcome) => outcome,
            Err(crate::agent_transcript::TooManyPendingPrompts)
                if origin == crate::terminal::TurnOrigin::Mine =>
            {
                None
            }
            Err(crate::agent_transcript::TooManyPendingPrompts) => {
                return Err(encode_error(
                    id,
                    "too_many_pending_prompts",
                    "too many prompts to this agent are still being submitted; retry once they finish",
                ));
            }
        };
        let Some(runtime) = self.lookup_runtime_sender(ws_idx, pane_id) else {
            return Err(agent_not_found(id, &params.target));
        };
        let submit_deadline = params
            .wait
            .as_ref()
            .and_then(|wait| wait.submission_deadline);
        if expected_agent == crate::detect::Agent::GithubCopilot
            || runtime.focus_reporting_enabled()
        {
            // Copilot ignores synthetic Enter after focus loss until it receives focus gained,
            // and any TUI that opted into DECSET 1004 focus reporting expects FocusIn before input.
            let focus = match crate::ghostty::encode_focus(crate::ghostty::FocusEvent::Gained) {
                Ok(focus) => focus,
                Err(err) => {
                    return Err(encode_error(id, "agent_prompt_failed", err.to_string()));
                }
            };
            if let Err(err) = runtime.try_send_terminal_event(Bytes::from(focus)) {
                return Err(encode_error(id, "agent_prompt_failed", err.to_string()));
            }
        }
        // Bind the occupant baseline HERE, before a single byte is written.
        // Capturing it after the blocking acknowledgement would adopt whatever
        // occupies the pane by then as the expected occupant.
        let expected_group = super::super::agents::capture_occupant_group(runtime);
        let agy_survey_active = expected_agent == crate::detect::Agent::Antigravity
            && crate::detect::agy_screen::screen_has_proactive_feedback_survey(
                &runtime.composer_frame().0.screen,
            );
        let bracketed = sanitized_text.bracketed();
        let prepared = prepare_agent_prompt_text(expected_agent, sanitized_text);
        let (text, enter) =
            crate::app::api_helpers::encode_prepared_submission_parts(runtime, &prepared);
        let text = if expected_agent == crate::detect::Agent::Codex && (cfg!(windows) || !bracketed)
        {
            let mut text = text;
            append_codex_paste_boundary(runtime, &mut text);
            text
        } else {
            text
        };
        let submit_delay = agent_prompt_submit_delay(prepared.as_str());
        let composer_baseline = runtime.detection_content_seq();
        let submit_watch = std::sync::Arc::new(crate::terminal::PromptSubmitWatch::default());
        let (agent_was_working, displaced_submit_unknown, agy_dismiss_state) = self
            .state
            .workspaces
            .get(ws_idx)
            .and_then(|workspace| workspace.terminal_id(pane_id))
            .and_then(|terminal_id| self.state.terminals.get(terminal_id))
            .map(|terminal| {
                (
                    matches!(
                        terminal.state,
                        crate::detect::AgentState::Working | crate::detect::AgentState::Blocked
                    ),
                    terminal.displaced_submit_unknown,
                    std::sync::Arc::clone(&terminal.agy_survey_dismiss),
                )
            })
            .unwrap_or_else(|| {
                (
                    false,
                    false,
                    std::sync::Arc::new(std::sync::Mutex::new(
                        crate::terminal::AgySurveyDismissState::default(),
                    )),
                )
            });

        let sample_composer: ComposerFrameSampler =
            std::sync::Arc::from(runtime.composer_frame_sampler());
        let runtime_epoch = runtime.epoch();
        let baseline_content_seq =
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(composer_baseline));
        let attribution = PromptAttributionState::new(
            agent.terminal_id.clone(),
            runtime_epoch,
            expected_agent,
            crate::terminal::fresh_composer_attempt_id(),
            std::sync::Arc::clone(&baseline_content_seq),
            origin,
            std::sync::Arc::clone(&submit_watch),
            displaced_submit_unknown,
            std::sync::Arc::clone(&sample_composer),
            runtime.direct_input_handle(),
            std::sync::Arc::clone(&self.byte_zero_attribution_queue),
            self.event_tx.clone(),
        );

        let completion = if agy_survey_active {
            let zero = crossterm::event::KeyEvent::new(
                crossterm::event::KeyCode::Char('0'),
                crossterm::event::KeyModifiers::NONE,
            );
            let encoded = runtime.encode_terminal_key(zero.into());
            let skip_key = Bytes::from(if encoded.is_empty() {
                b"0".to_vec()
            } else {
                encoded
            });
            let input = runtime.direct_input_handle();
            let occupant_check: std::sync::Arc<dyn Fn() -> bool + Send + Sync> =
                std::sync::Arc::from(super::super::agents::runtime_agent_guard(
                    runtime,
                    expected_agent,
                    expected_group,
                ));
            let before_text_occupant = std::sync::Arc::clone(&occupant_check);
            let before_text_scope = folder_scope_check.clone();
            let before_text_sample = std::sync::Arc::clone(&sample_composer);
            let pre_enter_occupant = std::sync::Arc::clone(&occupant_check);
            let pre_enter_scope = folder_scope_check.clone();
            let pre_enter_sample = std::sync::Arc::clone(&sample_composer);
            let guard_baseline = std::sync::Arc::clone(&baseline_content_seq);
            let guard_watch = std::sync::Arc::clone(&submit_watch);
            let guard = crate::pty::actor::SubmissionGuard {
                before_text: Some(std::sync::Arc::new(move || {
                    if !before_text_occupant()
                        || before_text_scope.as_ref().is_some_and(|check| !check())
                    {
                        return false;
                    }
                    let (frame, content_seq) = before_text_sample();
                    classify_agy_post_survey_screen(&frame, content_seq)
                        == AgyPostSurveyScreenState::ComposerReady
                })),
                on_first_byte_written: Some(attribution.first_byte_hook()),
                occupant_unchanged: std::sync::Arc::new(move || {
                    if !pre_enter_occupant()
                        || pre_enter_scope.as_ref().is_some_and(|check| !check())
                    {
                        return false;
                    }
                    let (frame, content_seq) = pre_enter_sample();
                    record_pre_enter_draft_observation(
                        expected_agent,
                        &frame,
                        content_seq,
                        guard_baseline.load(std::sync::atomic::Ordering::SeqCst),
                        &guard_watch,
                    );
                    true
                }),
                watch: Some(std::sync::Arc::clone(&submit_watch)),
            };
            let dismiss =
                AgySurveyDismissPermit::try_acquire(agy_dismiss_state, std::time::Instant::now())
                    .map(|permit| (skip_key, permit));
            // Do NOT record composer authorship, submit watch, or turn origin
            // before byte 0 is written: attribution commits strictly via
            // `on_first_byte_written` / positive `SubmissionAck.text_written`.
            PromptCompletion::DismissAgySurveyThenSubmit(Box::new(DeferredAgySurveySubmit {
                dismiss,
                input,
                sample_composer,
                occupant_check,
                folder_scope_check,
                pre_enter_baseline: baseline_content_seq,
                submit_watch,
                attribution,
                text: Bytes::from(text),
                enter: Bytes::from(enter),
                submit_delay,
                submit_deadline,
                guard,
                target: params.target.clone(),
            }))
        } else {
            let occupant_check: std::sync::Arc<dyn Fn() -> bool + Send + Sync> =
                std::sync::Arc::from(super::super::agents::runtime_agent_guard(
                    runtime,
                    expected_agent,
                    expected_group,
                ));
            let before_text_occupant = std::sync::Arc::clone(&occupant_check);
            let before_text_scope = folder_scope_check.clone();
            let pre_enter_scope = folder_scope_check;
            let before_text_agy_sample = (expected_agent == crate::detect::Agent::Antigravity)
                .then(|| std::sync::Arc::clone(&sample_composer));
            let pre_enter_draft_check = crate::detect::manifest::submission_verification_supported(
                expected_agent,
            )
            .then(|| {
                (
                    std::sync::Arc::clone(&sample_composer),
                    std::sync::Arc::clone(&submit_watch),
                )
            });
            let guard = crate::pty::actor::SubmissionGuard {
                before_text: Some(std::sync::Arc::new(move || {
                    if !before_text_occupant()
                        || before_text_scope.as_ref().is_some_and(|check| !check())
                    {
                        return false;
                    }
                    if let Some(sample) = before_text_agy_sample.as_ref() {
                        let (frame, _) = sample();
                        if crate::detect::agy_screen::screen_has_proactive_feedback_survey(
                            &frame.screen,
                        ) || crate::detect::agy_screen::screen_has_active_write_in_dialog(
                            &frame.screen,
                        ) {
                            return false;
                        }
                    }
                    true
                })),
                on_first_byte_written: Some(attribution.first_byte_hook()),
                occupant_unchanged: std::sync::Arc::new(move || {
                    if !occupant_check() || pre_enter_scope.as_ref().is_some_and(|check| !check()) {
                        return false;
                    }
                    if let Some((sample_composer, watch)) = pre_enter_draft_check.as_ref() {
                        let (frame, content_seq) = sample_composer();
                        record_pre_enter_draft_observation(
                            expected_agent,
                            &frame,
                            content_seq,
                            composer_baseline,
                            watch,
                        );
                    }
                    true
                }),
                watch: Some(std::sync::Arc::clone(&submit_watch)),
            };
            let rx = runtime
                .queue_user_input_submission_guarded(
                    Bytes::from(text),
                    Bytes::from(enter),
                    submit_delay,
                    submit_deadline,
                    Some(guard),
                )
                .map_err(|err| encode_error(id.clone(), "agent_prompt_failed", err.to_string()))?;
            // Do NOT record composer authorship, submit watch, or turn origin
            // before byte 0 is written: if `before_text`, deadline, or shutdown
            // rejects the prompt with 0 bytes written, existing attribution
            // remains completely untouched.
            PromptCompletion::Ready {
                rx,
                attribution: Box::new(attribution),
            }
        };
        // The entry stays pending until the waiter reports whether Enter
        // reached the agent (`AppEvent::PromptLogSubmissionSettled`).
        let prompt_log_entry = if let Some(guest) = params.guest_prompt.as_ref() {
            Some(self.state.prompt_log.record_chat_prompt(
                crate::app::actions::current_unix_ms(),
                agent.pane_id.clone(),
                agent.terminal_id.clone(),
                agent.agent.clone(),
                agent.name.clone(),
                crate::api::schema::PromptLogAuthor::Guest,
                Some(crate::api::schema::PromptLogGuest {
                    id: guest.id.clone(),
                    name: guest.name.clone(),
                    via: guest.via,
                }),
                &guest.raw_text,
                agent_was_working,
            ))
        } else if origin == crate::terminal::TurnOrigin::Mine {
            Some(self.state.prompt_log.record_chat_prompt(
                crate::app::actions::current_unix_ms(),
                agent.pane_id.clone(),
                agent.terminal_id.clone(),
                agent.agent.clone(),
                agent.name.clone(),
                crate::api::schema::PromptLogAuthor::Owner,
                None,
                &params.text,
                agent_was_working,
            ))
        } else {
            None
        };
        Ok((id, agent, completion, outcome, prompt_log_entry))
    }

    pub(super) fn handle_agent_read(
        &mut self,
        id: String,
        params: crate::api::schema::AgentReadParams,
    ) -> String {
        let resolved = match self.resolve_agent_target(&params.target) {
            Ok(resolved) => resolved,
            Err(err) => return encode_error_body(id, self.agent_target_error_body(err)),
        };
        let (snapshot, workspace_id, hibernated, hibernated_since_unix_ms) =
            if let Some((pane, workspace_id)) =
                self.lookup_runtime(resolved.ws_idx, resolved.pane_id)
            {
                let snapshot = crate::app::api_helpers::read_terminal_snapshot(
                    pane,
                    params.source,
                    params.format,
                    params.lines,
                );
                (snapshot, workspace_id, false, None)
            } else if let Some(hibernation) = self
                .state
                .workspaces
                .get(resolved.ws_idx)
                .and_then(|workspace| workspace.terminal_id(resolved.pane_id))
                .and_then(|terminal_id| self.state.terminals.get(terminal_id))
                .and_then(|terminal| terminal.hibernation.as_ref())
            {
                let snapshot = crate::app::api_helpers::read_hibernated_snapshot(
                    hibernation,
                    params.source,
                    params.format,
                    params.lines,
                );
                (
                    snapshot,
                    self.public_workspace_id(resolved.ws_idx),
                    true,
                    Some(hibernation.since_unix_ms),
                )
            } else {
                return agent_not_found(id, &params.target);
            };

        encode_success(
            id,
            ResponseResult::PaneRead {
                read: PaneReadResult {
                    pane_id: self
                        .public_pane_id(resolved.ws_idx, resolved.pane_id)
                        .unwrap_or_else(|| params.target.clone()),
                    workspace_id,
                    tab_id: self
                        .public_tab_id(resolved.ws_idx, resolved.tab_idx)
                        .unwrap(),
                    source: params.source,
                    format: params.format,
                    text: snapshot.text,
                    revision: 0,
                    truncated: snapshot.truncated,
                    hibernated,
                    hibernated_since_unix_ms,
                },
            },
        )
    }

    pub(super) fn handle_agent_explain(&mut self, id: String, target: AgentTarget) -> String {
        let resolved = match self.resolve_agent_target(&target.target) {
            Ok(resolved) => resolved,
            Err(err) => return encode_error_body(id, self.agent_target_error_body(err)),
        };
        let Some(terminal_id) = self
            .state
            .workspaces
            .get(resolved.ws_idx)
            .and_then(|workspace| workspace.terminal_id(resolved.pane_id))
            .cloned()
        else {
            return agent_not_found(id, &target.target);
        };
        let Some(terminal) = self.state.terminals.get(&terminal_id) else {
            return agent_not_found(id, &target.target);
        };
        if let Some(hibernation) = terminal.hibernation.as_ref() {
            let since = crate::app::api_helpers::format_hibernated_since(hibernation.since_unix_ms);
            return encode_error(
                id,
                "agent_hibernated",
                format!(
                    "agent target {} is sleeping since {since} and wakes on input",
                    target.target
                ),
            );
        }
        let Some((pane, _workspace_id)) = self.lookup_runtime(resolved.ws_idx, resolved.pane_id)
        else {
            return agent_not_found(id, &target.target);
        };
        let Some(agent) = terminal.effective_known_agent().or(terminal.detected_agent) else {
            return encode_error(
                id,
                "agent_explain_unavailable",
                format!(
                    "agent target {} does not have a detected agent label",
                    target.target
                ),
            );
        };

        let screen = pane.detection_text();
        let osc_title = pane.agent_osc_title();
        let osc_progress = pane.agent_osc_progress();
        let explain = crate::detect::manifest::explain_with_input(
            agent,
            crate::detect::manifest::DetectionInput {
                screen: &screen,
                osc_title: &osc_title,
                osc_progress: &osc_progress,
            },
        );
        let mut value = crate::detect::manifest::explain_to_json_value(&explain);
        if terminal.full_lifecycle_hook_authority_active() {
            value["state"] = serde_json::Value::String(
                crate::detect::manifest::agent_state_label(terminal.state).to_string(),
            );
            value["matched_rule"] = serde_json::Value::Null;
            value["visible_idle"] = serde_json::Value::Bool(false);
            value["visible_blocker"] = serde_json::Value::Bool(false);
            value["visible_working"] = serde_json::Value::Bool(false);
            value["screen_detection_skipped"] = serde_json::Value::Bool(true);
            value["screen_detection_skip_reason"] =
                serde_json::Value::String("full_lifecycle_hook_authority".to_string());
            value["skip_state_update"] = serde_json::Value::Bool(false);
            value["skipped_update_reason"] = serde_json::Value::Null;
            value["fallback_reason"] = serde_json::Value::Null;
            value["evaluated_rules"] = serde_json::json!([]);
        }

        encode_success(id, ResponseResult::AgentExplain { explain: value })
    }

    /// `fence.explain`: the pane's fence identity, whether its process runs fenced,
    /// what the current config would give it, and the rule for one path.
    pub(super) fn handle_fence_explain(
        &mut self,
        id: String,
        params: crate::api::schema::FenceExplainParams,
    ) -> String {
        let resolved = match self.resolve_terminal_target(&params.target) {
            Ok(resolved) => resolved,
            Err(err) => return encode_error_body(id, self.agent_target_error_body(err)),
        };
        let Some(terminal) = self.state.terminals.get(resolved.terminal_id.as_str()) else {
            return agent_not_found(id, &params.target);
        };
        let pid = self
            .terminal_runtimes
            .get(&terminal.id)
            .and_then(|runtime| runtime.child_pid());
        let explain =
            match crate::fence::explain(&terminal.fence_identity, pid, params.path.as_deref()) {
                Ok(explain) => explain,
                Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => {
                    return encode_error(id, "invalid_fence_path", err.to_string())
                }
                Err(err) => return encode_error(id, "fence_explain_failed", err.to_string()),
            };
        let Some(pane_id) = self.public_pane_id(resolved.ws_idx, resolved.pane_id) else {
            return agent_not_found(id, &params.target);
        };
        let explain = crate::api::schema::FenceExplanation {
            pane_id,
            agent: explain.agent,
            running_fenced: explain.running_fenced,
            config_fences: explain.config_fences,
            deny_count: explain.deny_count,
            missing: explain.missing,
            path: explain
                .path
                .map(|path| crate::api::schema::FencePathExplanation {
                    path: path.path,
                    resolved: path.resolved.display().to_string(),
                    access: match path.access {
                        crate::fence::Access::Writable => crate::api::schema::FenceAccess::Writable,
                        crate::fence::Access::ReadOnly => crate::api::schema::FenceAccess::ReadOnly,
                        crate::fence::Access::Masked => crate::api::schema::FenceAccess::Masked,
                    },
                    rule: path.rule,
                    pinned: path.pinned,
                    enforced_read_only: path.enforced_read_only,
                }),
        };
        encode_success(id, ResponseResult::FenceExplain { explain })
    }

    pub(super) fn handle_agent_send_keys(
        &mut self,
        id: String,
        params: AgentSendKeysParams,
    ) -> String {
        let resolved = match self.resolve_agent_target(&params.target) {
            Ok(resolved) => resolved,
            Err(err) => return encode_error_body(id, self.agent_target_error_body(err)),
        };
        let Some(terminal_id) = self
            .state
            .workspaces
            .get(resolved.ws_idx)
            .and_then(|workspace| workspace.terminal_id(resolved.pane_id))
            .cloned()
        else {
            return agent_not_found(id, &params.target);
        };
        let Some(expected_agent) = self
            .state
            .terminals
            .get(&terminal_id)
            .and_then(|terminal| terminal.effective_known_agent())
        else {
            return agent_not_ready(id, &params.target);
        };
        let Some(runtime) = self.lookup_runtime_sender(resolved.ws_idx, resolved.pane_id) else {
            return agent_not_found(id, &params.target);
        };
        if !super::super::agents::runtime_hosts_agent(runtime, expected_agent) {
            return agent_not_ready(id, &params.target);
        }
        let encoded = match super::super::api_helpers::encode_api_keys(runtime, &params.keys) {
            Ok(encoded) => encoded,
            Err(key) => {
                return encode_error(id, "invalid_key", format!("unsupported key {key}"));
            }
        };
        let bytes: Vec<u8> = encoded.into_iter().flatten().collect();
        let composer_baseline = runtime.detection_content_seq();
        let runtime_epoch = runtime.epoch();
        let wrote_input = !bytes.is_empty();
        let (pending_attribution, hook) = if wrote_input {
            let (pending, hook) = crate::app::creation::PendingByteZeroAttribution::new(
                std::sync::Arc::clone(&self.byte_zero_attribution_queue),
                self.event_tx.clone(),
                crate::app::creation::OrdinaryInputAttribution {
                    terminal_id: terminal_id.clone(),
                    runtime_epoch,
                    composer_write: Some((
                        crate::terminal::ComposerInputSource::Api,
                        composer_baseline,
                        false,
                        false,
                    )),
                    origins: crate::app::creation::TurnOriginSummary::from_origin(Some(
                        crate::app::creation::input_origin(params.input_source),
                    )),
                },
            );
            (Some(pending), Some(hook))
        } else {
            (None, None)
        };
        if let Err(err) = runtime.try_send_bytes_with_hook(Bytes::from(bytes), hook) {
            return encode_error(id, "agent_send_keys_failed", err.to_string());
        }
        if let Some(pending) = pending_attribution {
            pending.finish(self);
        }
        if super::super::api_helpers::api_keys_abort_turn(&params.keys) {
            if let Some(terminal) = self.state.terminals.get_mut(&terminal_id) {
                terminal.mark_turn_aborted();
            }
        }

        encode_success(id, ResponseResult::Ok {})
    }
}

type ComposerFrameSampler =
    std::sync::Arc<dyn Fn() -> (crate::pane::TerminalComposerFrame, u64) + Send + Sync>;

fn record_pre_enter_draft_observation(
    expected_agent: crate::detect::Agent,
    frame: &crate::pane::TerminalComposerFrame,
    content_seq: u64,
    baseline_content_seq: u64,
    watch: &crate::terminal::PromptSubmitWatch,
) {
    let write = crate::terminal::ComposerWrite {
        attempt_id: String::new(),
        source: crate::terminal::ComposerInputSource::AgentPrompt,
        baseline_content_seq,
    };
    let assessment = crate::terminal::assess_composer(
        Some(&write),
        crate::detect::manifest::composer_visual_observation(
            expected_agent,
            &frame.screen,
            frame.cursor,
            frame.frame_stable,
            content_seq,
        ),
    );
    if assessment.state == crate::terminal::ComposerAssessmentState::DraftPresent {
        watch
            .draft_observed
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

struct AgySurveyDismissPermit {
    state: std::sync::Arc<std::sync::Mutex<crate::terminal::AgySurveyDismissState>>,
    delivered: std::sync::atomic::AtomicBool,
    settled: std::sync::atomic::AtomicBool,
}

impl AgySurveyDismissPermit {
    fn try_acquire(
        state: std::sync::Arc<std::sync::Mutex<crate::terminal::AgySurveyDismissState>>,
        now: std::time::Instant,
    ) -> Option<Self> {
        let mut guard = state.lock().unwrap_or_else(|p| p.into_inner());
        let recently_delivered = guard
            .last_delivered_at
            .is_some_and(|last| now.duration_since(last) < AGY_SURVEY_DISMISS_COOLDOWN);
        if guard.in_flight || recently_delivered {
            return None;
        }
        guard.in_flight = true;
        drop(guard);
        Some(Self {
            state,
            delivered: std::sync::atomic::AtomicBool::new(false),
            settled: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn mark_delivered(&self) {
        self.delivered
            .store(true, std::sync::atomic::Ordering::Release);
    }

    fn settle(&self, delivered: bool) {
        if !self.settled.swap(true, std::sync::atomic::Ordering::AcqRel) {
            let delivered = delivered || self.delivered.load(std::sync::atomic::Ordering::Acquire);
            let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
            guard.in_flight = false;
            if delivered {
                guard.last_delivered_at = Some(std::time::Instant::now());
            }
        }
    }
}

impl Drop for AgySurveyDismissPermit {
    fn drop(&mut self) {
        self.settle(false);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AgyPostSurveyScreenState {
    SurveyStillVisible,
    Blocked,
    WriteInEditor,
    InputPending(crate::detect::InputPromptKind),
    ComposerReady,
    NotReady,
}

fn classify_agy_post_survey_screen(
    frame: &crate::pane::TerminalComposerFrame,
    content_seq: u64,
) -> AgyPostSurveyScreenState {
    if crate::detect::agy_screen::screen_has_proactive_feedback_survey(&frame.screen) {
        return AgyPostSurveyScreenState::SurveyStillVisible;
    }
    if !frame.frame_stable {
        return AgyPostSurveyScreenState::NotReady;
    }
    let detection =
        crate::detect::manifest::detect(crate::detect::Agent::Antigravity, &frame.screen);
    if detection.state == crate::detect::AgentState::Blocked {
        return AgyPostSurveyScreenState::Blocked;
    }
    if crate::detect::agy_screen::screen_has_active_write_in_dialog(&frame.screen) {
        return AgyPostSurveyScreenState::WriteInEditor;
    }
    if let Some(prompt) = crate::detect::manifest::detect_input_with_osc(
        crate::detect::Agent::Antigravity,
        crate::detect::manifest::DetectionInput {
            screen: &frame.screen,
            osc_title: "",
            osc_progress: "",
        },
    ) {
        return AgyPostSurveyScreenState::InputPending(prompt.kind);
    }
    if crate::detect::agy_screen::screen_has_active_completion_picker(&frame.screen) {
        return AgyPostSurveyScreenState::NotReady;
    }
    let obs = crate::detect::manifest::composer_visual_observation(
        crate::detect::Agent::Antigravity,
        &frame.screen,
        frame.cursor,
        frame.frame_stable,
        content_seq,
    );
    if obs.frame_stable
        && obs.cursor != crate::terminal::ComposerCursorObservation::Conflict
        && matches!(
            obs.region,
            crate::terminal::ComposerRegionObservation::Empty
                | crate::terminal::ComposerRegionObservation::Text
        )
    {
        AgyPostSurveyScreenState::ComposerReady
    } else {
        AgyPostSurveyScreenState::NotReady
    }
}

struct PromptAttributionState {
    terminal_id: String,
    runtime_epoch: u64,
    expected_agent: crate::detect::Agent,
    attempt_id: String,
    baseline_content_seq: std::sync::Arc<std::sync::atomic::AtomicU64>,
    origin: crate::terminal::TurnOrigin,
    submit_watch: std::sync::Arc<crate::terminal::PromptSubmitWatch>,
    displaced_submit_unknown: bool,
    sample_composer: ComposerFrameSampler,
    input: crate::pane::DirectInputHandle,
    attribution_queue: std::sync::Arc<crate::app::creation::ByteZeroAttributionQueue>,
    event_tx: crate::events::AppEventSender,
}

impl PromptAttributionState {
    #[allow(clippy::too_many_arguments)]
    fn new(
        terminal_id: String,
        runtime_epoch: u64,
        expected_agent: crate::detect::Agent,
        attempt_id: String,
        baseline_content_seq: std::sync::Arc<std::sync::atomic::AtomicU64>,
        origin: crate::terminal::TurnOrigin,
        submit_watch: std::sync::Arc<crate::terminal::PromptSubmitWatch>,
        displaced_submit_unknown: bool,
        sample_composer: ComposerFrameSampler,
        input: crate::pane::DirectInputHandle,
        attribution_queue: std::sync::Arc<crate::app::creation::ByteZeroAttributionQueue>,
        event_tx: crate::events::AppEventSender,
    ) -> Self {
        Self {
            terminal_id,
            runtime_epoch,
            expected_agent,
            attempt_id,
            baseline_content_seq,
            origin,
            submit_watch,
            displaced_submit_unknown,
            sample_composer,
            input,
            attribution_queue,
            event_tx,
        }
    }

    /// Lightweight byte-0 hook run synchronously inside the serialized PTY
    /// writer: durably retains the stamped completion in `attribution_queue`
    /// with causal `order_seq` BEFORE any subsequent lifecycle observation can
    /// be stamped, and wakes `event_tx` without ever dropping on channel pressure.
    fn first_byte_hook(&self) -> Box<dyn FnOnce(u64, u64) + Send> {
        let terminal_id = crate::terminal::TerminalId::from_persisted(self.terminal_id.clone());
        let runtime_epoch = self.runtime_epoch;
        let attempt_id = self.attempt_id.clone();
        let baseline_content_seq = std::sync::Arc::clone(&self.baseline_content_seq);
        let origin = self.origin;
        let submit_watch = std::sync::Arc::clone(&self.submit_watch);
        let attribution_queue = std::sync::Arc::clone(&self.attribution_queue);
        let event_tx = self.event_tx.clone();
        Box::new(move |write_seq, order_seq| {
            let baseline = baseline_content_seq.load(std::sync::atomic::Ordering::SeqCst);
            attribution_queue.push_with_seq(
                order_seq,
                write_seq,
                crate::app::creation::ByteZeroAttributionPayload::Prompt {
                    terminal_id,
                    runtime_epoch,
                    attempt_id,
                    baseline_content_seq: baseline,
                    origin,
                    submit_watch,
                },
                &event_tx,
            );
        })
    }

    /// Project the response's `ComposerInfo` once on the completion waiter
    /// thread from the acknowledged attempt and its watch.
    ///
    /// Bound strictly to `ack_write_seq`: if any newer user/API write occurred
    /// on this runtime before or during frame sampling, withhold attempt-scoped
    /// `DraftPresent` / `draft_observed` evidence so this attempt can never
    /// claim the next writer's draft.
    fn fresh_composer(&self, ack_write_seq: Option<u64>) -> crate::api::schema::ComposerInfo {
        let superseded = || ack_write_seq.is_none_or(|seq| self.input.latest_write_seq() != seq);
        let submit_abandoned = || {
            self.displaced_submit_unknown
                || self
                    .submit_watch
                    .abandoned
                    .load(std::sync::atomic::Ordering::SeqCst)
        };
        if superseded() {
            return crate::api::schema::ComposerInfo {
                submit_abandoned: submit_abandoned(),
                ..crate::api::schema::ComposerInfo::default()
            };
        }
        let baseline = self
            .baseline_content_seq
            .load(std::sync::atomic::Ordering::SeqCst);
        let (frame, content_seq) = (self.sample_composer)();
        if superseded() {
            return crate::api::schema::ComposerInfo {
                submit_abandoned: submit_abandoned(),
                ..crate::api::schema::ComposerInfo::default()
            };
        }
        let write = crate::terminal::ComposerWrite {
            attempt_id: self.attempt_id.clone(),
            source: crate::terminal::ComposerInputSource::AgentPrompt,
            baseline_content_seq: baseline,
        };
        crate::app::creation::composer_info_for_committed_prompt(
            self.expected_agent,
            &frame,
            content_seq,
            &write,
            &self.submit_watch,
            self.displaced_submit_unknown,
        )
    }
}

enum PromptCompletion {
    Ready {
        rx: std::sync::mpsc::Receiver<crate::pty::SubmissionAck>,
        attribution: Box<PromptAttributionState>,
    },
    DismissAgySurveyThenSubmit(Box<DeferredAgySurveySubmit>),
}

enum PromptWaitResult {
    Completion {
        result: Result<crate::pty::SubmissionAck, std::sync::mpsc::RecvError>,
        attribution: Box<PromptAttributionState>,
    },
    Error {
        code: &'static str,
        message: String,
    },
}

/// Active folder scope carried from `Method::GuestFolderScoped` into a
/// deferred prompt worker so live folder membership is re-validated before
/// queuing the prompt text (e.g. after dismissing Antigravity's survey).
#[cfg(unix)]
#[derive(Debug, Clone)]
pub(crate) struct ActiveGuestFolderScope {
    pub(crate) folder_id: String,
    pub(crate) folder_incarnation: String,
}

/// The deferred folder-scope decision for a pinned terminal: it must be
/// present, not mid-transfer, and named, and `listed(name, renaming_from)`
/// (which reads the folder index) must accept its live name or the name it
/// is being renamed from. The terminal facts are copied before the index is
/// read; if they changed meanwhile (a cleared or new name, removal, a
/// transfer) the decision would pair a stale name with a fresh index, so it
/// is discarded and taken again from the new facts. A rename in progress
/// settles within a few rounds; facts still moving after that deny.
#[cfg(unix)]
fn live_terminal_listed_in_folder(
    live_state: &std::sync::Mutex<crate::terminal::state::LiveTerminalFolderState>,
    mut listed: impl FnMut(&str, Option<&str>) -> bool,
) -> bool {
    const ROUNDS: usize = 3;
    let eligibility = || {
        let guard = live_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.removed || guard.transfer_active {
            return None;
        }
        guard
            .agent_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(|name| (name.to_string(), guard.renaming_from.clone()))
    };
    let Some(mut facts) = eligibility() else {
        return false;
    };
    for _ in 0..ROUNDS {
        let allowed = listed(&facts.0, facts.1.as_deref());
        match eligibility() {
            Some(current) if current == facts => return allowed,
            Some(current) => facts = current,
            None => return false,
        }
    }
    false
}

/// A guest's authority over one deferred prompt write: its folder scope, if
/// any, and its revocation, evaluated together at every write boundary. The
/// first refusal is recorded so the reply names the writer's actual reason
/// instead of a later re-evaluation.
#[derive(Clone)]
struct GuestWriteAuthority {
    folder_scope: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
    revoked: Option<crate::api::schema::GuestRevocationCheck>,
    refusal: std::sync::Arc<std::sync::OnceLock<&'static str>>,
}

impl GuestWriteAuthority {
    /// `None` when the prompt carries no guest authority to enforce.
    fn new(
        folder_scope: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
        revoked: Option<crate::api::schema::GuestRevocationCheck>,
    ) -> Option<Self> {
        (folder_scope.is_some() || revoked.is_some()).then(|| Self {
            folder_scope,
            revoked,
            refusal: std::sync::Arc::default(),
        })
    }

    fn allows(&self) -> bool {
        let refusal = if self.revoked.as_ref().is_some_and(|check| check.revoked()) {
            "guest_revoked"
        } else if self.folder_scope.as_ref().is_some_and(|check| !check()) {
            "guest_forbidden"
        } else {
            return true;
        };
        let _ = self.refusal.set(refusal);
        false
    }

    /// The write guard handed to the submission and the PTY writer.
    fn check(&self) -> std::sync::Arc<dyn Fn() -> bool + Send + Sync> {
        let authority = self.clone();
        std::sync::Arc::new(move || authority.allows())
    }

    /// The error code of the first refusal, if this authority refused.
    fn refusal(&self) -> Option<&'static str> {
        self.refusal.get().copied()
    }
}

/// The reply to a deferred prompt. A write withheld or aborted because the
/// guest's authority refused it reports that refusal; any other outcome is the
/// submission's own.
fn deferred_prompt_response(
    id: String,
    agent: crate::api::schema::AgentInfo,
    wait_result: PromptWaitResult,
    guest_authority: Option<&GuestWriteAuthority>,
) -> String {
    let refused_by_guest_authority = match &wait_result {
        PromptWaitResult::Completion {
            result: Ok(ack), ..
        } => {
            !ack.text_written
                && ack
                    .result
                    .as_ref()
                    .is_err_and(|err| err.kind() == crate::pty::actor::SUBMISSION_TEXT_UNWRITTEN)
        }
        PromptWaitResult::Completion { result: Err(_), .. } => false,
        PromptWaitResult::Error { code, .. } => *code == "guest_forbidden",
    };
    if refused_by_guest_authority {
        if let Some(code) = guest_authority.and_then(GuestWriteAuthority::refusal) {
            let message = match code {
                "guest_revoked" => "guest access was revoked",
                _ => "guests may not call this method",
            };
            return encode_error(id, code, message);
        }
    }
    match wait_result {
        PromptWaitResult::Completion { result, .. } => {
            encode_prompt_completion_response(id, agent, result)
        }
        PromptWaitResult::Error { code, message } => encode_error(id, code, message),
    }
}

struct DeferredAgySurveySubmit {
    dismiss: Option<(Bytes, AgySurveyDismissPermit)>,
    input: crate::pane::DirectInputHandle,
    sample_composer: ComposerFrameSampler,
    occupant_check: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
    folder_scope_check: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
    pre_enter_baseline: std::sync::Arc<std::sync::atomic::AtomicU64>,
    submit_watch: std::sync::Arc<crate::terminal::PromptSubmitWatch>,
    attribution: PromptAttributionState,
    text: Bytes,
    enter: Bytes,
    submit_delay: Duration,
    submit_deadline: Option<std::time::Instant>,
    guard: crate::pty::actor::SubmissionGuard,
    target: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SurveyDeadlineKind {
    Caller,
    InternalCap,
}

fn select_agy_survey_deadline(
    submit_deadline: Option<std::time::Instant>,
    dismiss_deadline: std::time::Instant,
) -> (std::time::Instant, SurveyDeadlineKind) {
    match submit_deadline {
        Some(overall) if overall <= dismiss_deadline => (overall, SurveyDeadlineKind::Caller),
        _ => (dismiss_deadline, SurveyDeadlineKind::InternalCap),
    }
}

fn agy_survey_timeout_error(kind: SurveyDeadlineKind, internal_message: &str) -> PromptWaitResult {
    match kind {
        SurveyDeadlineKind::Caller => PromptWaitResult::Error {
            code: "timeout",
            message: crate::pty::actor::input_submission_timed_out().to_string(),
        },
        SurveyDeadlineKind::InternalCap => PromptWaitResult::Error {
            code: "agent_prompt_failed",
            message: internal_message.to_string(),
        },
    }
}

fn wait_for_agy_survey_clear_and_submit(deferred: DeferredAgySurveySubmit) -> PromptWaitResult {
    let DeferredAgySurveySubmit {
        dismiss,
        input,
        sample_composer,
        occupant_check,
        folder_scope_check,
        pre_enter_baseline,
        submit_watch,
        attribution,
        text,
        enter,
        submit_delay,
        submit_deadline,
        guard,
        target,
    } = deferred;
    let folder_scope_lost = || folder_scope_check.as_ref().is_some_and(|check| !check());
    let dismiss_deadline = std::time::Instant::now() + AGY_SURVEY_DISMISS_TIMEOUT;
    let (deadline, limiting_deadline) =
        select_agy_survey_deadline(submit_deadline, dismiss_deadline);

    if folder_scope_lost() {
        if let Some((_, permit)) = dismiss {
            permit.settle(false);
        }
        submit_watch
            .abandoned
            .store(true, std::sync::atomic::Ordering::SeqCst);
        return PromptWaitResult::Error {
            code: "guest_forbidden",
            message: "guests may not call this method".to_string(),
        };
    }

    if submit_deadline.is_some_and(|caller| std::time::Instant::now() >= caller) {
        if let Some((_, permit)) = dismiss {
            permit.settle(false);
        }
        submit_watch
            .abandoned
            .store(true, std::sync::atomic::Ordering::SeqCst);
        return PromptWaitResult::Error {
            code: "timeout",
            message: crate::pty::actor::input_submission_timed_out().to_string(),
        };
    }

    if let Some((skip_key, permit)) = dismiss {
        // Bind permit ownership to the queued dismissal submission itself so a
        // caller wait timeout never releases deduplication while a blocking PTY
        // writer may still be writing `0`. Only settlement (ack, actor exit, or
        // guard drop when the blocked writer finishes) releases `in_flight` and
        // starts cooldown iff byte 0 actually wrote.
        let permit = std::sync::Arc::new(permit);
        let weak_permit = std::sync::Arc::downgrade(&permit);
        let before_text_permit = std::sync::Arc::clone(&permit);
        let first_byte_permit = std::sync::Arc::clone(&permit);
        let occupant_permit = std::sync::Arc::clone(&permit);
        let dismiss_occupant = std::sync::Arc::clone(&occupant_check);
        let dismiss_scope = folder_scope_check.clone();
        let dismiss_sample = std::sync::Arc::clone(&sample_composer);
        let dismiss_enter_occupant = std::sync::Arc::clone(&occupant_check);
        let dismiss_enter_scope = folder_scope_check.clone();
        let dismiss_guard = crate::pty::actor::SubmissionGuard {
            before_text: Some(std::sync::Arc::new(move || {
                let _hold_permit = &before_text_permit;
                dismiss_occupant()
                    && dismiss_scope.as_ref().is_none_or(|check| check())
                    && crate::detect::agy_screen::screen_has_proactive_feedback_survey(
                        &dismiss_sample().0.screen,
                    )
            })),
            on_first_byte_written: Some(Box::new(move |_write_seq, _order_seq| {
                first_byte_permit.mark_delivered();
            })),
            occupant_unchanged: std::sync::Arc::new(move || {
                let _hold_permit = &occupant_permit;
                dismiss_enter_occupant() && dismiss_enter_scope.as_ref().is_none_or(|check| check())
            }),
            watch: None,
        };
        drop(permit);
        let dismiss_rx = match input.queue_user_input_submission_guarded(
            skip_key,
            Bytes::new(),
            Duration::ZERO,
            Some(deadline),
            Some(dismiss_guard),
        ) {
            Ok(rx) => rx,
            Err(err) => {
                if let Some(permit) = weak_permit.upgrade() {
                    permit.settle(false);
                }
                submit_watch
                    .abandoned
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                return PromptWaitResult::Error {
                    code: "agent_prompt_failed",
                    message: err.to_string(),
                };
            }
        };
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        match dismiss_rx.recv_timeout(remaining) {
            Ok(ack) if ack.result.is_ok() => {
                // Start the 1.5s dedup cooldown ONLY after acknowledged PTY delivery.
                if let Some(permit) = weak_permit.upgrade() {
                    permit.settle(ack.text_written);
                }
            }
            Ok(ack)
                if !ack.text_written
                    && ack.result.as_ref().is_err_and(|err| {
                        err.kind() == crate::pty::actor::SUBMISSION_TEXT_UNWRITTEN
                    }) =>
            {
                // Survey closed or occupant changed before byte 0 of `0`; zero bytes
                // were written, so do not start cooldown and verify live screen state.
                if let Some(permit) = weak_permit.upgrade() {
                    permit.settle(false);
                }
            }
            Ok(ack)
                if !ack.text_written
                    && ack
                        .result
                        .as_ref()
                        .is_err_and(|err| err.kind() == std::io::ErrorKind::TimedOut) =>
            {
                if let Some(permit) = weak_permit.upgrade() {
                    permit.settle(false);
                }
                submit_watch
                    .abandoned
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                return agy_survey_timeout_error(
                    limiting_deadline,
                    "timed out sending 0 to dismiss agy's proactive feedback survey; prompt was not sent",
                );
            }
            Ok(ack) => {
                if let Some(permit) = weak_permit.upgrade() {
                    permit.settle(ack.text_written);
                }
                submit_watch
                    .abandoned
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                return PromptWaitResult::Error {
                    code: "agent_prompt_failed",
                    message: ack.result.unwrap_err().to_string(),
                };
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                // Keep the permit held by the in-flight writer/guard until the
                // write actually settles so a retry cannot issue a second `0`.
                submit_watch
                    .abandoned
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                return agy_survey_timeout_error(
                    limiting_deadline,
                    "timed out sending 0 to dismiss agy's proactive feedback survey; prompt was not sent",
                );
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                if let Some(permit) = weak_permit.upgrade() {
                    permit.settle(false);
                }
                submit_watch
                    .abandoned
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                return PromptWaitResult::Error {
                    code: "agent_prompt_failed",
                    message: "pty actor closed".to_string(),
                };
            }
        }
    }

    loop {
        if folder_scope_lost() {
            submit_watch
                .abandoned
                .store(true, std::sync::atomic::Ordering::SeqCst);
            return PromptWaitResult::Error {
                code: "guest_forbidden",
                message: "guests may not call this method".to_string(),
            };
        }
        if !input.is_alive() || !occupant_check() {
            submit_watch
                .abandoned
                .store(true, std::sync::atomic::Ordering::SeqCst);
            return PromptWaitResult::Error {
                code: "agent_not_ready",
                message: format!(
                    "agent {target} changed while dismissing agy's proactive feedback survey; prompt was not sent"
                ),
            };
        }

        let (frame, content_seq) = sample_composer();
        let state = classify_agy_post_survey_screen(&frame, content_seq);
        match state {
            AgyPostSurveyScreenState::Blocked => {
                submit_watch
                    .abandoned
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                return PromptWaitResult::Error {
                    code: "agent_blocked",
                    message: format!(
                        "dismissed agy's proactive feedback survey on {target}, which revealed a blocked dialog; prompt was not sent"
                    ),
                };
            }
            AgyPostSurveyScreenState::WriteInEditor => {
                submit_watch
                    .abandoned
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                return PromptWaitResult::Error {
                    code: "agent_blocked",
                    message: format!(
                        "dismissed agy's proactive feedback survey on {target}, which revealed a write-in answer editor; prompt was not sent"
                    ),
                };
            }
            AgyPostSurveyScreenState::InputPending(input_kind) => {
                submit_watch
                    .abandoned
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                return PromptWaitResult::Error {
                    code: "agent_input_pending",
                    message: format!(
                        "dismissed agy's proactive feedback survey on {target}, which revealed pending input{}; prompt was not sent",
                        input_kind_suffix(Some(input_kind))
                    ),
                };
            }
            AgyPostSurveyScreenState::ComposerReady => {
                if folder_scope_lost() {
                    submit_watch
                        .abandoned
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    return PromptWaitResult::Error {
                        code: "guest_forbidden",
                        message: "guests may not call this method".to_string(),
                    };
                }
                let baseline = content_seq.max(input.detection_content_seq());
                pre_enter_baseline.store(baseline, std::sync::atomic::Ordering::SeqCst);
                return match input.queue_user_input_submission_guarded(
                    text,
                    enter,
                    submit_delay,
                    submit_deadline,
                    Some(guard),
                ) {
                    Ok(rx) => PromptWaitResult::Completion {
                        result: rx.recv(),
                        attribution: Box::new(attribution),
                    },
                    Err(err) => {
                        submit_watch
                            .abandoned
                            .store(true, std::sync::atomic::Ordering::SeqCst);
                        PromptWaitResult::Error {
                            code: "agent_prompt_failed",
                            message: err.to_string(),
                        }
                    }
                };
            }
            AgyPostSurveyScreenState::SurveyStillVisible | AgyPostSurveyScreenState::NotReady => {
                let now = std::time::Instant::now();
                let remaining = deadline.saturating_duration_since(now);
                if remaining.is_zero() {
                    submit_watch
                        .abandoned
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    let message = if state == AgyPostSurveyScreenState::SurveyStillVisible {
                        "agy's proactive feedback survey did not clear after sending 0 to skip it; prompt was not sent"
                    } else {
                        "agy's composer did not reappear after dismissing its proactive feedback survey; prompt was not sent"
                    };
                    return agy_survey_timeout_error(limiting_deadline, message);
                }
                std::thread::sleep(remaining.min(AGY_SURVEY_DISMISS_POLL_INTERVAL));
            }
        }
    }
}

/// An accepted `agent.prompt` handed to its completion waiter: the request
/// id, the agent as reported, the submission's completion, and the handle
/// that resolves a non-owner prompt's record.
type PromptSubmission = (
    String,
    crate::api::schema::AgentInfo,
    PromptCompletion,
    Option<crate::agent_transcript::PromptOutcome>,
    // The pending prompt log entry this submission settles.
    Option<String>,
);

pub(super) struct ValidatedAgentPrompt<'a> {
    id: String,
    pub(super) ws_idx: usize,
    pub(super) pane_id: crate::layout::PaneId,
    pub(super) expected_agent: crate::detect::Agent,
    pub(super) sanitized_text: crate::app::api_helpers::SanitizedPromptText<'a>,
    pub(super) agent: crate::api::schema::AgentInfo,
}

fn agent_not_ready(id: String, target: &str) -> String {
    encode_error(
        id,
        "agent_not_ready",
        format!("agent {target} is not an active named agent"),
    )
}

fn agent_not_found(id: String, target: &str) -> String {
    encode_error(
        id,
        "agent_not_found",
        format!("agent target {target} not found"),
    )
}

/// Current wall-clock time as an RFC3339 string, for stamping an archive's `at`.
/// Uses the same `now`-source family the rest of the daemon uses (system clock);
/// formatting an always-valid `now_utc()` cannot fail in practice, so an empty
/// string on the impossible error path is a safe, non-panicking fallback.
fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// Whether a claude account's config-home currently holds usable credentials. A logged-out profile
/// (e.g. after a `/logout`, which deletes `.credentials.json`) has no credential file; swapping a seat
/// onto it would strand it at a login screen, so restart fails closed on this (workflow-note row 86147).
/// A present file is treated as authenticated here — a deeper `claude auth status` probe (to also catch
/// present-but-expired credentials) is left as a follow-up so the request handler stays subprocess-free.
pub(crate) fn claude_account_has_credentials(config_dir: &str) -> bool {
    let creds = std::path::Path::new(config_dir).join(".credentials.json");
    std::fs::metadata(&creds)
        .map(|meta| meta.len() > 0)
        .unwrap_or(false)
}

/// Where Claude Code actually keeps `.claude.json` for a given config-home.
///
/// TWO LAYOUTS, AND READING THE WRONG ONE REFUSES A SWAP THAT WOULD HAVE WORKED.
/// A config-home reached via `CLAUDE_CONFIG_DIR` keeps the file INSIDE it. The DEFAULT
/// home does not: Claude Code keeps its main config as a SIBLING, at `~/.claude.json`.
/// That is the same quirk `AccountConfig::launch_env` already handles for issue #94 —
/// which is why a default-home account injects no override at all.
///
/// Measured when this was fixed (issue #127): `/root/.claude.json` held 289 projects and
/// trusted the seat's directory, while `/root/.claude/.claude.json` held a stale 102 and
/// did not. The gate read the stale one and refused the swap. A non-default home
/// (`/root/.claude-9`) had the file inside and NO sibling, so both cases are real and the
/// choice cannot be "whichever exists".
///
/// Note `.credentials.json` is NOT like this — it lives inside every config-home,
/// including the default one, so `claude_account_has_credentials` is correct as written.
pub(crate) fn claude_config_file(config_dir: &str) -> std::path::PathBuf {
    if crate::config::is_default_config_dir("claude", config_dir) {
        if let Some(home) = std::env::var_os("HOME") {
            return std::path::Path::new(&home).join(".claude.json");
        }
    }
    std::path::Path::new(config_dir).join(".claude.json")
}

/// Why a target account cannot host a resumed agent yet. Each variant names the stage that
/// failed, so a caller can say what to fix instead of reporting a bare failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ClaudeLaunchBlocker {
    /// No credentials in the target config-home.
    LoggedOut,
    /// Credentials are present but the profile has never completed first-run setup, so
    /// `claude` opens its theme/onboarding picker instead of resuming.
    OnboardingIncomplete,
    /// The profile has not accepted the trust prompt for this working directory, so
    /// `claude` opens the trust dialog instead of resuming.
    DirectoryNotTrusted { cwd: String },
}

impl ClaudeLaunchBlocker {
    pub(super) fn code(&self) -> &'static str {
        match self {
            Self::LoggedOut => "account_not_authenticated",
            Self::OnboardingIncomplete => "account_onboarding_incomplete",
            Self::DirectoryNotTrusted { .. } => "account_directory_not_trusted",
        }
    }

    pub(super) fn message(&self, account_id: &str) -> String {
        match self {
            Self::LoggedOut => format!(
                "target account {account_id} is logged out (no credentials found); the agent was left on its current account"
            ),
            Self::OnboardingIncomplete => format!(
                "target account {account_id} has credentials but has not completed first-run setup, so it would open the theme/onboarding picker instead of resuming; the agent was left on its current account"
            ),
            Self::DirectoryNotTrusted { cwd } => format!(
                "target account {account_id} has not trusted {cwd}, so it would open the trust prompt instead of resuming; the agent was left on its current account"
            ),
        }
    }
}

/// Whether a claude account is READY TO HOST a resumed agent in `cwd`, or the first reason
/// it is not.
///
/// Credentials alone were the old gate, and they are not sufficient: the Aug 27 bulk-switch
/// incident moved eleven panes onto an account whose credentials were valid the whole time.
/// The profile had never completed first-run setup and trusted none of the working
/// directories, so every replacement `claude` opened its theme picker or trust prompt
/// instead of resuming — eleven live agents destroyed to reach a modal that looks, to the
/// daemon, like an idle agent.
///
/// These are cheap file reads on purpose. The request handler must not block on a
/// subprocess, so this cannot be `claude auth status`; it catches the states that strand a
/// seat, not expired credentials (see the note on `claude_account_has_credentials`).
pub(super) fn claude_account_launch_blocker(
    config_dir: &str,
    cwd: Option<&str>,
) -> Option<ClaudeLaunchBlocker> {
    if !claude_account_has_credentials(config_dir) {
        return Some(ClaudeLaunchBlocker::LoggedOut);
    }
    let config =
        super::accounts::read_claude_config_summary(&claude_config_file(config_dir)).flatten();
    // No parsable config at all is the un-onboarded case: a fresh config-home has no
    // `.claude.json` until the harness writes one on first run.
    let Some(config) = config else {
        return Some(ClaudeLaunchBlocker::OnboardingIncomplete);
    };
    if !config.has_completed_onboarding {
        return Some(ClaudeLaunchBlocker::OnboardingIncomplete);
    }
    // Trust is per working directory, so it can only be judged against the cwd the agent
    // will actually resume in. With no cwd to check, do not invent a failure.
    if let Some(cwd) = cwd {
        if !config.trusted_projects.contains(cwd) {
            return Some(ClaudeLaunchBlocker::DirectoryNotTrusted {
                cwd: cwd.to_string(),
            });
        }
    }
    None
}

/// Resolve the on-disk config-home for an account id (or the harness default when `None`).
fn resolve_config_home(
    accounts: &[crate::config::AccountConfig],
    account_id: Option<&str>,
    kind: &str,
) -> Option<std::path::PathBuf> {
    match account_id {
        Some(id) => accounts
            .iter()
            .find(|account| account.id == id)
            .map(|account| std::path::PathBuf::from(&account.config_dir)),
        None => crate::config::default_config_dir(kind),
    }
}

/// Find `<config_home>/projects/<slug>/<id>.jsonl`, returning `(file, slug)`. Globs by session id so it
/// does not depend on reproducing claude's exact cwd→slug rule.
fn find_claude_session_file(
    config_home: &std::path::Path,
    id: &str,
) -> Option<(std::path::PathBuf, String)> {
    let projects = config_home.join("projects");
    let file_name = format!("{id}.jsonl");
    for entry in std::fs::read_dir(&projects).ok()?.flatten() {
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            let candidate = entry.path().join(&file_name);
            if candidate.is_file() {
                return Some((candidate, entry.file_name().to_string_lossy().into_owned()));
            }
        }
    }
    None
}

fn session_backup_suffix() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "bak".to_string())
}

/// Copy an agent's session transcript from its current account's config-home into the target's, so a
/// `--resume` under the target account can find it. `Ok` holds the copy that was made, or `None` when none
/// is needed (same config-home, or a Path-kind ref that is not config-home-relative). `Err(reason)` means FAIL-LOUD: the
/// caller must NOT tear the agent down — leave it on its current account.
fn migrate_session_for_account_swap(
    accounts: &[crate::config::AccountConfig],
    kind: &str,
    session_ref: &crate::agent_resume::AgentSessionRef,
    current_account: Option<&str>,
    target_account: Option<&str>,
) -> Result<Option<crate::app::runtime::SessionCopy>, String> {
    // Path-kind sessions (pi/omp) are absolute files, not config-home-relative — an account swap does not
    // relocate them; nothing to copy.
    if session_ref.kind == crate::agent_resume::AgentSessionRefKind::Path {
        return Ok(None);
    }
    // Id-kind: only claude's on-disk session layout is known. Leave other harnesses (codex/kimi/…) on
    // the pre-existing swap behaviour rather than block a swap that may already work for them — adding
    // their per-harness locators here is a follow-up (H3).
    if kind != "claude" {
        return Ok(None);
    }
    let current = resolve_config_home(accounts, current_account, kind)
        .ok_or_else(|| "couldn't resolve the current account's config-home".to_string())?;
    let target = resolve_config_home(accounts, target_account, kind)
        .ok_or_else(|| "couldn't resolve the target account's config-home".to_string())?;
    if current == target {
        return Ok(None);
    }

    let id = session_ref.value.as_str();
    let (source, slug) = find_claude_session_file(&current, id)
        .ok_or_else(|| format!("couldn't find session {id} under the current account"))?;
    let target_dir = target.join("projects").join(&slug);
    let target_file = target_dir.join(format!("{id}.jsonl"));

    // Stale-copy guard: the target may already hold an OLD copy from a prior stint. The current account's
    // file is authoritative (the agent is live on one account at a time → superset), so overwrite — but
    // refuse if the source is SMALLER (suspicious), and always back up the target's copy first.
    if target_file.exists() {
        let src_len = std::fs::metadata(&source).map(|m| m.len()).unwrap_or(0);
        let dst_len = std::fs::metadata(&target_file)
            .map(|m| m.len())
            .unwrap_or(0);
        if src_len < dst_len {
            return Err(format!(
                "the target account already holds a LARGER copy of this session ({dst_len} > {src_len} bytes); refusing to overwrite — resolve manually"
            ));
        }
        let backup = target_dir.join(format!("{id}.jsonl.bak-{}", session_backup_suffix()));
        std::fs::rename(&target_file, &backup)
            .map_err(|err| format!("couldn't back up the target's existing session copy: {err}"))?;
    }

    std::fs::create_dir_all(&target_dir)
        .map_err(|err| format!("couldn't create the target project dir: {err}"))?;
    std::fs::copy(&source, &target_file)
        .map_err(|err| format!("couldn't copy the session file: {err}"))?;
    Ok(Some(crate::app::runtime::SessionCopy {
        source,
        target: target_file,
    }))
}

fn groups_result(groups: crate::api::schema::AgentGroups) -> ResponseResult {
    ResponseResult::AgentGroups {
        revision: groups.revision,
        folders: groups.folders,
        stars: groups.stars,
    }
}

#[cfg(test)]
mod tests {

    /// A platform-absolute session path.
    ///
    /// `AgentSessionRef::path` requires `Path::is_absolute`, and "/tmp/x.jsonl" is
    /// NOT absolute on Windows (no drive), so the literal returned `None` there and
    /// the fixture's `unwrap` panicked in CI while passing on unix.
    fn absolute_session_path(name: &str) -> String {
        std::env::temp_dir().join(name).display().to_string()
    }
    use super::*;
    #[cfg(unix)]
    use crate::events::AppEvent;
    use crate::{
        api::schema::{
            AgentSessionTransferHarness, AgentSessionTransferPhase, AgentStatus,
            AgentTransferSessionParams, PaneReportAgentSessionParams, SuccessResponse,
        },
        app::Mode,
        config::Config,
        detect::{Agent, AgentState},
        workspace::Workspace,
    };

    fn swap_temp_root(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "herdr-swap-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn swap_account(id: &str, config_dir: &std::path::Path) -> crate::config::AccountConfig {
        crate::config::AccountConfig {
            id: id.to_string(),
            kind: "claude".to_string(),
            label: id.to_string(),
            config_dir: config_dir.to_string_lossy().into_owned(),
        }
    }

    fn id_session(value: &str) -> crate::agent_resume::AgentSessionRef {
        crate::agent_resume::AgentSessionRef {
            kind: crate::agent_resume::AgentSessionRefKind::Id,
            value: value.to_string(),
        }
    }

    fn write_session(config_home: &std::path::Path, slug: &str, id: &str, body: &str) {
        let dir = config_home.join("projects").join(slug);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{id}.jsonl")), body).unwrap();
    }

    #[test]
    fn claude_account_has_credentials_tracks_the_creds_file() {
        let home = swap_temp_root("creds");
        let creds = home.join(".credentials.json");
        // Missing → logged out.
        assert!(!claude_account_has_credentials(&home.to_string_lossy()));
        // Empty file → still treated as logged out.
        std::fs::write(&creds, "").unwrap();
        assert!(!claude_account_has_credentials(&home.to_string_lossy()));
        // Non-empty creds → authenticated.
        std::fs::write(&creds, "{\"token\":\"x\"}").unwrap();
        assert!(claude_account_has_credentials(&home.to_string_lossy()));
        std::fs::remove_dir_all(&home).ok();
    }

    /// A DEFAULT config-home is judged by the SIBLING `~/.claude.json`, not the one
    /// inside the directory (issue #127).
    ///
    /// This is the regression that refused to swap live seats onto `claude-primary`:
    /// `/root/.claude.json` trusted the seat's cwd, `/root/.claude/.claude.json` was a
    /// stale copy that did not, and the gate read the stale one. Both files existed, so
    /// nothing looked wrong — the refusal was simply, confidently, false.
    #[test]
    fn a_default_config_home_is_judged_by_the_sibling_config_file() {
        let _guard = crate::config::test_config_env_lock().lock().unwrap();
        let prev_home = std::env::var_os("HOME");
        let home = swap_temp_root("sibling");
        std::env::set_var("HOME", &home);

        // The DEFAULT config-home for claude, i.e. what `claude-primary` registers.
        let config_dir = home.join(".claude");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(config_dir.join(".credentials.json"), "{\"token\":\"x\"}").unwrap();
        let dir = config_dir.to_string_lossy().to_string();
        let cwd = "/work/repo";

        // Onboarded + trusted, written ONLY into the sibling — the real file.
        std::fs::write(
            home.join(".claude.json"),
            "{\"hasCompletedOnboarding\":true,\"projects\":{\"/work/repo\":{\"hasTrustDialogAccepted\":true}}}",
        )
        .unwrap();
        // A STALE file inside the directory that trusts nothing. Before the fix this is
        // what was read, and it produced a DirectoryNotTrusted refusal.
        std::fs::write(
            config_dir.join(".claude.json"),
            "{\"hasCompletedOnboarding\":true,\"projects\":{}}",
        )
        .unwrap();

        assert_eq!(
            claude_account_launch_blocker(&dir, Some(cwd)),
            None,
            "a default-home account must be judged by ~/.claude.json, which trusts this cwd"
        );

        // THE MIRROR, and the half that keeps the fix honest: trust present ONLY inside
        // the directory must NOT satisfy a default-home account. Without this, "always
        // read whichever file has the answer" would pass too, and the gate would be
        // trusting a file Claude Code never reads.
        std::fs::write(
            home.join(".claude.json"),
            "{\"hasCompletedOnboarding\":true,\"projects\":{}}",
        )
        .unwrap();
        std::fs::write(
            config_dir.join(".claude.json"),
            "{\"hasCompletedOnboarding\":true,\"projects\":{\"/work/repo\":{\"hasTrustDialogAccepted\":true}}}",
        )
        .unwrap();
        assert_eq!(
            claude_account_launch_blocker(&dir, Some(cwd)),
            Some(ClaudeLaunchBlocker::DirectoryNotTrusted {
                cwd: cwd.to_string()
            }),
            "the in-directory file must not speak for a default-home account"
        );

        match prev_home {
            Some(value) => std::env::set_var("HOME", value),
            None => std::env::remove_var("HOME"),
        }
        std::fs::remove_dir_all(&home).ok();
    }

    /// The readiness gate, stage by stage.
    ///
    /// Credentials alone were the old gate and they are NOT sufficient: in the Aug 27
    /// incident eleven live agents were killed to move onto an account whose credentials
    /// were valid the entire time. The profile had never completed first-run setup and
    /// trusted nothing, so each replacement opened a theme picker or trust prompt instead
    /// of resuming.
    #[test]
    fn launch_blocker_names_each_stage_that_would_strand_a_seat() {
        let home = swap_temp_root("readiness");
        let dir = home.to_string_lossy().to_string();
        let cwd = "/work/repo";

        // No credentials at all.
        assert_eq!(
            claude_account_launch_blocker(&dir, Some(cwd)),
            Some(ClaudeLaunchBlocker::LoggedOut)
        );

        // Credentials, but no profile yet — the incident's shape.
        std::fs::write(home.join(".credentials.json"), "{\"token\":\"x\"}").unwrap();
        assert_eq!(
            claude_account_launch_blocker(&dir, Some(cwd)),
            Some(ClaudeLaunchBlocker::OnboardingIncomplete)
        );

        // A profile that exists but has NOT completed onboarding is still blocked —
        // presence of the file is not readiness.
        std::fs::write(home.join(".claude.json"), "{\"projects\":{}}").unwrap();
        assert_eq!(
            claude_account_launch_blocker(&dir, Some(cwd)),
            Some(ClaudeLaunchBlocker::OnboardingIncomplete)
        );

        // Onboarded, but this directory is untrusted.
        std::fs::write(
            home.join(".claude.json"),
            "{\"hasCompletedOnboarding\":true,\"projects\":{}}",
        )
        .unwrap();
        assert_eq!(
            claude_account_launch_blocker(&dir, Some(cwd)),
            Some(ClaudeLaunchBlocker::DirectoryNotTrusted {
                cwd: cwd.to_string()
            })
        );

        // Trusted for a DIFFERENT directory is not trust for this one.
        std::fs::write(
            home.join(".claude.json"),
            "{\"hasCompletedOnboarding\":true,\"projects\":{\"/other\":{\"hasTrustDialogAccepted\":true}}}",
        )
        .unwrap();
        assert!(matches!(
            claude_account_launch_blocker(&dir, Some(cwd)),
            Some(ClaudeLaunchBlocker::DirectoryNotTrusted { .. })
        ));

        // Fully ready.
        std::fs::write(
            home.join(".claude.json"),
            "{\"hasCompletedOnboarding\":true,\"projects\":{\"/work/repo\":{\"hasTrustDialogAccepted\":true}}}",
        )
        .unwrap();
        assert_eq!(claude_account_launch_blocker(&dir, Some(cwd)), None);

        // With no cwd to judge, trust is not invented as a failure.
        std::fs::write(
            home.join(".claude.json"),
            "{\"hasCompletedOnboarding\":true,\"projects\":{}}",
        )
        .unwrap();
        assert_eq!(claude_account_launch_blocker(&dir, None), None);

        std::fs::remove_dir_all(&home).ok();
    }

    /// A READY claude target must still swap successfully.
    ///
    /// The gate this file adds only runs for `kind == "claude"`, and the pre-existing
    /// success test uses codex — so it sails straight past and proves nothing about claude.
    /// Without this test, a gate that rejected EVERY claude target would look completely
    /// healthy: all the refusal tests would pass and switching would simply never work
    /// again. Guarding only the failure direction is how you fix one bug by shipping a
    /// worse one.
    #[tokio::test]
    async fn restart_onto_a_ready_claude_account_still_swaps() {
        let mut app = app_with_agent();
        let terminal_id = arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        let tid = crate::terminal::TerminalId::from_persisted(terminal_id.clone());
        // Trust is judged against the cwd the replacement resumes in, so seed the target
        // profile with exactly this agent's cwd.
        let cwd = app
            .state
            .terminals
            .get(&tid)
            .expect("agent terminal")
            .cwd
            .to_string_lossy()
            .into_owned();

        // The agent currently lives on a SOURCE account holding its transcript — a swap
        // copies the session across, so without this the run fails at migration and never
        // exercises the swap it is meant to prove.
        let source = swap_temp_root("restart-ready-src");
        write_session(&source, "-work", "sess-123", "line1\nline2\n");
        app.loaded_accounts.push(swap_account("source", &source));
        app.state
            .terminals
            .get_mut(&tid)
            .expect("agent terminal")
            .agent_account = Some("source".to_string());

        let home = swap_temp_root("restart-ready");
        std::fs::write(home.join(".credentials.json"), "{\"token\":\"x\"}").unwrap();
        std::fs::write(
            home.join(".claude.json"),
            serde_json::json!({
                "hasCompletedOnboarding": true,
                "projects": { cwd.clone(): { "hasTrustDialogAccepted": true } }
            })
            .to_string(),
        )
        .unwrap();
        app.loaded_accounts.push(swap_account("target", &home));

        let response = app.handle_agent_restart(
            "req".into(),
            crate::api::schema::AgentRestartParams {
                target: "reviewer".into(),
                account: Some("target".into()),
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response)
            .unwrap_or_else(|_| panic!("a ready claude target must swap, got: {response}"));
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));

        // The swap actually armed: resume plan set, account remembered, env pointed at the
        // target config-home.
        let terminal = app.state.terminals.get(&tid).expect("terminal survives");
        assert!(
            terminal.pending_agent_resume_plan.is_some(),
            "a permitted swap must arm the resume"
        );
        assert_eq!(terminal.agent_account.as_deref(), Some("target"));
        assert_eq!(
            terminal.pending_launch_env,
            vec![(
                "CLAUDE_CONFIG_DIR".to_string(),
                home.to_string_lossy().into_owned()
            )]
        );
        std::fs::remove_dir_all(&home).ok();
        std::fs::remove_dir_all(&source).ok();
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// Swapped again before the agent of the first swap is gone: that agent still
    /// saves under its first account, so its last words come from there, and a swap
    /// back must leave the transcript it writes to alone. The home of account
    /// "around" holds the others' homes and still is another account.
    #[tokio::test]
    async fn a_second_swap_during_the_stop_keeps_what_the_agent_saves_last() {
        for second in ["c", "a", "around"] {
            let mut app = app_with_agent();
            let pane_id = app.state.workspaces[0].tabs[0].root_pane;
            let tid = crate::terminal::TerminalId::from_persisted(arm_resumable_claude(
                &mut app,
                "reviewer",
                AgentState::Idle,
            ));
            let cwd = app.state.terminals[&tid].cwd.to_string_lossy().into_owned();
            let root = swap_temp_root("restart-twice");
            let home_of = |id: &str| match id {
                "around" => root.clone(),
                _ => root.join(id),
            };
            for id in ["a", "b", "c", "around"] {
                let home = home_of(id);
                std::fs::create_dir_all(&home).unwrap();
                std::fs::write(home.join(".credentials.json"), "{\"token\":\"x\"}").unwrap();
                std::fs::write(
                    home.join(".claude.json"),
                    serde_json::json!({
                        "hasCompletedOnboarding": true,
                        "projects": { cwd.clone(): { "hasTrustDialogAccepted": true } }
                    })
                    .to_string(),
                )
                .unwrap();
                app.loaded_accounts.push(swap_account(id, &home));
            }
            let transcript = |id: &str| {
                home_of(id)
                    .join("projects")
                    .join("-work")
                    .join("sess-123.jsonl")
            };
            write_session(&root.join("a"), "-work", "sess-123", "line1\n");
            write_session(&root.join("b"), "-work", "sess-123", "line1\n");
            // The swap from a to b, with its agent still saving.
            app.state.terminals.get_mut(&tid).unwrap().agent_account = Some("b".into());
            app.relaunch_stops.insert(
                pane_id,
                crate::app::runtime::RelaunchStop {
                    until: std::time::Instant::now() + std::time::Duration::from_secs(30),
                    agent_pid: 0,
                    session_copy: Some(crate::app::runtime::SessionCopy {
                        source: transcript("a"),
                        target: transcript("b"),
                    }),
                },
            );

            let response = app.handle_agent_restart(
                "req".into(),
                crate::api::schema::AgentRestartParams {
                    target: "reviewer".into(),
                    account: Some(second.into()),
                },
            );
            assert!(response.contains("\"agent_info\""), "{response}");
            let kept = std::fs::read_dir(transcript("a").parent().unwrap())
                .unwrap()
                .count();
            assert_eq!(kept, 1, "the transcript in use was not moved away");
            std::fs::write(transcript("a"), "line1\nfinal\n").unwrap();
            app.finish_relaunch_stop(pane_id);

            let relaunched_on = std::fs::read_to_string(transcript(second)).unwrap();
            assert_eq!(relaunched_on, "line1\nfinal\n", "second swap to {second}");
            super::super::test_support::shutdown_test_runtimes(&mut app);
            std::fs::remove_dir_all(&root).ok();
        }
    }

    /// THE ASSERTION THE INCIDENT LACKED: on a failed preflight the OLD SEAT KEEPS RUNNING.    /// THE ASSERTION THE INCIDENT LACKED: on a failed preflight the OLD SEAT KEEPS RUNNING.
    ///
    /// The restart path kills the current runtime before anything proves the replacement
    /// can resume, so a preflight that passes wrongly costs a live agent. Asserting only
    /// the error code would not catch a version that returns the error *after* tearing the
    /// seat down — which is exactly the failure mode being fixed.
    #[tokio::test]
    async fn restart_refuses_an_unready_account_and_leaves_the_agent_running() {
        let mut app = app_with_agent();
        let terminal_id = arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        let tid = crate::terminal::TerminalId::from_persisted(terminal_id.clone());

        // A target with VALID credentials but no completed onboarding — credentials alone
        // used to be enough to proceed.
        let home = swap_temp_root("restart-unready");
        std::fs::write(home.join(".credentials.json"), "{\"token\":\"x\"}").unwrap();
        app.loaded_accounts.push(swap_account("target", &home));

        let response = app.handle_agent_restart(
            "req".into(),
            crate::api::schema::AgentRestartParams {
                target: "reviewer".into(),
                account: Some("target".into()),
            },
        );

        let err: crate::api::schema::ErrorResponse = serde_json::from_str(&response)
            .expect("an unready target must be refused, not attempted");
        assert_eq!(err.error.code, "account_onboarding_incomplete");

        // The seat is untouched: no resume plan armed, and the terminal still present.
        let terminal = app.state.terminals.get(&tid).expect("agent still exists");
        assert!(
            terminal.pending_agent_resume_plan.is_none(),
            "a refused restart must not arm a resume — that is the destructive half"
        );
        assert!(
            !terminal.respawn_shell_on_exit,
            "a refused restart must not mark the pane for respawn"
        );
        std::fs::remove_dir_all(&home).ok();
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[test]
    fn account_swap_copies_session_into_target_config_home() {
        let root = swap_temp_root("copy");
        let (a, b) = (root.join("a"), root.join("b"));
        let id = "5cf9801c-abc";
        write_session(&a, "-root-gitmoot", id, "line1\nline2\n");
        let accounts = vec![swap_account("A", &a), swap_account("B", &b)];

        migrate_session_for_account_swap(
            &accounts,
            "claude",
            &id_session(id),
            Some("A"),
            Some("B"),
        )
        .expect("migration should succeed");

        let dst = b
            .join("projects")
            .join("-root-gitmoot")
            .join(format!("{id}.jsonl"));
        assert!(
            dst.is_file(),
            "session should be copied to the target config-home"
        );
        assert_eq!(std::fs::read_to_string(&dst).unwrap(), "line1\nline2\n");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn account_swap_fails_loud_when_session_missing() {
        let root = swap_temp_root("missing");
        let accounts = vec![
            swap_account("A", &root.join("a")),
            swap_account("B", &root.join("b")),
        ];
        let err = migrate_session_for_account_swap(
            &accounts,
            "claude",
            &id_session("nope-id"),
            Some("A"),
            Some("B"),
        )
        .unwrap_err();
        assert!(err.contains("couldn't find session"), "got: {err}");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn account_swap_noop_for_path_kind_and_same_home() {
        let root = swap_temp_root("noop");
        let accounts = vec![
            swap_account("A", &root.join("a")),
            swap_account("B", &root.join("b")),
        ];
        let path_ref = crate::agent_resume::AgentSessionRef {
            kind: crate::agent_resume::AgentSessionRefKind::Path,
            value: "/some/abs/session.jsonl".to_string(),
        };
        migrate_session_for_account_swap(&accounts, "claude", &path_ref, Some("A"), Some("B"))
            .unwrap();
        migrate_session_for_account_swap(
            &accounts,
            "claude",
            &id_session("x"),
            Some("A"),
            Some("A"),
        )
        .unwrap();
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn account_swap_noop_for_unsupported_kind() {
        // codex/kimi keep their pre-existing swap behaviour (no migration) until their locators land.
        let accounts: Vec<crate::config::AccountConfig> = vec![];
        migrate_session_for_account_swap(
            &accounts,
            "codex",
            &id_session("x"),
            Some("A"),
            Some("B"),
        )
        .expect("non-claude kinds are a no-op, not an error");
    }

    #[test]
    fn account_swap_backs_up_stale_target_then_overwrites() {
        let root = swap_temp_root("stale-ok");
        let (a, b) = (root.join("a"), root.join("b"));
        let id = "sess-stale";
        write_session(&a, "-root-gitmoot", id, "NEW longer content\n");
        write_session(&b, "-root-gitmoot", id, "old\n");
        let accounts = vec![swap_account("A", &a), swap_account("B", &b)];

        migrate_session_for_account_swap(
            &accounts,
            "claude",
            &id_session(id),
            Some("A"),
            Some("B"),
        )
        .unwrap();
        let dir = b.join("projects").join("-root-gitmoot");
        assert_eq!(
            std::fs::read_to_string(dir.join(format!("{id}.jsonl"))).unwrap(),
            "NEW longer content\n"
        );
        let baks = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".jsonl.bak-"))
            .count();
        assert_eq!(baks, 1, "the stale target copy should be backed up");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn account_swap_refuses_when_source_smaller_than_target() {
        let root = swap_temp_root("stale-refuse");
        let (a, b) = (root.join("a"), root.join("b"));
        let id = "sess-x";
        write_session(&a, "-root-gitmoot", id, "sm\n");
        write_session(
            &b,
            "-root-gitmoot",
            id,
            "much larger existing target content\n",
        );
        let accounts = vec![swap_account("A", &a), swap_account("B", &b)];
        let err = migrate_session_for_account_swap(
            &accounts,
            "claude",
            &id_session(id),
            Some("A"),
            Some("B"),
        )
        .unwrap_err();
        assert!(err.contains("LARGER copy"), "got: {err}");
        std::fs::remove_dir_all(&root).ok();
    }

    fn app_with_agent() -> App {
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );
        app.state.workspaces = vec![Workspace::test_new("agent")];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;
        app.state.mode = Mode::Terminal;
        app
    }

    #[test]
    fn agent_list_local_only_excludes_federated_cache() {
        let mut app = app_with_agent();
        let remote = serde_json::from_value(serde_json::json!({
            "terminal_id": "peer/remote-terminal",
            "agent_status": "idle",
            "workspace_id": "peer/remote-workspace",
            "tab_id": "peer/remote-tab",
            "pane_id": "peer/remote-pane",
            "focused": false,
            "revision": 1,
            "machine_id": "peer"
        }))
        .expect("valid remote agent");
        app.federation.lock().unwrap().set_peer(
            "peer",
            crate::api::federation_store::PeerCacheEntry::reachable(
                vec![remote],
                std::time::Instant::now(),
            ),
        );

        let aggregate: SuccessResponse = serde_json::from_str(
            &app.handle_agent_list("aggregate".into(), AgentListParams::default()),
        )
        .expect("aggregate agent.list response");
        let local: SuccessResponse = serde_json::from_str(
            &app.handle_agent_list("local".into(), AgentListParams { local_only: true }),
        )
        .expect("local-only agent.list response");
        let ResponseResult::AgentList {
            agents: aggregate_agents,
            origin_machine_id: aggregate_origin,
            origin_boot_id: aggregate_boot,
            ..
        } = aggregate.result
        else {
            panic!("expected aggregate agent list");
        };
        let ResponseResult::AgentList {
            agents: local_agents,
            origin_machine_id: local_origin,
            origin_boot_id: local_boot,
            ..
        } = local.result
        else {
            panic!("expected local-only agent list");
        };

        assert!(aggregate_agents
            .iter()
            .any(|agent| agent.terminal_id == "peer/remote-terminal"));
        assert!(!local_agents.iter().any(|agent| agent.machine_id.is_some()));
        assert_eq!(aggregate_origin, local_origin);
        assert!(local_origin.is_some());
        assert_eq!(aggregate_boot, local_boot);
        assert!(local_boot.is_some());
    }

    fn start_deferred_agent_prompt(
        app: &mut App,
        id: &str,
        params: AgentPromptParams,
    ) -> std::sync::mpsc::Receiver<String> {
        let (respond_to, response_rx) = std::sync::mpsc::channel();
        assert!(app.handle_deferred_agent_api_request(
            crate::api::schema::Request {
                id: id.into(),
                method: crate::api::schema::Method::AgentPrompt(params),
            },
            respond_to,
        ));
        response_rx
    }

    fn run_deferred_agent_prompt(app: &mut App, id: &str, params: AgentPromptParams) -> String {
        let response = start_deferred_agent_prompt(app, id, params)
            .recv_timeout(Duration::from_secs(1))
            .expect("agent prompt responds after submission");
        let mut deferred = Vec::new();
        while let Ok(event) = app.event_rx.try_recv() {
            if matches!(
                event,
                crate::events::AppEvent::ByteZeroAttributionWake { .. }
            ) {
                app.handle_internal_event(event);
            } else {
                deferred.push(event);
            }
        }
        app.drain_direct_input_meta_up_to(u64::MAX);
        for event in deferred {
            let _ = app.event_tx.try_send(event);
        }
        response
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_codex_prompt_flushes_paste_burst_before_enter() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Codex), AgentState::Idle);
        let (runtime, mut rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(pane_id, runtime);

        let response = run_deferred_agent_prompt(
            &mut app,
            "req",
            AgentPromptParams {
                target: "reviewer".into(),
                text: "A != B".into(),
                wait: None,
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(
            success.result,
            ResponseResult::AgentPrompted { .. }
        ));
        // The non-character key must precede Enter so Codex commits the paste burst first.
        assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"A != B\x1b[C"));
        assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"\r"));
    }

    #[tokio::test]
    async fn a_false_process_exit_makes_a_named_live_agent_unreachable_by_name() {
        // Reproduces the registration loss reported on #3225 by rszrszrsz:
        // a live agent pane with an assigned name stops resolving by that name
        // while its process keeps running, and renaming is the only recovery.
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let observed_at = std::time::Instant::now();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_detected_state(Some(Agent::Pi), AgentState::Working);
        terminal.set_agent_name("reviewer".into());

        let found = app.handle_agent_get(
            "req:before".into(),
            AgentTarget {
                target: "reviewer".into(),
            },
        );
        assert!(
            serde_json::from_str::<SuccessResponse>(&found).is_ok(),
            "the assigned name must resolve while the agent is running: {found}"
        );

        // One process-exit observation, then the same agent is observed alive
        // again on the next probe - the process never actually went away.
        app.handle_internal_event(crate::events::AppEvent::StateChanged {
            pane_id,
            agent: Some(Agent::Pi),
            state: AgentState::Idle,
            visible_blocker: false,
            visible_working: false,
            process_exited: true,
            observed_at,
            runtime_epoch: None,
        });
        app.handle_internal_event(crate::events::AppEvent::AgentProcessDetected {
            pane_id,
            agent: Agent::Pi,
            observed_at: observed_at + std::time::Duration::from_secs(1),
            runtime_epoch: None,
        });

        let terminal = &app.state.terminals[&terminal_id];
        assert_eq!(
            terminal.detected_agent,
            Some(Agent::Pi),
            "the agent process is still there"
        );

        let after = app.handle_agent_get(
            "req:after".into(),
            AgentTarget {
                target: "reviewer".into(),
            },
        );
        assert!(
            serde_json::from_str::<SuccessResponse>(&after).is_ok(),
            "a live agent must stay reachable by its assigned name: {after}"
        );
    }

    #[tokio::test]
    async fn agent_prompt_sends_text_then_delays_enter() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::OpenCode), AgentState::Working);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80, 24, 0, b"", 2,
            );
        runtime.test_process_pty_bytes(b"\x1b[?2004h");
        app.state.insert_test_runtime(pane_id, runtime);

        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();
        let bracketed_started = std::time::Instant::now();
        let response_rx = start_deferred_agent_prompt(
            &mut app,
            "req",
            AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: public_pane_id,
                text: "A != B".into(),
                wait: None,
            },
        );
        // No "has it answered yet?" poll here: that is a timing window, and a loaded
        // runner loses it (this line failed on CI while passing locally every time).
        // The contract is CAUSAL - the response follows the delayed Enter - and the
        // elapsed assertion below proves it against the same clock the delay uses.
        let response = response_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("agent prompt responds after submission");
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::AgentPrompted { agent, delivery } = success.result else {
            panic!("expected prompted response");
        };
        assert_eq!(agent.name.as_deref(), Some("reviewer"));
        assert_eq!(delivery, Some(AgentPromptDelivery::WrittenToPty));
        let first_attempt = agent
            .composer
            .attempt_id
            .as_deref()
            .expect("acknowledged prompt should expose its writer attempt");
        assert!(first_attempt.starts_with("cmp-"));
        assert_eq!(
            agent.composer.evidence.provenance,
            crate::api::schema::ComposerProvenance::AgentPrompt
        );
        assert_eq!(
            rx.try_recv().unwrap(),
            Bytes::from_static(b"\x1b[200~A != B\x1b[201~")
        );
        assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"\r"));
        assert!(bracketed_started.elapsed() >= AGENT_PROMPT_SUBMIT_DELAY);

        app.lookup_runtime_sender(0, pane_id)
            .unwrap()
            .test_process_pty_bytes(b"\x1b[?2004l");
        let raw_started = std::time::Instant::now();
        let raw = run_deferred_agent_prompt(
            &mut app,
            "req-raw",
            AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "A != B".into(),
                wait: None,
            },
        );
        let raw: SuccessResponse = serde_json::from_str(&raw).unwrap();
        assert!(matches!(&raw.result, ResponseResult::AgentPrompted { .. }));
        assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"A != B"));
        assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"\r"));
        assert!(raw_started.elapsed() >= AGENT_PROMPT_SUBMIT_DELAY);
        let ResponseResult::AgentPrompted { agent, .. } = raw.result else {
            panic!("expected prompted response");
        };
        assert_ne!(
            agent.composer.attempt_id.as_deref(),
            Some(first_attempt),
            "retry with identical text is still a fresh write attempt"
        );

        let rejected = run_deferred_agent_prompt(
            &mut app,
            "req-label",
            AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "opencode".into(),
                text: "wrong target".into(),
                wait: None,
            },
        );
        let error: crate::api::schema::ErrorResponse = serde_json::from_str(&rejected).unwrap();
        assert_eq!(error.error.code, "agent_not_found");
        assert!(rx.try_recv().is_err());
    }

    /// #26: the submitting Enter is scheduled, not sent, when the identity check
    /// runs. If the pane's occupant changes inside the delay window, an
    /// unguarded delayed write delivers a bare Enter to whatever inherited the
    /// pane — submitting whatever sits in its line buffer — after the caller was
    /// already told the prompt was received.
    ///
    /// Asserts on what reached the PTY, not on a log line. Remove the guard
    /// argument from the scheduling call and this must fail.
    #[tokio::test]
    async fn delayed_enter_is_withheld_when_the_pane_occupant_changes() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80, 24, 0, b"", 1,
            );

        // Occupant is unchanged when the text is written, then changes before the
        // delayed Enter fires — exactly the #26 window.
        let still_hosting = Arc::new(AtomicBool::new(true));
        let guard_flag = Arc::clone(&still_hosting);
        let abandoned = Arc::new(crate::terminal::PromptSubmitWatch::default());

        let completion = runtime
            .queue_user_input_submission_guarded(
                Bytes::from_static(b"prompt text"),
                Bytes::from_static(b"\r"),
                AGENT_PROMPT_SUBMIT_DELAY,
                None,
                Some(crate::pty::actor::SubmissionGuard {
                    before_text: None,
                    on_first_byte_written: None,
                    occupant_unchanged: Arc::new(move || guard_flag.load(Ordering::SeqCst)),
                    watch: Some(Arc::clone(&abandoned)),
                }),
            )
            .expect("the submission should queue");
        let text = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("text should reach the PTY")
            .expect("channel open");
        assert_eq!(text, Bytes::from_static(b"prompt text"));

        // The pane changes hands while the Enter is still pending.
        still_hosting.store(false, Ordering::SeqCst);

        // Nothing further may reach the PTY. Wait well past the delay so a
        // delivered Enter would have arrived.
        let late = tokio::time::timeout(
            AGENT_PROMPT_SUBMIT_DELAY + Duration::from_millis(400),
            rx.recv(),
        )
        .await;
        assert!(
            late.is_err(),
            "a bare Enter reached a pane whose occupant had changed: {late:?}"
        );
        assert!(
            abandoned.abandoned.load(Ordering::SeqCst),
            "withholding the Enter must be observable, not silent"
        );
        let ack = completion
            .recv_timeout(Duration::from_secs(1))
            .expect("the withheld submission should answer");
        assert!(ack.text_written);
        assert!(ack.write_seq.is_some());
        let completion_error = ack
            .result
            .expect_err("a withheld Enter must not report prompt success");
        assert_eq!(completion_error.kind(), std::io::ErrorKind::Interrupted);
    }

    /// The guard must not withhold the Enter when the occupant is unchanged —
    /// otherwise every prompt would strand, which is the bug the delay exists to
    /// fix (upstream bb29eedb).
    #[tokio::test]
    async fn delayed_enter_is_delivered_when_the_pane_is_unchanged() {
        use std::sync::atomic::Ordering;
        use std::sync::Arc;

        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80, 24, 0, b"", 1,
            );
        let abandoned = Arc::new(crate::terminal::PromptSubmitWatch::default());
        let completion = runtime
            .queue_user_input_submission_guarded(
                Bytes::new(),
                Bytes::from_static(b"\r"),
                AGENT_PROMPT_SUBMIT_DELAY,
                None,
                Some(crate::pty::actor::SubmissionGuard {
                    before_text: None,
                    on_first_byte_written: None,
                    occupant_unchanged: Arc::new(|| true),
                    watch: Some(Arc::clone(&abandoned)),
                }),
            )
            .expect("the submission should queue");
        let delivered = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("Enter should arrive")
            .expect("channel open");
        assert_eq!(delivered, Bytes::from_static(b"\r"));
        completion
            .recv_timeout(Duration::from_secs(1))
            .expect("the submission should answer")
            .result
            .expect("an unchanged occupant should receive the submission");
        assert!(!abandoned.abandoned.load(Ordering::SeqCst));
        assert!(
            abandoned.submitted.load(Ordering::SeqCst),
            "a delivered Enter must record that the prompt submitted"
        );
    }

    /// F3: a post-guard PTY write failure must raise abandonment, not pass
    /// silently. The receiver is dropped so the delayed send fails.
    #[tokio::test]
    async fn a_failed_delayed_write_raises_abandonment() {
        use std::sync::atomic::Ordering;
        use std::sync::Arc;

        let (runtime, rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80, 24, 0, b"", 1,
            );
        let watch = Arc::new(crate::terminal::PromptSubmitWatch::default());
        drop(rx); // the PTY side is gone, so the delayed write cannot land

        let completion = runtime
            .queue_user_input_submission_guarded(
                Bytes::new(),
                Bytes::from_static(b"\r"),
                AGENT_PROMPT_SUBMIT_DELAY,
                None,
                Some(crate::pty::actor::SubmissionGuard {
                    before_text: None,
                    on_first_byte_written: None,
                    occupant_unchanged: Arc::new(|| true),
                    watch: Some(Arc::clone(&watch)),
                }),
            )
            .expect("the submission should queue");
        let _ = completion.recv_timeout(Duration::from_secs(1));

        assert!(
            watch.abandoned.load(Ordering::SeqCst),
            "a failed delayed write must be loud, not silent"
        );
        assert!(
            !watch.submitted.load(Ordering::SeqCst),
            "a write that failed must not report as submitted"
        );
    }

    /// #31 acceptance, driven through the PRODUCTION path.
    ///
    /// The previous version mutated terminal.turn directly and asserted
    /// retirement — manufacturing a state production cannot reach, because
    /// record_completed_turn_at increments the turn and destroys the watch in
    /// the same call. It passed while the incident still reproduced.
    ///
    /// This drives the real sequence: prompt, let the key land, then complete a
    /// turn the way the runtime does. Reverting resolve-at-clear kills it.
    #[tokio::test]
    async fn a_completed_turn_retires_the_submitted_prompts_claim() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::OpenCode), AgentState::Working);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80, 24, 0, b"", 8,
            );
        app.state.insert_test_runtime(pane_id, runtime);
        let target = app.public_pane_id(0, pane_id).unwrap();

        let response = run_deferred_agent_prompt(
            &mut app,
            "req",
            AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target,
                text: "api prompt".into(),
                wait: None,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::AgentPrompted { agent, .. } = success.result else {
            panic!("expected prompted response");
        };
        let attempt = agent.composer.attempt_id.clone().expect("attempt id");
        assert_eq!(
            agent.composer.evidence.provenance,
            crate::api::schema::ComposerProvenance::AgentPrompt
        );

        // Let the delayed key land so the watch records submitted.
        let _ = rx.try_recv();
        tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("Enter should arrive")
            .expect("channel open");

        // Complete a turn exactly as the runtime does — this is the call that
        // both increments the turn and discards the watch.
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .record_completed_turn(0, Default::default());

        let after = app.agent_info(0, pane_id).expect("agent info");
        assert_ne!(
            after.composer.attempt_id.as_deref(),
            Some(attempt.as_str()),
            "a submitted prompt whose turn completed must stop being the current attempt"
        );
        assert_ne!(
            after.composer.evidence.provenance,
            crate::api::schema::ComposerProvenance::AgentPrompt,
            "composer text must not inherit the last prompter's identity"
        );
        // F2: author derives from the same condemned source, so it must clear too.
        assert!(
            after.composer.author.is_none(),
            "author must not report api_client for text the prompt did not write"
        );
    }

    /// The axis the deleted turn_at_write test guarded, now covered through the
    /// production path: a retirement belongs to the prompt that earned it and
    /// must not be inherited by the next one.
    ///
    /// Taken from the reviewer's probe. Prompt A submits and its turn completes,
    /// so A retires — correct. Prompt B is then written and is still mid-flight,
    /// so B's claim must stand. With the flag left sticky, B is stripped of
    /// provenance, attempt_id and author, and `spent` has degenerated into
    /// "has this pane ever retired".
    #[tokio::test]
    async fn a_retirement_does_not_carry_over_to_the_next_prompt() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::OpenCode), AgentState::Working);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80, 24, 0, b"", 8,
            );
        app.state.insert_test_runtime(pane_id, runtime);
        let target = app.public_pane_id(0, pane_id).unwrap();

        // Prompt A: submits, its turn completes, so A's claim retires.
        let _ = run_deferred_agent_prompt(
            &mut app,
            "req-a",
            AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: target.clone(),
                text: "prompt a".into(),
                wait: None,
            },
        );
        let _ = rx.try_recv();
        tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("Enter should arrive")
            .expect("channel open");
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .record_completed_turn(0, Default::default());

        // Prompt B: freshly written, Enter not yet landed.
        let response = run_deferred_agent_prompt(
            &mut app,
            "req-b",
            AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target,
                text: "prompt b".into(),
                wait: None,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::AgentPrompted { agent, .. } = success.result else {
            panic!("expected prompted response");
        };
        assert!(
            agent.composer.attempt_id.is_some(),
            "a fresh prompt's claim must not be retired by a previous prompt's retirement"
        );
        assert_eq!(
            agent.composer.evidence.provenance,
            crate::api::schema::ComposerProvenance::AgentPrompt,
            "a fresh mid-flight prompt keeps its draft attribution"
        );
    }

    /// Reviewer finding on #33: retiring on "the key was written" alone erases
    /// attribution from a genuinely STRANDED prompt — the herdr#18 case, where
    /// the Enter reached the PTY and the draft sat in the composer anyway.
    ///
    /// A stranded draft IS the prompt's, and saying "unknown" about it trades one
    /// wrong answer for another. Retirement now also requires a turn to have
    /// begun. This pins the stranded half; the submitted half is pinned by
    /// a_completed_turn_retires_the_submitted_prompts_claim.
    #[tokio::test]
    async fn a_stranded_prompt_keeps_owning_its_own_draft() {
        use std::sync::atomic::Ordering;

        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::OpenCode), AgentState::Working);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80, 24, 0, b"", 8,
            );
        app.state.insert_test_runtime(pane_id, runtime);

        let target = app.public_pane_id(0, pane_id).unwrap();
        let response = run_deferred_agent_prompt(
            &mut app,
            "req",
            AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target,
                text: "stranded text".into(),
                wait: None,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::AgentPrompted { agent, .. } = success.result else {
            panic!("expected prompted response");
        };
        let attempt = agent.composer.attempt_id.clone().expect("attempt id");

        // The Enter is written — but no turn ever starts, which is what stranding
        // looks like from the server's side.
        let _ = rx.try_recv();
        tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("Enter should arrive")
            .expect("channel open");
        let watch = app
            .state
            .terminals
            .get(&terminal_id)
            .unwrap()
            .prompt_submit_abandoned
            .as_ref()
            .expect("submit watch")
            .clone();
        assert!(
            watch.submitted.load(Ordering::SeqCst),
            "the key was written"
        );

        let after = app.agent_info(0, pane_id).expect("agent info");
        assert_eq!(
            after.composer.attempt_id.as_deref(),
            Some(attempt.as_str()),
            "a stranded prompt must keep owning the draft it wrote"
        );
        assert_eq!(
            after.composer.evidence.provenance,
            crate::api::schema::ComposerProvenance::AgentPrompt,
            "attribution must not be erased when no turn started"
        );
    }

    #[tokio::test]
    async fn agent_prompt_waiter_spawn_failure_fails_before_submitting() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::OpenCode), AgentState::Idle);
        let (runtime, mut rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(pane_id, runtime);

        crate::thread_spawn::test_hook::fail_next_spawns(1);
        let response = run_deferred_agent_prompt(
            &mut app,
            "req",
            AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "hello".into(),
                wait: None,
            },
        );

        let error: crate::api::schema::ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "agent_prompt_failed");
        std::thread::sleep(AGENT_PROMPT_SUBMIT_DELAY * 2);
        assert!(rx.try_recv().is_err(), "a failed prompt must not be sent");
    }

    #[tokio::test]
    async fn agent_prompt_validation_errors_win_over_waiter_spawn_failure() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::OpenCode), AgentState::Idle);
        let (runtime, mut rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(pane_id, runtime);

        for (target, text, code) in [
            ("reviewer", "", "empty_agent_prompt"),
            ("missing", "hello", "agent_not_found"),
        ] {
            crate::thread_spawn::test_hook::fail_next_spawns(1);
            let response = run_deferred_agent_prompt(
                &mut app,
                "req",
                AgentPromptParams {
                    input_source: None,
                    guest_prompt: None,
                    expected_occupant: None,
                    target: target.into(),
                    text: text.into(),
                    wait: None,
                },
            );

            let error: crate::api::schema::ErrorResponse = serde_json::from_str(&response).unwrap();
            assert_eq!(error.error.code, code);
            assert!(
                crate::thread_spawn::spawn_named("probe", || {}).is_err(),
                "a rejected prompt must not start a waiter thread"
            );
        }
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn agent_prompt_rejects_blocked_agent_without_writing() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::GithubCopilot), AgentState::Blocked);
        let (runtime, mut rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(pane_id, runtime);

        let response = run_deferred_agent_prompt(
            &mut app,
            "req",
            AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "unrelated prompt".into(),
                wait: None,
            },
        );

        let error: crate::api::schema::ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "agent_blocked");
        assert!(
            tokio::time::timeout(
                AGENT_PROMPT_SUBMIT_DELAY + Duration::from_millis(100),
                rx.recv()
            )
            .await
            .is_err(),
            "blocked prompt wrote or scheduled terminal input"
        );
    }
    #[tokio::test]
    async fn agent_prompt_reaches_an_agent_that_waits_for_its_usage_limit() {
        for (provider_wait, delivered) in [
            (
                Some(crate::terminal::ProviderWait {
                    reason: crate::api::schema::AgentProviderWait::UsageLimit,
                    reset_unix_ms: None,
                }),
                true,
            ),
            (None, false),
        ] {
            let mut app = app_with_agent();
            let pane_id = app.state.workspaces[0].tabs[0].root_pane;
            let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
                .attached_terminal_id
                .clone();
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_agent_name("reviewer".into());
            terminal.set_detected_state(Some(Agent::Omp), AgentState::Working);
            terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: "herdr:omp".into(),
                agent: "omp".into(),
                session_ref: crate::agent_resume::AgentSessionRef::path(absolute_session_path(
                    "omp-sess.jsonl",
                ))
                .unwrap(),
            });
            terminal.report_hook_state(
                "herdr:omp".into(),
                "omp".into(),
                AgentState::Blocked,
                None,
                None,
                provider_wait,
                None,
                None,
                None,
                Some(1),
                std::time::Instant::now(),
            );
            assert_eq!(terminal.state, AgentState::Blocked);
            let (runtime, mut rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
            app.state.insert_test_runtime(pane_id, runtime);

            let response = run_deferred_agent_prompt(
                &mut app,
                "req",
                AgentPromptParams {
                    input_source: Some(crate::api::schema::InputSource::App),
                    guest_prompt: None,
                    expected_occupant: None,
                    target: "reviewer".into(),
                    text: "for later".into(),
                    wait: None,
                },
            );

            if delivered {
                let success: SuccessResponse = serde_json::from_str(&response).unwrap();
                assert!(matches!(
                    success.result,
                    ResponseResult::AgentPrompted { .. }
                ));
                assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"for later"));
                assert_eq!(app.state.prompt_log.entries().len(), 1);
                assert_eq!(
                    app.state.prompt_log.entries()[0].state,
                    crate::api::schema::PromptLogState::Queued
                );
            } else {
                let error: crate::api::schema::ErrorResponse =
                    serde_json::from_str(&response).unwrap();
                assert_eq!(error.error.code, "agent_blocked");
                assert!(rx.try_recv().is_err());
            }
        }
    }

    #[tokio::test]
    async fn agent_prompt_focuses_copilot_before_submitting() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::GithubCopilot), AgentState::Idle);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80, 24, 0, b"", 3,
            );
        runtime.test_process_pty_bytes(b"\x1b[?2004h");
        app.state.insert_test_runtime(pane_id, runtime);

        let response = run_deferred_agent_prompt(
            &mut app,
            "req",
            AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "A != B".into(),
                wait: None,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(
            success.result,
            ResponseResult::AgentPrompted { .. }
        ));
        assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"\x1b[I"));
        assert_eq!(
            rx.try_recv().unwrap(),
            Bytes::from_static(b"\x1b[200~A != B\x1b[201~")
        );
        assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"\r"));
    }

    #[tokio::test]
    async fn agent_prompt_sends_focus_gained_when_focus_reporting_enabled() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80, 24, 0, b"", 3,
            );
        runtime.test_process_pty_bytes(b"\x1b[?1004h\x1b[?2004h");
        app.state.insert_test_runtime(pane_id, runtime);

        let response = run_deferred_agent_prompt(
            &mut app,
            "req",
            AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "hello".into(),
                wait: None,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(
            success.result,
            ResponseResult::AgentPrompted { .. }
        ));
        assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"\x1b[I"));
        assert_eq!(
            rx.try_recv().unwrap(),
            Bytes::from_static(b"\x1b[200~hello\x1b[201~")
        );
        assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"\r"));
    }

    #[tokio::test]
    async fn agy_prompt_pads_trailing_at_mention_and_backslash_without_breaking_slash_commands() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80, 24, 0, b"", 16,
            );
        runtime.test_process_pty_bytes(b"\x1b[?2004h");
        app.state.insert_test_runtime(pane_id, runtime);

        for (input, expected_wire) in [
            ("check @AGENTS", &b"\x1b[200~check @AGENTS \x1b[201~"[..]),
            ("check @", &b"\x1b[200~check @ \x1b[201~"[..]),
            ("check (@Cargo", &b"\x1b[200~check (@Cargo \x1b[201~"[..]),
            ("hello \\", &b"\x1b[200~hello \\ \x1b[201~"[..]),
            ("hello \\\\", &b"\x1b[200~hello \\\\ \x1b[201~"[..]),
            (
                "email foo@bar.com",
                &b"\x1b[200~email foo@bar.com\x1b[201~"[..],
            ),
            ("/compact", &b"\x1b[200~/compact\x1b[201~"[..]),
            ("/plan fix it", &b"\x1b[200~/plan fix it\x1b[201~"[..]),
        ] {
            let response = run_deferred_agent_prompt(
                &mut app,
                "req-agy-pad",
                AgentPromptParams {
                    input_source: None,
                    guest_prompt: None,
                    expected_occupant: None,
                    target: "reviewer".into(),
                    text: input.into(),
                    wait: None,
                },
            );
            let success: SuccessResponse = serde_json::from_str(&response).unwrap();
            assert!(matches!(
                success.result,
                ResponseResult::AgentPrompted { .. }
            ));
            assert_eq!(
                rx.try_recv().unwrap(),
                Bytes::copy_from_slice(expected_wire),
                "unexpected wire bytes for agy input {input:?}"
            );
            assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"\r"));
        }
    }

    #[tokio::test]
    async fn agy_prompt_dismisses_active_proactive_feedback_survey_before_pasting() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                100, 24, 0, b"", 8,
            );
        runtime.test_process_pty_bytes(
            b"\x1b[?2004h\x1b[2J\x1b[H\
              Done.\r\n\r\n\
               How's the CLI experience so far? Help us improve:\r\n\
               [1] Good  [2] Fine  [3] Bad  [0] Skip\r\n\r\n\
              esc to cancel                                       accept-edits \xc2\xb7 Gemini 4 Neon\r\n",
        );
        app.state.insert_test_runtime(pane_id, runtime);

        let (respond_tx, respond_rx) = std::sync::mpsc::channel();
        assert!(app.handle_deferred_agent_api_request(
            crate::api::schema::Request {
                id: "req-survey".into(),
                method: crate::api::schema::Method::AgentPrompt(AgentPromptParams {
                    input_source: None,
                    guest_prompt: None,
                    expected_occupant: None,
                    target: "reviewer".into(),
                    text: "continue work".into(),
                    wait: None,
                }),
            },
            respond_tx,
        ));

        // Expect `0` (Skip) FIRST, before any pasted prompt bytes.
        let first = rx
            .recv()
            .await
            .expect("expected 0 keypress to dismiss survey");
        assert_eq!(
            first,
            Bytes::from_static(b"0"),
            "must send 0 to dismiss active proactive feedback survey before pasting"
        );

        // Simulate agy clearing the survey and restoring the composer box.
        app.lookup_runtime_sender(0, pane_id)
            .unwrap()
            .test_process_pty_bytes(
                b"\x1b[2J\x1b[H\
                  Done.\r\n\
                  \xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\r\n\
                  > \r\n\
                  \xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\r\n\
                  ? for shortcuts\r\n",
            );

        let response = respond_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("prompt response");
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::AgentPrompted { agent, .. } = success.result else {
            panic!("expected AgentPrompted response");
        };
        let returned_attempt = agent
            .composer
            .attempt_id
            .clone()
            .expect("deferred prompt response must carry committed attempt_id");
        assert_eq!(
            rx.recv().await.unwrap(),
            Bytes::from_static(b"\x1b[200~continue work\x1b[201~")
        );
        assert_eq!(rx.recv().await.unwrap(), Bytes::from_static(b"\r"));

        while let Ok(event) = app.event_rx.try_recv() {
            app.handle_internal_event(event);
        }
        let terminal = &app.state.terminals[&terminal_id];
        assert_eq!(
            terminal
                .composer_write
                .as_ref()
                .map(|w| w.attempt_id.as_str()),
            Some(returned_attempt.as_str()),
            "committed deferred attribution must match returned attempt_id"
        );
        assert_eq!(
            terminal.turn_origin,
            Some(crate::terminal::TurnOrigin::Other)
        );
    }

    #[tokio::test]
    async fn agy_prompt_fails_safe_when_proactive_feedback_survey_does_not_clear() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                100, 24, 0, b"", 8,
            );
        runtime.test_process_pty_bytes(
            b"\x1b[?2004h\x1b[2J\x1b[H\
               How's the CLI experience so far? Help us improve:\r\n\
               [1] Good  [2] Fine  [3] Bad  [0] Skip\r\n\r\n\
              esc to cancel\r\n",
        );
        app.state.insert_test_runtime(pane_id, runtime);

        let response = start_deferred_agent_prompt(
            &mut app,
            "req-survey-stuck",
            AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "never paste into stuck survey".into(),
                wait: None,
            },
        )
        .recv_timeout(Duration::from_secs(5))
        .expect("agent prompt responds after survey dismiss timeout");
        let err: crate::api::schema::ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(err.error.code, "agent_prompt_failed");
        assert!(err.error.message.contains("proactive feedback survey"));
        assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"0"));
        assert!(
            rx.try_recv().is_err(),
            "must NOT paste prompt or Enter when survey did not clear"
        );
    }

    #[tokio::test]
    async fn agy_prompt_fails_safe_when_dismissing_survey_reveals_blocked_dialog() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                100, 24, 0, b"", 8,
            );
        runtime.test_process_pty_bytes(
            b"\x1b[?2004h\x1b[2J\x1b[H\
               How's the CLI experience so far? Help us improve:\r\n\
               [1] Good  [2] Fine  [3] Bad  [0] Skip\r\n\r\n\
              esc to cancel\r\n",
        );
        app.state.insert_test_runtime(pane_id, runtime);

        let (respond_tx, respond_rx) = std::sync::mpsc::channel();
        assert!(app.handle_deferred_agent_api_request(
            crate::api::schema::Request {
                id: "req-survey-blocked".into(),
                method: crate::api::schema::Method::AgentPrompt(AgentPromptParams {
                    input_source: None,
                    guest_prompt: None,
                    expected_occupant: None,
                    target: "reviewer".into(),
                    text: "do not paste into ask dialog".into(),
                    wait: None,
                }),
            },
            respond_tx,
        ));
        assert_eq!(rx.recv().await.unwrap(), Bytes::from_static(b"0"));

        // Dismissing the survey reveals an underlying question prompt.
        app.lookup_runtime_sender(0, pane_id)
            .unwrap()
            .test_process_pty_bytes(
                b"\x1b[2J\x1b[H\
                  Question 1/1: Proceed?\r\n\
                  > 1. Yes\r\n\
                    2. No\r\n\
                  \xe2\x86\x91/\xe2\x86\x93 Navigate \xc2\xb7 enter Select \xc2\xb7 esc Skip\r\n\
                  esc to cancel\r\n",
            );

        let response = respond_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("prompt response");
        let err: crate::api::schema::ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(err.error.code, "agent_blocked");
        assert!(
            rx.try_recv().is_err(),
            "must NOT paste prompt into newly revealed blocked dialog"
        );
    }

    #[tokio::test]
    async fn agy_prompt_refuses_blank_frame_and_write_in_editor_after_survey_dismissal() {
        for (case_name, after_bytes) in [
            ("blank_frame", b"\x1b[2J\x1b[H".as_slice()),
            (
                "write_in_editor_without_footer",
                b"\x1b[2J\x1b[H\
                  Question 1/1: Name?\r\n\
                    1. Alpha\r\n\
                  > 2. Write-in...\r\n\
                  Your answer:\r\n\
                  > \r\n"
                    .as_slice(),
            ),
        ] {
            let mut app = app_with_agent();
            let pane_id = app.state.workspaces[0].tabs[0].root_pane;
            let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
                .attached_terminal_id
                .clone();
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_agent_name("reviewer".into());
            terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
            let (runtime, mut rx) =
                crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                    100, 24, 0, b"", 8,
                );
            runtime.test_process_pty_bytes(
                b"\x1b[?2004h\x1b[2J\x1b[H\
                   How's the CLI experience so far? Help us improve:\r\n\
                   [1] Good  [2] Fine  [3] Bad  [0] Skip\r\n\r\n\
                  esc to cancel\r\n",
            );
            app.state.insert_test_runtime(pane_id, runtime);

            let (respond_tx, respond_rx) = std::sync::mpsc::channel();
            assert!(app.handle_deferred_agent_api_request(
                crate::api::schema::Request {
                    id: format!("req-{case_name}"),
                    method: crate::api::schema::Method::AgentPrompt(AgentPromptParams {
                        input_source: None,
                        guest_prompt: None,
                        expected_occupant: None,
                        target: "reviewer".into(),
                        text: "never paste into unverified screen".into(),
                        wait: None,
                    }),
                },
                respond_tx,
            ));
            assert_eq!(rx.recv().await.unwrap(), Bytes::from_static(b"0"));

            app.lookup_runtime_sender(0, pane_id)
                .unwrap()
                .test_process_pty_bytes(after_bytes);

            let response = respond_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("prompt response");
            assert!(
                response.contains("\"error\""),
                "{case_name}: must fail closed instead of pasting into {case_name}: {response}"
            );
            assert!(
                rx.try_recv().is_err(),
                "{case_name}: must NOT paste prompt or Enter when composer is not positively identified"
            );
        }
    }

    #[tokio::test]
    async fn agy_prompt_failed_survey_defer_preserves_running_turn_origin_and_composer_authorship()
    {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
        terminal.record_input_origin(crate::terminal::TurnOrigin::Other);
        terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Working);
        assert_eq!(
            terminal.turn_origin,
            Some(crate::terminal::TurnOrigin::Other)
        );
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                100, 24, 0, b"", 8,
            );
        runtime.test_process_pty_bytes(
            b"\x1b[?2004h\x1b[2J\x1b[H\
               How's the CLI experience so far? Help us improve:\r\n\
               [1] Good  [2] Fine  [3] Bad  [0] Skip\r\n\r\n\
              esc to cancel\r\n",
        );
        app.state.insert_test_runtime(pane_id, runtime);

        let response = start_deferred_agent_prompt(
            &mut app,
            "req-owner-failed-defer",
            AgentPromptParams {
                input_source: Some(crate::api::schema::InputSource::App),
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "owner prompt that never writes".into(),
                wait: None,
            },
        )
        .recv_timeout(Duration::from_secs(5))
        .expect("prompt response");
        assert!(response.contains("\"error\""), "{response}");
        assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"0"));
        assert!(rx.try_recv().is_err());

        while let Ok(event) = app.event_rx.try_recv() {
            app.handle_internal_event(event);
        }

        let terminal = &app.state.terminals[&terminal_id];
        assert_eq!(
            terminal.turn_origin,
            Some(crate::terminal::TurnOrigin::Other),
            "failed survey defer must NOT relabel another caller's running turn as Mine"
        );
        assert!(
            terminal.composer_write.is_none(),
            "failed survey defer must NOT stamp composer authorship before prompt writes"
        );
        let info = app.agent_info(0, pane_id).expect("agent info");
        assert!(
            info.composer.author.is_none(),
            "failed survey defer must NOT report ApiClient composer author"
        );
    }

    #[tokio::test]
    async fn agy_prompt_waits_past_transient_blank_frame_until_stable_composer_appears() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                100, 24, 0, b"", 8,
            );
        runtime.test_process_pty_bytes(
            b"\x1b[?2004h\x1b[2J\x1b[H\
               How's the CLI experience so far? Help us improve:\r\n\
               [1] Good  [2] Fine  [3] Bad  [0] Skip\r\n\r\n\
              esc to cancel\r\n",
        );
        app.state.insert_test_runtime(pane_id, runtime);

        let (respond_tx, respond_rx) = std::sync::mpsc::channel();
        assert!(app.handle_deferred_agent_api_request(
            crate::api::schema::Request {
                id: "req-transient-blank".into(),
                method: crate::api::schema::Method::AgentPrompt(AgentPromptParams {
                    input_source: Some(crate::api::schema::InputSource::App),
                    guest_prompt: None,
                    expected_occupant: None,
                    target: "reviewer".into(),
                    text: "wait for real composer".into(),
                    wait: None,
                }),
            },
            respond_tx,
        ));
        assert_eq!(rx.recv().await.unwrap(), Bytes::from_static(b"0"));

        // First transition to a blank redraw; prompt must NOT paste yet.
        app.lookup_runtime_sender(0, pane_id)
            .unwrap()
            .test_process_pty_bytes(b"\x1b[2J\x1b[H");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            rx.try_recv().is_err(),
            "must wait through transient blank redraw instead of pasting prematurely"
        );

        // Now render the real bordered agy composer (cursor at prompt row col 2);
        // prompt must submit and commit attribution.
        app.lookup_runtime_sender(0, pane_id)
            .unwrap()
            .test_process_pty_bytes(
                b"\x1b[2J\x1b[H\
                  \xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\r\n\
                  > Accept-edits mode: file edits auto-approved (shift+tab to cycle)\r\n\
                  \xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\r\n\
                  ? for shortcuts\x1b[2;3H",
            );

        let response = respond_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("prompt response");
        assert!(response.contains("\"result\""), "{response}");
        assert_eq!(
            rx.recv().await.unwrap(),
            Bytes::from_static(b"\x1b[200~wait for real composer\x1b[201~")
        );
        assert_eq!(rx.recv().await.unwrap(), Bytes::from_static(b"\r"));
        while let Ok(event) = app.event_rx.try_recv() {
            app.handle_internal_event(event);
        }
        assert_eq!(
            app.state.terminals[&terminal_id].turn_origin,
            Some(crate::terminal::TurnOrigin::Mine)
        );
    }

    #[tokio::test]
    async fn pre_text_guard_withholds_paste_and_zero_dismiss_at_pty_boundary() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80, 24, 0, b"", 4,
            );
        let watch = Arc::new(crate::terminal::PromptSubmitWatch::default());
        let allowed = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&allowed);
        let completion = runtime
            .queue_user_input_submission_guarded(
                Bytes::from_static(b"\x1b[200~must not paste\x1b[201~"),
                Bytes::from_static(b"\r"),
                AGENT_PROMPT_SUBMIT_DELAY,
                None,
                Some(crate::pty::actor::SubmissionGuard {
                    before_text: Some(Arc::new(move || flag.load(Ordering::SeqCst))),
                    on_first_byte_written: None,
                    occupant_unchanged: Arc::new(|| true),
                    watch: Some(Arc::clone(&watch)),
                }),
            )
            .expect("submission should queue");
        let ack = completion
            .recv_timeout(Duration::from_secs(1))
            .expect("submission should reply");
        assert!(!ack.text_written);
        assert!(ack.write_seq.is_none());
        let err = ack
            .result
            .expect_err("failing before_text guard must withhold paste");
        assert_eq!(err.kind(), crate::pty::actor::SUBMISSION_TEXT_UNWRITTEN);
        assert!(watch.abandoned.load(Ordering::SeqCst));
        assert!(
            rx.try_recv().is_err(),
            "failing before_text guard must write ZERO bytes to the PTY"
        );
    }

    #[tokio::test]
    async fn late_prompt_attribution_with_older_write_seq_cannot_overwrite_newer_prompt() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
        let (runtime, _rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                100, 24, 0, b"", 8,
            );
        app.state.insert_test_runtime(pane_id, runtime);

        // Prompt 1 wrote at write_seq = older_seq, then Prompt 2 wrote at newer_seq.
        let older_seq = crate::pty::actor::next_pty_write_seq();
        let newer_seq = crate::pty::actor::next_pty_write_seq();
        let newer_watch = std::sync::Arc::new(crate::terminal::PromptSubmitWatch::default());
        app.handle_prompt_attribution_committed(
            terminal_id.as_str(),
            None,
            newer_seq,
            "cmp-newer-prompt".into(),
            20,
            crate::terminal::TurnOrigin::Mine,
            std::sync::Arc::clone(&newer_watch),
        );

        // Older deferred prompt (prompt 1) delivers its late attribution afterward.
        let older_watch = std::sync::Arc::new(crate::terminal::PromptSubmitWatch::default());
        older_watch
            .abandoned
            .store(true, std::sync::atomic::Ordering::SeqCst);
        app.handle_prompt_attribution_committed(
            terminal_id.as_str(),
            None,
            older_seq,
            "cmp-older-stale".into(),
            10,
            crate::terminal::TurnOrigin::Other,
            older_watch,
        );

        let terminal = &app.state.terminals[&terminal_id];
        assert_eq!(
            terminal
                .composer_write
                .as_ref()
                .map(|w| w.attempt_id.as_str()),
            Some("cmp-newer-prompt"),
            "late older deferred attribution must NOT overwrite newer prompt's attempt_id"
        );
        assert_eq!(
            terminal.turn_origin,
            Some(crate::terminal::TurnOrigin::Mine),
            "late older deferred attribution must NOT overwrite newer prompt's turn_origin"
        );
        assert!(
            std::sync::Arc::ptr_eq(
                terminal.prompt_submit_abandoned.as_ref().unwrap(),
                &newer_watch
            ),
            "late older attribution must NOT replace newer prompt's watch"
        );
        assert!(!terminal.displaced_submit_unknown);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn buffered_agent_prompt_cannot_overwrite_subsequent_pane_send_text_attribution() {
        use std::io::Read;
        use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
        use std::os::unix::net::UnixStream;
        use std::time::Instant;

        let (actor_socket, mut peer) = UnixStream::pair().expect("socket pair");
        actor_socket
            .set_nonblocking(true)
            .expect("actor socket nonblocking");
        peer.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("peer read timeout");
        let owned = unsafe { OwnedFd::from_raw_fd(actor_socket.into_raw_fd()) };
        let actor = crate::pty::actor::PtyIoActor::spawn(crate::pty::actor::PtyIoActorConfig {
            pane_id: 1,
            master_fd: owned,
            initially_quiesced: false,
            on_read: Box::new(|_| crate::pty::actor::PtyReadResult {
                terminal_responses: Vec::new(),
            }),
            on_reader_exit: None,
        })
        .expect("spawn unix pty actor");

        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let public_pane_id = app.public_pane_id(0, pane_id).expect("public pane id");
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);

        let runtime = crate::terminal::TerminalRuntime::test_with_actor(actor);
        runtime.test_process_pty_bytes(
            b"\x1b[?2004h\x1b[2J\x1b[H\
              \xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\r\n\
              > \r\n\
              \xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\r\n\
              ? for shortcuts\r\n",
        );
        // Pre-fill the socket send buffer so agent.prompt A buffers behind it!
        let filler = Bytes::from(vec![b'F'; 64 * 1024]);
        let mut total_filler = 0usize;
        for _ in 0..32 {
            runtime
                .try_send_bytes(filler.clone())
                .expect("queue filler");
            total_filler += filler.len();
        }
        app.state.insert_test_runtime(pane_id, runtime);
        std::thread::sleep(Duration::from_millis(50));

        // Enqueue agent.prompt A (origin: Other) while socket buffer is full.
        let reply_a = start_deferred_agent_prompt(
            &mut app,
            "req-prompt-a",
            AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "PROMPT_A".into(),
                wait: None,
            },
        );
        std::thread::sleep(Duration::from_millis(30));

        // Enqueue pane.send_text B (origin: App/Mine, source: Api) BEHIND buffered A.
        let reply_b = app.handle_pane_send_text(
            "req-send-b".into(),
            crate::api::schema::PaneSendTextParams {
                pane_id: public_pane_id,
                text: "USER_B".into(),
                bracketed: false,
                input_source: Some(crate::api::schema::InputSource::App),
            },
        );
        assert!(reply_b.contains("\"ok\""), "{reply_b}");

        // Drain the peer socket on a helper thread so A then B write in order.
        let drain_thread = std::thread::spawn(move || {
            let mut received = Vec::new();
            let mut buf = [0u8; 32 * 1024];
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                match peer.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        received.extend_from_slice(&buf[..n]);
                        if received.len() >= total_filler
                            && received[total_filler..].windows(6).any(|w| w == b"USER_B")
                        {
                            break;
                        }
                    }
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        break;
                    }
                    Err(e) => panic!("peer read error: {e}"),
                }
            }
            received
        });

        let response_a = reply_a
            .recv_timeout(Duration::from_secs(5))
            .expect("agent.prompt A completes once socket drains");
        assert!(response_a.contains("\"agent\""), "{response_a}");

        let received = drain_thread.join().expect("drain thread");
        assert!(received.len() > total_filler);
        let tail = &received[total_filler..];
        let pos_a = tail
            .windows(8)
            .position(|w| w == b"PROMPT_A")
            .expect("PROMPT_A written to peer");
        let pos_b = tail
            .windows(6)
            .position(|w| w == b"USER_B")
            .expect("USER_B written to peer");
        assert!(
            pos_a < pos_b,
            "A must write to PTY before B (pos_a={pos_a}, pos_b={pos_b})"
        );

        // Pump all retained byte-0 attribution completions for A and B
        // and verify A's writer write_seq < B's writer write_seq.
        std::thread::sleep(Duration::from_millis(40));
        let mut seq_a = None;
        let mut seq_b = None;
        for entry in app.byte_zero_attribution_queue.drain_up_to(u64::MAX) {
            match &entry.payload {
                crate::app::creation::ByteZeroAttributionPayload::Prompt { .. } => {
                    seq_a = Some(entry.write_seq);
                }
                crate::app::creation::ByteZeroAttributionPayload::Ordinary { .. } => {
                    seq_b = Some(entry.write_seq);
                }
            }
            match entry.payload {
                crate::app::creation::ByteZeroAttributionPayload::Prompt {
                    terminal_id,
                    runtime_epoch,
                    attempt_id,
                    baseline_content_seq,
                    origin,
                    submit_watch,
                } => app.handle_prompt_attribution_committed(
                    terminal_id.as_str(),
                    Some(runtime_epoch),
                    entry.write_seq,
                    attempt_id,
                    baseline_content_seq,
                    origin,
                    submit_watch,
                ),
                crate::app::creation::ByteZeroAttributionPayload::Ordinary {
                    terminal_id,
                    runtime_epoch,
                    direct_handle,
                    composer_write,
                    origins,
                    _receipt_permit: _,
                } => {
                    let (origin_buf, origin_len) = origins.to_origins();
                    app.handle_input_attribution_committed(
                        terminal_id.as_str(),
                        runtime_epoch,
                        direct_handle.as_ref(),
                        entry.write_seq,
                        composer_write,
                        &origin_buf[..origin_len],
                    );
                }
            }
        }
        app.drain_all_internal_events();
        let seq_a = seq_a.expect("agent.prompt A emitted Prompt attribution");
        let seq_b = seq_b.expect("pane.send_text B emitted Ordinary attribution");
        assert!(
            seq_a < seq_b,
            "buffered agent.prompt A must receive an earlier writer write_seq than subsequent pane.send_text B ({seq_a} < {seq_b})"
        );

        let terminal = &app.state.terminals[&terminal_id];
        assert_eq!(terminal.last_prompt_write_seq, seq_b);
        assert_eq!(
            terminal.composer_write.as_ref().map(|w| w.source),
            Some(crate::terminal::ComposerInputSource::Api),
            "later pane.send_text B must own composer_write (buffered agent.prompt A must NOT overwrite B!)"
        );
        assert_eq!(
            terminal.turn_origin,
            Some(crate::terminal::TurnOrigin::Mine),
            "later pane.send_text B (App/Mine) must own turn_origin (buffered agent.prompt A must NOT overwrite B!)"
        );
    }

    #[tokio::test]
    async fn survey_dismissal_timeout_holds_dedup_permit_until_blocked_writer_settles() {
        // Repro for Finding #7: when the survey dismissal writer is blocked past
        // the caller's deadline (`recv_timeout` -> Timeout), the deduplication
        // permit must STAY held (`in_flight == true`) until the writer actually
        // settles, preventing a retry from acquiring a second permit and sending
        // a duplicate `0`.
        let dismiss_state = std::sync::Arc::new(std::sync::Mutex::new(
            crate::terminal::AgySurveyDismissState::default(),
        ));
        let permit = AgySurveyDismissPermit::try_acquire(
            std::sync::Arc::clone(&dismiss_state),
            std::time::Instant::now(),
        )
        .expect("initial permit acquired");

        let (pty_tx, _pty_rx) = tokio::sync::mpsc::channel::<Bytes>(4);
        let alive = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let input = crate::pane::DirectInputHandle::test_from_channel(pty_tx, alive);

        // Queue a first blocking submission on the TestChannelIo worker so the
        // dismissal submission waits behind it past the caller's short deadline.
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = std::sync::Mutex::new(release_rx);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let _blocker_rx = input
            .queue_user_input_submission_guarded(
                Bytes::from_static(b"hold"),
                Bytes::new(),
                Duration::ZERO,
                None,
                Some(crate::pty::actor::SubmissionGuard {
                    before_text: Some(std::sync::Arc::new(move || {
                        let _ = entered_tx.send(());
                        let _ = release_rx
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .recv_timeout(Duration::from_secs(2));
                        true
                    })),
                    on_first_byte_written: None,
                    occupant_unchanged: std::sync::Arc::new(|| true),
                    watch: None,
                }),
            )
            .expect("queue blocker");
        entered_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("worker entered blocker");

        let survey_frame = crate::pane::TerminalComposerFrame {
            screen: "How's the CLI experience so far? Help us improve:\n[1] Good  [2] Fine  [3] Bad  [0] Skip\n".into(),
            cursor: None,
            frame_stable: true,
        };
        let sample_composer: ComposerFrameSampler =
            std::sync::Arc::new(move || (survey_frame.clone(), 1));
        let submit_watch = std::sync::Arc::new(crate::terminal::PromptSubmitWatch::default());
        let (event_tx, _event_rx) = crate::events::app_event_channel(8);
        let attribution = PromptAttributionState::new(
            "term-dismiss-timeout".into(),
            1,
            Agent::Antigravity,
            "cmp-dismiss-timeout".into(),
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1)),
            crate::terminal::TurnOrigin::Mine,
            std::sync::Arc::clone(&submit_watch),
            false,
            std::sync::Arc::clone(&sample_composer),
            input.clone(),
            crate::app::creation::ByteZeroAttributionQueue::new(),
            event_tx,
        );

        let deferred = DeferredAgySurveySubmit {
            dismiss: Some((Bytes::from_static(b"0"), permit)),
            input,
            sample_composer,
            occupant_check: std::sync::Arc::new(|| true),
            folder_scope_check: None,
            pre_enter_baseline: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1)),
            submit_watch,
            attribution,
            text: Bytes::from_static(b"hello"),
            enter: Bytes::from_static(b"\r"),
            submit_delay: Duration::ZERO,
            submit_deadline: Some(std::time::Instant::now() + Duration::from_millis(40)),
            guard: crate::pty::actor::SubmissionGuard {
                before_text: Some(std::sync::Arc::new(|| true)),
                on_first_byte_written: None,
                occupant_unchanged: std::sync::Arc::new(|| true),
                watch: None,
            },
            target: "reviewer".into(),
        };

        let result = wait_for_agy_survey_clear_and_submit(deferred);
        match result {
            PromptWaitResult::Error { code, .. } => assert_eq!(code, "timeout"),
            PromptWaitResult::Completion { .. } => panic!("expected timeout while writer blocked"),
        }

        // While the writer is STILL blocked on `blocker`, a retry MUST NOT acquire a second permit!
        assert!(
            AgySurveyDismissPermit::try_acquire(
                std::sync::Arc::clone(&dismiss_state),
                std::time::Instant::now()
            )
            .is_none(),
            "dedup permit must stay held while blocked dismissal write has not settled"
        );

        // Release the blocked worker; the expired dismissal drops its guard and settles cleanly.
        release_tx.send(()).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        loop {
            if let Some(next_permit) = AgySurveyDismissPermit::try_acquire(
                std::sync::Arc::clone(&dismiss_state),
                std::time::Instant::now(),
            ) {
                drop(next_permit);
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "dedup permit must release once the blocked writer actually settles"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[tokio::test]
    async fn ordinary_guarded_rejected_prompt_does_not_corrupt_attribution() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
        terminal.record_input_origin(crate::terminal::TurnOrigin::Other);
        terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Working);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                100, 24, 0, b"", 8,
            );
        // Active write-in dialog (no survey!) -> takes ordinary path, rejected by before_text!
        runtime.test_process_pty_bytes(
            b"\x1b[?2004h\x1b[2J\x1b[H\
              Question 1/1: Notes?\r\n\
                1. Alpha\r\n\
              > 2. Write-in...\r\n\
              Your answer:\r\n\
              > \r\n",
        );
        app.state.insert_test_runtime(pane_id, runtime);

        let response = run_deferred_agent_prompt(
            &mut app,
            "req-ordinary-rejected",
            AgentPromptParams {
                input_source: Some(crate::api::schema::InputSource::App),
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "must not attribute".into(),
                wait: None,
            },
        );
        assert!(response.contains("\"error\""), "{response}");
        assert!(rx.try_recv().is_err(), "zero bytes written");
        let terminal = &app.state.terminals[&terminal_id];
        assert_eq!(
            terminal.turn_origin,
            Some(crate::terminal::TurnOrigin::Other),
            "ordinary guarded rejection must NOT overwrite running turn_origin"
        );
        assert!(
            terminal.composer_write.is_none(),
            "ordinary guarded rejection must NOT stamp composer_write"
        );
        let info = app.agent_info(0, pane_id).expect("agent info");
        assert!(
            !info.composer.submit_abandoned,
            "ordinary guarded rejection with 0 bytes written must NOT set submit_abandoned"
        );
    }

    #[tokio::test]
    async fn deferred_survey_prompt_response_clears_stale_prior_submit_abandoned() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
        // Simulate an earlier abandoned prompt on this pane so the pre-survey
        // snapshot carries `submit_abandoned == true`.
        let old_watch = std::sync::Arc::new(crate::terminal::PromptSubmitWatch::default());
        old_watch
            .abandoned
            .store(true, std::sync::atomic::Ordering::SeqCst);
        terminal.record_prompt_submit_watch(old_watch);

        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                100, 24, 0, b"", 8,
            );
        runtime.test_process_pty_bytes(
            b"\x1b[?2004h\x1b[2J\x1b[H\
               How's the CLI experience so far? Help us improve:\r\n\
               [1] Good  [2] Fine  [3] Bad  [0] Skip\r\n\r\n\
              esc to cancel\r\n",
        );
        app.state.insert_test_runtime(pane_id, runtime);
        assert!(
            app.agent_info(0, pane_id)
                .unwrap()
                .composer
                .submit_abandoned,
            "precondition: pre-survey snapshot has stale submit_abandoned=true"
        );

        let response_rx = start_deferred_agent_prompt(
            &mut app,
            "req-fresh-deferred",
            AgentPromptParams {
                input_source: Some(crate::api::schema::InputSource::App),
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "fresh prompt".into(),
                wait: None,
            },
        );
        assert_eq!(rx.recv().await.unwrap(), Bytes::from_static(b"0"));

        // Clear the survey to a ready composer.
        app.lookup_runtime_sender(0, pane_id)
            .unwrap()
            .test_process_pty_bytes(
                b"\x1b[2J\x1b[H\
                  \xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\r\n\
                  > \r\n\
                  \xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\r\n\
                  ? for shortcuts\x1b[2;3H",
            );

        let response = response_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("prompt response");
        let success: SuccessResponse = serde_json::from_str(&response).expect(&response);
        let ResponseResult::AgentPrompted { agent, .. } = success.result else {
            panic!("expected AgentPrompted: {response}");
        };
        assert!(
            !agent.composer.submit_abandoned,
            "deferred AgentPrompted response must NOT retain stale submit_abandoned=true: {:?}",
            agent.composer
        );
        assert!(agent.composer.attempt_id.is_some());
        assert_eq!(
            agent.composer.evidence.provenance,
            crate::api::schema::ComposerProvenance::AgentPrompt
        );
        assert_eq!(
            agent.composer.author,
            Some(crate::api::schema::ComposerAuthor::ApiClient)
        );
    }

    #[test]
    fn post_survey_readiness_vetoes_active_attachment_picker_and_cursor_conflict() {
        let with_picker = crate::pane::TerminalComposerFrame {
            screen: "\
────────────────────────────────────────────────────
> @Cargo
────────────────────────────────────────────────────
> Cargo.lock    File
  Cargo.toml    File
  ↑/↓ Navigate · enter Select · tab Complete
? for shortcuts
"
            .into(),
            cursor: Some(crate::pane::TerminalCursorState {
                x: 8,
                y: 1,
                visible: true,
                shape: 0,
            }),
            frame_stable: true,
        };
        // Draft observation for --wait MUST still detect Text/Draft while picker is open.
        let obs = crate::detect::manifest::composer_visual_observation(
            Agent::Antigravity,
            &with_picker.screen,
            with_picker.cursor,
            true,
            10,
        );
        assert_eq!(obs.region, crate::terminal::ComposerRegionObservation::Text);
        assert_eq!(
            obs.cursor,
            crate::terminal::ComposerCursorObservation::Draft
        );
        // Post-survey readiness gate MUST veto the open picker!
        assert_eq!(
            classify_agy_post_survey_screen(&with_picker, 10),
            AgyPostSurveyScreenState::NotReady,
            "post-survey readiness must veto composer underneath an active attachment picker"
        );

        // Cursor outside composer / conflict MUST also be vetoed by post-survey readiness.
        let cursor_conflict = crate::pane::TerminalComposerFrame {
            screen: "\
────────────────────────────────────────────────────
> some draft
────────────────────────────────────────────────────
? for shortcuts
"
            .into(),
            cursor: Some(crate::pane::TerminalCursorState {
                x: 0,
                y: 3,
                visible: true,
                shape: 0,
            }),
            frame_stable: true,
        };
        assert_eq!(
            classify_agy_post_survey_screen(&cursor_conflict, 11),
            AgyPostSurveyScreenState::NotReady,
            "post-survey readiness must veto cursor conflict"
        );
    }

    #[tokio::test]
    async fn agy_survey_dismiss_zero_withheld_when_survey_closes_before_write_and_does_not_start_cooldown(
    ) {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
        let dismiss_state = std::sync::Arc::clone(&terminal.agy_survey_dismiss);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                100, 24, 0, b"", 8,
            );
        // Screen ALREADY transitioned back to the normal composer before the
        // `0` dismiss write drains at the PTY boundary.
        runtime.test_process_pty_bytes(
            b"\x1b[?2004h\x1b[2J\x1b[H\
              \xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\r\n\
              > \r\n\
              \xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\r\n\
              ? for shortcuts\r\n",
        );
        let input = runtime.direct_input_handle();
        let sample_composer: ComposerFrameSampler =
            std::sync::Arc::from(runtime.composer_frame_sampler());
        let occupant_check: std::sync::Arc<dyn Fn() -> bool + Send + Sync> =
            std::sync::Arc::new(|| true);
        let pre_enter_baseline = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let submit_watch = std::sync::Arc::new(crate::terminal::PromptSubmitWatch::default());
        let permit = AgySurveyDismissPermit::try_acquire(
            std::sync::Arc::clone(&dismiss_state),
            std::time::Instant::now(),
        )
        .expect("acquire dismiss permit");
        let before_sample = std::sync::Arc::clone(&sample_composer);
        let attribution = PromptAttributionState::new(
            terminal_id.to_string(),
            runtime.epoch(),
            Agent::Antigravity,
            crate::terminal::fresh_composer_attempt_id(),
            std::sync::Arc::clone(&pre_enter_baseline),
            crate::terminal::TurnOrigin::Other,
            std::sync::Arc::clone(&submit_watch),
            false,
            std::sync::Arc::clone(&sample_composer),
            input.clone(),
            std::sync::Arc::clone(&app.byte_zero_attribution_queue),
            app.event_tx.clone(),
        );
        let guard = crate::pty::actor::SubmissionGuard {
            before_text: Some(std::sync::Arc::new(move || {
                let (frame, seq) = before_sample();
                classify_agy_post_survey_screen(&frame, seq)
                    == AgyPostSurveyScreenState::ComposerReady
            })),
            on_first_byte_written: Some(attribution.first_byte_hook()),
            occupant_unchanged: std::sync::Arc::clone(&occupant_check),
            watch: Some(std::sync::Arc::clone(&submit_watch)),
        };

        let deferred = DeferredAgySurveySubmit {
            dismiss: Some((Bytes::from_static(b"0"), permit)),
            input,
            sample_composer,
            occupant_check,
            folder_scope_check: None,
            pre_enter_baseline,
            submit_watch,
            attribution,
            text: Bytes::from_static(b"\x1b[200~hello\x1b[201~"),
            enter: Bytes::from_static(b"\r"),
            submit_delay: Duration::from_millis(10),
            submit_deadline: None,
            guard,
            target: "reviewer".into(),
        };
        let result = wait_for_agy_survey_clear_and_submit(deferred);
        assert!(matches!(
            result,
            PromptWaitResult::Completion {
                result: Ok(ref ack),
                ..
            } if ack.result.is_ok() && ack.text_written && ack.write_seq.is_some()
        ));
        // First bytes MUST be the prompt itself — `0` was withheld at the PTY boundary!
        assert_eq!(
            rx.recv().await.unwrap(),
            Bytes::from_static(b"\x1b[200~hello\x1b[201~")
        );
        assert_eq!(rx.recv().await.unwrap(), Bytes::from_static(b"\r"));
        // Because `0` was NOT delivered, cooldown must NOT have been started!
        let state = dismiss_state.lock().unwrap();
        assert!(!state.in_flight);
        assert!(
            state.last_delivered_at.is_none(),
            "cooldown must only start on acknowledged 0 delivery"
        );
    }

    /// [7] P1: Removing an Antigravity agent from a shared folder after survey
    /// dismissal starts but before the composer becomes ready MUST abort the
    /// deferred prompt with `guest_forbidden` without writing prompt text.
    #[cfg(unix)]
    #[tokio::test]
    async fn agy_survey_deferred_prompt_aborts_when_agent_removed_from_folder() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
        let dismiss_state = std::sync::Arc::clone(&terminal.agy_survey_dismiss);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                100, 24, 0, b"", 8,
            );
        let input = runtime.direct_input_handle();
        let survey_screen = "\
────────────────────────────────────────────────────
How is Antigravity doing this session? (optional)
1: Bad  2: Fine  3: Good  0: Dismiss
────────────────────────────────────────────────────
";
        let composer_screen = "\
────────────────────────────────────────────────────
>
────────────────────────────────────────────────────
? for shortcuts
";
        let polls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let in_folder = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let polls_for_sample = std::sync::Arc::clone(&polls);
        let in_folder_for_sample = std::sync::Arc::clone(&in_folder);
        let sample_composer: ComposerFrameSampler = std::sync::Arc::new(move || {
            let n = polls_for_sample.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                // First sample (inside dismiss guard): survey still open.
                (
                    crate::pane::TerminalComposerFrame {
                        screen: survey_screen.into(),
                        cursor: None,
                        frame_stable: true,
                    },
                    1,
                )
            } else {
                // Owner removes agent from folder right as composer becomes ready!
                in_folder_for_sample.store(false, std::sync::atomic::Ordering::SeqCst);
                (
                    crate::pane::TerminalComposerFrame {
                        screen: composer_screen.into(),
                        cursor: Some(crate::pane::TerminalCursorState {
                            x: 2,
                            y: 1,
                            visible: true,
                            shape: 0,
                        }),
                        frame_stable: true,
                    },
                    2,
                )
            }
        });
        let permit =
            AgySurveyDismissPermit::try_acquire(dismiss_state, std::time::Instant::now()).unwrap();
        let pre_enter_baseline = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1));
        let submit_watch = std::sync::Arc::new(crate::terminal::PromptSubmitWatch::default());
        let occupant_check: std::sync::Arc<dyn Fn() -> bool + Send + Sync> =
            std::sync::Arc::new(|| true);
        let in_folder_for_scope = std::sync::Arc::clone(&in_folder);
        let folder_scope_check: std::sync::Arc<dyn Fn() -> bool + Send + Sync> =
            std::sync::Arc::new(move || {
                in_folder_for_scope.load(std::sync::atomic::Ordering::SeqCst)
            });
        let attribution = PromptAttributionState::new(
            terminal_id.to_string(),
            runtime.epoch(),
            crate::detect::Agent::Antigravity,
            crate::terminal::fresh_composer_attempt_id(),
            std::sync::Arc::clone(&pre_enter_baseline),
            crate::terminal::TurnOrigin::Other,
            std::sync::Arc::clone(&submit_watch),
            false,
            std::sync::Arc::clone(&sample_composer),
            input.clone(),
            std::sync::Arc::clone(&app.byte_zero_attribution_queue),
            app.event_tx.clone(),
        );
        let guard_scope = std::sync::Arc::clone(&folder_scope_check);
        let guard = crate::pty::actor::SubmissionGuard {
            before_text: Some(std::sync::Arc::new(move || guard_scope())),
            on_first_byte_written: Some(attribution.first_byte_hook()),
            occupant_unchanged: std::sync::Arc::clone(&folder_scope_check),
            watch: Some(std::sync::Arc::clone(&submit_watch)),
        };

        let deferred = DeferredAgySurveySubmit {
            dismiss: Some((Bytes::from_static(b"0"), permit)),
            input,
            sample_composer,
            occupant_check,
            folder_scope_check: Some(folder_scope_check),
            pre_enter_baseline,
            submit_watch,
            attribution,
            text: Bytes::from_static(b"secret prompt"),
            enter: Bytes::from_static(b"\r"),
            submit_delay: Duration::from_millis(10),
            submit_deadline: None,
            guard,
            target: "reviewer".into(),
        };
        let result = wait_for_agy_survey_clear_and_submit(deferred);
        match result {
            PromptWaitResult::Error { code, .. } => {
                assert_eq!(code, "guest_forbidden");
            }
            PromptWaitResult::Completion { .. } => {
                panic!("prompt must NOT be delivered after agent was removed from folder");
            }
        }
        // Only the survey skip key `0` could have been sent; prompt text MUST NOT appear!
        while let Ok(bytes) = rx.try_recv() {
            assert_eq!(
                bytes,
                Bytes::from_static(b"0"),
                "prompt text must never reach PTY after folder removal: {bytes:?}"
            );
        }
    }

    #[tokio::test]
    async fn agy_survey_caller_deadline_expiry_returns_timeout_across_redraw_and_permit_wait() {
        // Repro for R3 P2 #8: Expiration of the caller's deadline during survey
        // redraw polling OR while waiting on another request's dismiss permit
        // must classify consistently as `timeout` (whereas internal survey cap
        // expiration with no caller deadline returns `agent_prompt_failed`).
        for hold_permit_elsewhere in [false, true] {
            let mut app = app_with_agent();
            let pane_id = app.state.workspaces[0].tabs[0].root_pane;
            let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
                .attached_terminal_id
                .clone();
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_agent_name("reviewer".into());
            terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
            if hold_permit_elsewhere {
                terminal.agy_survey_dismiss.lock().unwrap().in_flight = true;
            }
            let (runtime, mut rx) =
                crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                    100, 24, 0, b"", 8,
                );
            // Survey remains visible throughout the caller's short deadline.
            runtime.test_process_pty_bytes(
                b"\x1b[?2004h\x1b[2J\x1b[H\
                   How's the CLI experience so far? Help us improve:\r\n\
                   [1] Good  [2] Fine  [3] Bad  [0] Skip\r\n",
            );
            app.state.insert_test_runtime(pane_id, runtime);
            // Warm up manifest cache / agent_info before starting the short
            // caller deadline so we exercise redraw polling (after `0` is
            // written) rather than cold-start manifest initialization.
            let _ = app.agent_info(0, pane_id);

            let response = start_deferred_agent_prompt(
                &mut app,
                if hold_permit_elsewhere {
                    "req-survey-permit-caller-timeout"
                } else {
                    "req-survey-redraw-caller-timeout"
                },
                AgentPromptParams {
                    input_source: None,
                    guest_prompt: None,
                    expected_occupant: None,
                    target: "reviewer".into(),
                    text: "hello".into(),
                    wait: Some(crate::api::schema::AgentPromptWaitOptions {
                        until: Vec::new(),
                        timeout_ms: Some(250),
                        submission_deadline: Some(
                            std::time::Instant::now() + Duration::from_millis(250),
                        ),
                    }),
                },
            )
            .recv_timeout(Duration::from_secs(5))
            .expect("agent prompt responds at caller deadline");
            let err: crate::api::schema::ErrorResponse = serde_json::from_str(&response).unwrap();
            assert_eq!(
                err.error.code, "timeout",
                "caller deadline expiry must return timeout (hold_permit_elsewhere={hold_permit_elsewhere}): {response}"
            );
            if hold_permit_elsewhere {
                assert!(
                    rx.try_recv().is_err(),
                    "must not send duplicate 0 when another request holds permit"
                );
            } else {
                assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"0"));
                assert!(
                    rx.try_recv().is_err(),
                    "must not paste prompt after caller deadline expired during redraw polling"
                );
            }
        }
    }

    #[tokio::test]
    async fn agy_prompt_ignores_old_proactive_feedback_survey_in_scrollback() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                100, 24, 0, b"", 8,
            );
        runtime.test_process_pty_bytes(
            b"\x1b[?2004h\x1b[2J\x1b[H\
               How's the CLI experience so far? Help us improve:\r\n\
               [1] Good  [2] Fine  [3] Bad  [0] Skip\r\n\r\n\
              \xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\r\n\
              > \r\n\
              \xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\r\n\
              ? for shortcuts\r\n",
        );
        app.state.insert_test_runtime(pane_id, runtime);

        let response = run_deferred_agent_prompt(
            &mut app,
            "req-scrollback-survey",
            AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "normal prompt".into(),
                wait: None,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(
            success.result,
            ResponseResult::AgentPrompted { .. }
        ));
        // Must NOT send `0`! First bytes must be the pasted prompt directly.
        assert_eq!(
            rx.try_recv().unwrap(),
            Bytes::from_static(b"\x1b[200~normal prompt\x1b[201~")
        );
        assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"\r"));
    }

    #[tokio::test]
    async fn agy_prompt_deduplicates_zero_keypress_across_back_to_back_survey_prompts() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                100, 24, 0, b"", 16,
            );
        runtime.test_process_pty_bytes(
            b"\x1b[?2004h\x1b[2J\x1b[H\
               How's the CLI experience so far? Help us improve:\r\n\
               [1] Good  [2] Fine  [3] Bad  [0] Skip\r\n\r\n\
              esc to cancel\r\n",
        );
        app.state.insert_test_runtime(pane_id, runtime);

        let (tx1, rx1) = std::sync::mpsc::channel();
        let (tx2, rx2) = std::sync::mpsc::channel();
        assert!(app.handle_deferred_agent_api_request(
            crate::api::schema::Request {
                id: "req-survey-1".into(),
                method: crate::api::schema::Method::AgentPrompt(AgentPromptParams {
                    input_source: None,
                    guest_prompt: None,
                    expected_occupant: None,
                    target: "reviewer".into(),
                    text: "first".into(),
                    wait: None,
                }),
            },
            tx1,
        ));
        assert!(app.handle_deferred_agent_api_request(
            crate::api::schema::Request {
                id: "req-survey-2".into(),
                method: crate::api::schema::Method::AgentPrompt(AgentPromptParams {
                    input_source: None,
                    guest_prompt: None,
                    expected_occupant: None,
                    target: "reviewer".into(),
                    text: "second".into(),
                    wait: None,
                }),
            },
            tx2,
        ));

        // Exactly one `0` should be queued, never a duplicate `0`.
        assert_eq!(rx.recv().await.unwrap(), Bytes::from_static(b"0"));
        assert!(
            rx.try_recv().is_err(),
            "second concurrent prompt must not inject a duplicate 0"
        );

        // Clear the survey; both prompts should now submit cleanly.
        app.lookup_runtime_sender(0, pane_id)
            .unwrap()
            .test_process_pty_bytes(
                b"\x1b[2J\x1b[H\
                  \xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\r\n\
                  > \r\n\
                  \xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\r\n\
                  ? for shortcuts\r\n",
            );

        for resp_rx in [rx1, rx2] {
            let response = resp_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let success: SuccessResponse = serde_json::from_str(&response).unwrap();
            assert!(matches!(
                success.result,
                ResponseResult::AgentPrompted { .. }
            ));
        }
    }

    #[tokio::test]
    async fn agy_prompt_prepare_text_seeded_fuzz_400_cases() {
        let (runtime, _rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        let prepare_and_encode = |raw: &str, bracketed: bool| -> String {
            let sanitized = crate::app::api_helpers::SanitizedPromptText::new(raw, bracketed);
            let prepared = prepare_agent_prompt_text(Agent::Antigravity, sanitized);
            let (wire, enter) =
                crate::app::api_helpers::encode_prepared_submission_parts(&runtime, &prepared);
            assert!(!enter.is_empty());
            if bracketed {
                assert!(wire.starts_with(b"\x1b[200~"));
                assert!(wire.ends_with(b"\x1b[201~"));
                let inner = &wire[6..wire.len() - 6];
                assert!(
                    !inner.windows(6).any(|w| w == b"\x1b[201~"),
                    "encoded bracketed payload must never contain an unescaped paste end"
                );
            }
            prepared.as_str().to_owned()
        };

        let mut seed: u64 = 0xA670_BEEF_2026_1209;
        let mut next_u64 = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let prefixes = [
            "",
            "check ",
            "line1\n",
            "please inspect (",
            "path: \"",
            "hello world ",
        ];
        let mentions = [
            "@",
            "@AGENTS",
            "@src/main.rs",
            "foo@bar+@Cargo.toml",
            "foo_@Cargo.toml",
            "foo+@example.org",
            "first.last-@example.org",
            "/plan @Cargo.toml",
            "@Cargo.toml",
            "@日本語",
        ];
        let slash_cmds = ["/compact", "/model", "/plan", "/plan do work", "/help"];
        let emails = [
            "foo@bar.com",
            "alice1@example.org",
            "x9@y.io",
            "café@example.org",
            "@foo@bar",
        ];

        for case in 0..400usize {
            let bracketed = next_u64() % 2 == 0;
            let prefix = prefixes[(next_u64() as usize) % prefixes.len()];
            match next_u64() % 5 {
                // Trailing @-mention -> must pad with one space and become idempotent
                0 => {
                    let mention = mentions[(next_u64() as usize) % mentions.len()];
                    let raw = if bracketed && next_u64() % 3 == 0 {
                        format!("{prefix}{mention}\x1b[201~")
                    } else {
                        format!("{prefix}{mention}")
                    };
                    let prepared = prepare_and_encode(&raw, bracketed);
                    assert!(
                        prepared.ends_with(' '),
                        "case {case}: expected trailing space for {raw:?}, got {prepared:?}"
                    );
                    assert!(
                        !agy_prompt_needs_trailing_space(&prepared),
                        "case {case}: prepared text must be idempotent: {prepared:?}"
                    );
                    assert!(!prepared.contains('\x1b'));
                }
                // Trailing backslash -> must pad with one space and preserve backslash
                1 => {
                    let count = 1 + (next_u64() % 3) as usize;
                    let slashes = "\\".repeat(count);
                    let raw = if bracketed && next_u64() % 3 == 0 {
                        format!("{prefix}cmd {slashes}\x1b[201~")
                    } else {
                        format!("{prefix}cmd {slashes}")
                    };
                    let prepared = prepare_and_encode(&raw, bracketed);
                    assert!(
                        prepared.ends_with(&format!("{slashes} ")),
                        "case {case}: expected preserved backslashes + space for {raw:?}, got {prepared:?}"
                    );
                    assert!(!agy_prompt_needs_trailing_space(&prepared));
                }
                // Legitimate slash commands -> untouched
                2 => {
                    let cmd = slash_cmds[(next_u64() as usize) % slash_cmds.len()];
                    let prepared = prepare_and_encode(cmd, bracketed);
                    assert_eq!(
                        prepared.as_str(),
                        cmd,
                        "case {case}: slash command must not be altered"
                    );
                }
                // Email addresses -> untouched
                3 => {
                    let email = emails[(next_u64() as usize) % emails.len()];
                    let raw = format!("{prefix}{email}");
                    let prepared = prepare_and_encode(&raw, bracketed);
                    assert_eq!(
                        prepared.as_str(),
                        raw,
                        "case {case}: email must not be altered"
                    );
                }
                // Arbitrary randomized tokens -> never panics, always idempotent
                _ => {
                    let alphabet = ['a', ' ', '\n', '@', '\\', '/', '(', ')', '_', '1', '日'];
                    let len = (next_u64() % 24) as usize;
                    let mut raw = String::with_capacity(len);
                    for _ in 0..len {
                        raw.push(alphabet[(next_u64() as usize) % alphabet.len()]);
                    }
                    let prepared = prepare_and_encode(&raw, bracketed);
                    assert!(
                        !agy_prompt_needs_trailing_space(&prepared),
                        "case {case}: prepared output must never still trigger padding: {raw:?} -> {prepared:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn agent_prompt_submit_delay_scales_with_size_and_lines() {
        assert_eq!(
            agent_prompt_submit_delay("short prompt"),
            AGENT_PROMPT_SUBMIT_DELAY
        );
        assert_eq!(
            agent_prompt_submit_delay("one\ntwo\nthree"),
            AGENT_PROMPT_SUBMIT_DELAY
        );
        assert_eq!(
            agent_prompt_submit_delay("one\ntwo\nthree\nfour"),
            Duration::from_millis(350)
        );
        assert_eq!(
            agent_prompt_submit_delay(&"a".repeat(512)),
            Duration::from_millis(350)
        );
        assert_eq!(
            agent_prompt_submit_delay(&"a".repeat(1024)),
            Duration::from_millis(400)
        );
        assert_eq!(
            agent_prompt_submit_delay(&"a".repeat(10_000)),
            AGENT_PROMPT_SUBMIT_DELAY_MAX
        );
    }

    #[tokio::test]
    async fn codex_prompt_flushes_paste_burst_without_bracketed_paste() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Codex), AgentState::Idle);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80, 24, 0, b"", 4,
            );
        app.state.insert_test_runtime(pane_id, runtime);

        let response = run_deferred_agent_prompt(
            &mut app,
            "req-raw-codex",
            AgentPromptParams {
                target: "reviewer".into(),
                text: "A != B".into(),
                wait: None,
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(
            success.result,
            ResponseResult::AgentPrompted { .. }
        ));
        assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"A != B\x1b[C"));
        assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"\r"));

        #[cfg(not(windows))]
        {
            app.lookup_runtime_sender(0, pane_id)
                .unwrap()
                .test_process_pty_bytes(b"\x1b[?2004h");
            let response = run_deferred_agent_prompt(
                &mut app,
                "req-bracketed-codex",
                AgentPromptParams {
                    target: "reviewer".into(),
                    text: "A != B".into(),
                    wait: None,
                    input_source: None,
                    guest_prompt: None,
                    expected_occupant: None,
                },
            );
            let success: SuccessResponse = serde_json::from_str(&response).unwrap();
            assert!(matches!(
                success.result,
                ResponseResult::AgentPrompted { .. }
            ));
            assert_eq!(
                rx.try_recv().unwrap(),
                Bytes::from_static(b"\x1b[200~A != B\x1b[201~")
            );
            assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"\r"));
        }
    }

    /// A guest revoked after the gate admitted its prompt but before the
    /// deferred write reaches the PTY: the writer refuses the text and the
    /// reply says the guest was revoked.
    #[tokio::test]
    async fn revoked_guests_deferred_prompt_writes_nothing() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Codex), AgentState::Idle);
        let (runtime, mut rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(pane_id, runtime);

        let response = run_deferred_agent_prompt(
            &mut app,
            "req-revoked",
            AgentPromptParams {
                target: "reviewer".into(),
                text: "Ana (via HerdrUp): fix the build".into(),
                wait: None,
                input_source: None,
                guest_prompt: Some(crate::api::schema::GuestPromptContext {
                    id: "guest-1".into(),
                    name: "Ana".into(),
                    via: None,
                    raw_text: "fix the build".into(),
                    revoked: crate::api::schema::GuestRevocationCheck::new(|| true),
                }),
                expected_occupant: None,
            },
        );
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(response["error"]["code"], "guest_revoked", "{response}");
        assert!(
            rx.try_recv().is_err(),
            "a revoked guest's prompt must not reach the PTY"
        );
    }

    /// The reply names the refusal the writer actually made: a write withheld
    /// by another guard stays that guard's failure even when the folder scope
    /// is lost before the reply, and a scope refusal stays `guest_forbidden`
    /// even when membership returns before the reply.
    #[tokio::test]
    async fn deferred_prompt_reply_reports_the_writers_own_refusal() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Claude), AgentState::Idle);
        let agent = app.agent_info(0, pane_id).expect("agent info");
        let (runtime, _rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        let input = runtime.direct_input_handle();
        let unwritten = || PromptWaitResult::Completion {
            result: Ok(crate::pty::SubmissionAck::unwritten(
                crate::pty::actor::submission_text_unwritten(&std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "pane state changed before prompt text write",
                )),
            )),
            attribution: Box::new(PromptAttributionState::new(
                terminal_id.to_string(),
                runtime.epoch(),
                Agent::Claude,
                crate::terminal::fresh_composer_attempt_id(),
                std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
                crate::terminal::TurnOrigin::Other,
                std::sync::Arc::new(crate::terminal::PromptSubmitWatch::default()),
                false,
                std::sync::Arc::new(|| {
                    (
                        crate::pane::TerminalComposerFrame {
                            screen: String::new(),
                            cursor: None,
                            frame_stable: true,
                        },
                        0,
                    )
                }),
                input.clone(),
                std::sync::Arc::clone(&app.byte_zero_attribution_queue),
                app.event_tx.clone(),
            )),
        };
        let in_folder = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let scope_member = std::sync::Arc::clone(&in_folder);
        let authority = |member: std::sync::Arc<std::sync::atomic::AtomicBool>| {
            GuestWriteAuthority::new(
                Some(std::sync::Arc::new(move || {
                    member.load(std::sync::atomic::Ordering::SeqCst)
                })),
                None,
            )
            .unwrap()
        };

        // The guest authority allowed the write; another guard withheld it.
        let allowed = authority(scope_member);
        assert!(allowed.check()());
        in_folder.store(false, std::sync::atomic::Ordering::SeqCst);
        let reply: serde_json::Value = serde_json::from_str(&deferred_prompt_response(
            "req-other-guard".into(),
            agent.clone(),
            unwritten(),
            Some(&allowed),
        ))
        .unwrap();
        assert_eq!(reply["error"]["code"], "agent_prompt_failed", "{reply}");

        // The folder scope withheld the write; membership is back by the reply.
        let refused = authority(std::sync::Arc::clone(&in_folder));
        assert!(!refused.check()());
        in_folder.store(true, std::sync::atomic::Ordering::SeqCst);
        let reply: serde_json::Value = serde_json::from_str(&deferred_prompt_response(
            "req-scope".into(),
            agent,
            unwritten(),
            Some(&refused),
        ))
        .unwrap();
        assert_eq!(reply["error"]["code"], "guest_forbidden", "{reply}");
    }

    #[test]
    fn withheld_enter_after_text_write_returns_agent_prompt_unsubmitted() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Claude), AgentState::Idle);
        let agent = app.agent_info(0, pane_id).expect("agent info");

        let withheld = encode_prompt_completion_response(
            "req-withheld".into(),
            agent.clone(),
            Ok(crate::pty::SubmissionAck {
                text_written: true,
                write_seq: Some(1),
                result: Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "pane occupant changed before prompt submission",
                )),
            }),
        );
        let withheld: crate::api::schema::ErrorResponse = serde_json::from_str(&withheld).unwrap();
        assert_eq!(withheld.error.code, "agent_prompt_unsubmitted");
        assert!(withheld.error.message.contains("Enter was not sent"));

        let unwritten = encode_prompt_completion_response(
            "req-unwritten".into(),
            agent,
            Ok(crate::pty::SubmissionAck::unwritten(
                crate::pty::actor::submission_text_unwritten(&std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "pty closed",
                )),
            )),
        );
        let unwritten: crate::api::schema::ErrorResponse =
            serde_json::from_str(&unwritten).unwrap();
        assert_eq!(unwritten.error.code, "agent_prompt_failed");
    }

    #[tokio::test]
    async fn agent_prompt_rejects_prompt_empty_after_stripping_paste_end_marker() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Claude), AgentState::Idle);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80, 24, 0, b"", 4,
            );
        runtime.test_process_pty_bytes(b"\x1b[?1004h\x1b[?2004h");
        app.state.insert_test_runtime(pane_id, runtime);

        for raw in ["\x1b[201~", "\x1b[2\x1b[201~01~"] {
            let response = run_deferred_agent_prompt(
                &mut app,
                "req-empty-sanitized",
                AgentPromptParams {
                    input_source: None,
                    guest_prompt: None,
                    expected_occupant: None,
                    target: "reviewer".into(),
                    text: raw.into(),
                    wait: None,
                },
            );
            let error: crate::api::schema::ErrorResponse = serde_json::from_str(&response).unwrap();
            assert_eq!(error.error.code, "empty_agent_prompt");
            assert!(
                rx.try_recv().is_err(),
                "empty effective prompt must not write focus, paste, or Enter to PTY"
            );
        }
    }

    #[tokio::test]
    async fn defer_window_draft_promotes_post_enter_empty_composer_to_empty() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Claude), AgentState::Idle);
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80, 24, 0, b"", 4,
            );
        let empty_box = concat!(
            "\x1b[2J\x1b[H",
            "────────────────────────────────────────\r\n",
            "❯ \r\n",
            "────────────────────────────────────────\x1b[2;3H"
        );
        let draft_box = concat!(
            "\x1b[2J\x1b[H",
            "────────────────────────────────────────\r\n",
            "❯ hello\r\n",
            "────────────────────────────────────────\x1b[2;8H"
        );
        runtime.test_process_pty_bytes(empty_box.as_bytes());
        app.state.insert_test_runtime(pane_id, runtime);

        let response_rx = start_deferred_agent_prompt(
            &mut app,
            "req-defer-draft",
            AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "hello".into(),
                wait: None,
            },
        );
        let _ = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("text reaches PTY")
            .expect("channel open");

        // Echo the draft into Claude's composer during the 300ms defer window,
        // before Enter fires.
        app.state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .expect("runtime present")
            .test_process_pty_bytes(draft_box.as_bytes());

        // Wait for Enter to be written and acknowledged.
        let _ = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("Enter reaches PTY")
            .expect("channel open");
        let response = response_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("prompt responds after Enter");
        while let Ok(event) = app.event_rx.try_recv() {
            app.handle_internal_event(event);
        }
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::AgentPrompted { agent: receipt, .. } = success.result else {
            panic!("expected prompted response: {response}");
        };
        assert_eq!(
            receipt.composer.state,
            crate::api::schema::ComposerState::DraftPresent,
            "receipt projected on waiter after defer-window echo reflects the live draft"
        );

        // Claude clears its composer immediately after Enter, before the first
        // post-ack agent.get poll.
        app.state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .expect("runtime present")
            .test_process_pty_bytes(empty_box.as_bytes());

        let post_ack = app.agent_info(0, pane_id).expect("post-ack agent info");
        assert_eq!(post_ack.composer.attempt_id, receipt.composer.attempt_id);
        assert_eq!(
            post_ack.composer.state,
            crate::api::schema::ComposerState::Empty,
            "defer-window draft + post-Enter empty composer must report ComposerState::Empty: {:?}",
            post_ack.composer
        );

        // Even if the turn completes before the first post-ack poll (retiring
        // the prompt claim), a stably empty composer preserves attempt-bound
        // Empty evidence so wait.rs still recognizes the clear.
        let now = std::time::Instant::now();
        app.handle_internal_event(crate::events::AppEvent::StateChanged {
            pane_id,
            agent: Some(Agent::Claude),
            state: AgentState::Working,
            visible_blocker: false,
            visible_working: true,
            process_exited: false,
            observed_at: now,
            runtime_epoch: None,
        });
        app.handle_internal_event(crate::events::AppEvent::StateChanged {
            pane_id,
            agent: Some(Agent::Claude),
            state: AgentState::Idle,
            visible_blocker: false,
            visible_working: false,
            process_exited: false,
            observed_at: now + Duration::from_millis(50),
            runtime_epoch: None,
        });
        let post_complete = app.agent_info(0, pane_id).expect("post-complete info");
        assert_eq!(
            post_complete.composer.attempt_id, receipt.composer.attempt_id,
            "completed turn with empty composer must keep confirmed attempt_id: {:?}",
            post_complete.composer
        );
        assert_eq!(
            post_complete.composer.state,
            crate::api::schema::ComposerState::Empty,
            "completed turn with empty composer must still report ComposerState::Empty: {:?}",
            post_complete.composer
        );

        // Once new text appears in the composer after retirement (#31), it must
        // NOT be attributed to the retired prompt.
        app.state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .expect("runtime present")
            .test_process_pty_bytes(draft_box.as_bytes());
        let after_new_text = app.agent_info(0, pane_id).expect("after new text info");
        assert_eq!(
            after_new_text.composer.state,
            crate::api::schema::ComposerState::Unknown,
            "post-completion text must remain Unknown (#31): {:?}",
            after_new_text.composer
        );
        assert_eq!(after_new_text.composer.attempt_id, None);
    }

    #[tokio::test]
    async fn non_wait_prompt_keeps_coherent_snapshot_when_status_changes_during_delay() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Codex), AgentState::Working);
        terminal.last_agent_state_change_seq = Some(8);
        app.state.next_agent_state_change_seq = 8;
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80, 24, 0, b"", 4,
            );
        app.state.insert_test_runtime(pane_id, runtime);

        let response_rx = start_deferred_agent_prompt(
            &mut app,
            "req-coherent",
            AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "follow-up".into(),
                wait: None,
            },
        );
        let _ = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("text reaches PTY")
            .expect("channel open");

        // Agent transitions from Working/8 to Idle/9 during the submit delay.
        app.handle_internal_event(crate::events::AppEvent::StateChanged {
            pane_id,
            agent: Some(Agent::Codex),
            state: AgentState::Idle,
            visible_blocker: false,
            visible_working: false,
            process_exited: false,
            observed_at: std::time::Instant::now(),
            runtime_epoch: None,
        });

        let response = response_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("prompt responds after Enter");
        while let Ok(event) = app.event_rx.try_recv() {
            app.handle_internal_event(event);
        }
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::AgentPrompted { agent, .. } = success.result else {
            panic!("expected prompted response: {response}");
        };
        let live = app.agent_info(0, pane_id).expect("live agent info");
        assert_eq!(live.state_change_seq, 9);
        assert_ne!(live.agent_status, crate::api::schema::AgentStatus::Working);
        assert!(
            !(agent.agent_status == crate::api::schema::AgentStatus::Working
                && agent.state_change_seq == 9),
            "prompt receipt must never combine stale Working status with newer Idle seq 9: {agent:?}"
        );
    }

    #[tokio::test]
    async fn agent_send_keys_validates_every_key_before_writing() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Pi), AgentState::Idle);
        let (runtime, mut rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(pane_id, runtime);

        let rejected = app.handle_agent_send_keys(
            "req-invalid".into(),
            AgentSendKeysParams {
                input_source: None,
                target: "reviewer".into(),
                keys: vec!["enter".into(), "not-a-key".into()],
            },
        );
        let error: crate::api::schema::ErrorResponse = serde_json::from_str(&rejected).unwrap();
        assert_eq!(error.error.code, "invalid_key");
        assert!(rx.try_recv().is_err());

        let sent = app.handle_agent_send_keys(
            "req-valid".into(),
            AgentSendKeysParams {
                input_source: None,
                target: "reviewer".into(),
                keys: vec!["up".into(), "enter".into()],
            },
        );
        let success: SuccessResponse = serde_json::from_str(&sent).unwrap();
        assert!(matches!(success.result, ResponseResult::Ok {}));
        assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"\x1b[A\r"));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn agent_prompt_rejects_managed_agent_while_startup_is_pending() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        let now = std::time::Instant::now();
        terminal.begin_managed_agent(
            "reviewer".into(),
            Agent::OpenCode,
            now,
            std::time::Duration::from_secs(3),
            std::time::Duration::from_secs(10),
        );
        terminal.set_detected_state(Some(Agent::OpenCode), AgentState::Idle);
        let (runtime, mut rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(pane_id, runtime);

        let response = run_deferred_agent_prompt(
            &mut app,
            "req-pending",
            AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "A != B".into(),
                wait: None,
            },
        );
        let error: crate::api::schema::ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "agent_not_ready");
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn agent_focus_marks_already_focused_done_agent_seen() {
        let mut app = app_with_agent();
        app.state.outer_terminal_focus = Some(false);

        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_detected_state(Some(Agent::Pi), AgentState::Idle);
        app.state.workspaces[0].tabs[0]
            .panes
            .get_mut(&pane_id)
            .unwrap()
            .seen = false;
        app.state.workspaces[0].tabs[0].layout.focus_pane(pane_id);

        let response = app.handle_agent_focus(
            "req".into(),
            AgentTarget {
                target: app.public_pane_id(0, pane_id).unwrap(),
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::AgentInfo { agent } = success.result else {
            panic!("expected agent info response");
        };
        assert_eq!(agent.agent_status, AgentStatus::Idle);
    }

    #[test]
    fn agent_get_exposes_live_turn_hints_before_first_completion() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_detected_state(Some(Agent::Pi), AgentState::Idle);

        let response = app.handle_agent_get(
            "req".into(),
            AgentTarget {
                target: "reviewer".into(),
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::AgentInfo { agent } = success.result else {
            panic!("expected agent info response");
        };
        assert_eq!(agent.turn, Some(0));
        assert!(agent.turn_epoch.is_some());
        assert!(agent.last_completed_turn.is_none());
    }

    #[test]
    fn agent_rename_does_not_replace_the_pane_label() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_manual_label("shell-pane".into());
        terminal.set_detected_state(Some(Agent::Pi), AgentState::Idle);
        let target = app.public_pane_id(0, pane_id).unwrap();

        for name in [Some("reviewer".to_string()), None] {
            let response = app.handle_agent_rename(
                "req".into(),
                AgentRenameParams {
                    target: target.clone(),
                    name,
                    expected_name: None,
                    expect_inactive: None,
                },
            );
            let success: SuccessResponse = serde_json::from_str(&response).unwrap();
            assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
            assert_eq!(
                app.state.terminals[&terminal_id].manual_label.as_deref(),
                Some("shell-pane")
            );
        }
    }

    fn rename(app: &mut App, target: &str, name: Option<&str>) -> serde_json::Value {
        serde_json::from_str(&app.handle_agent_rename(
            "req".into(),
            AgentRenameParams {
                target: target.into(),
                name: name.map(str::to_string),
                expected_name: None,
                expect_inactive: None,
            },
        ))
        .unwrap()
    }

    /// Restart Herdr: capture the session the way a save does, round-trip it
    /// through JSON and restore it into a fresh app. The receiver keeps the
    /// restored shells' event channel open.
    #[cfg(unix)]
    fn restart(
        app: &App,
        resume_agents_on_restore: bool,
    ) -> (App, crate::events::AppEventReceiver) {
        let snapshot = crate::persist::capture(
            &app.state.workspaces,
            &app.state.terminals,
            &app.terminal_runtimes,
            app.state.active,
            app.state.selected,
            &app.state.archived_agents,
        );
        let json = serde_json::to_string(&snapshot).unwrap();
        let reloaded: crate::persist::SessionSnapshot = serde_json::from_str(&json).unwrap();
        let (events, event_rx) = crate::events::app_event_channel(4);
        let (workspaces, terminals, runtimes) = crate::persist::restore(
            &reloaded,
            None,
            24,
            80,
            0,
            "/bin/sh",
            crate::config::ShellModeConfig::NonLogin,
            resume_agents_on_restore,
            events,
            std::sync::Arc::new(tokio::sync::Notify::new()),
            std::sync::Arc::new(crate::render_signal::RenderSignal::new()),
        );
        let mut restarted = app_with_agent();
        restarted.state.workspaces = workspaces;
        restarted.state.terminals = terminals;
        restarted.terminal_runtimes = runtimes.into();
        (restarted, event_rx)
    }

    fn root_terminal(app: &App, ws_idx: usize) -> &crate::terminal::TerminalState {
        let tab = &app.state.workspaces[ws_idx].tabs[0];
        &app.state.terminals[&tab.panes[&tab.root_pane].attached_terminal_id]
    }

    /// Forge's manager `deimos` (OMP) comes back from a restart without
    /// resume as a shell that still holds its name and session. The owner can
    /// move that name so a fresh agent takes it, and a clear frees the pane
    /// for good: a restart with resume does not bring the old agent back.
    #[cfg(unix)]
    #[tokio::test]
    async fn agent_rename_moves_and_clears_a_name_an_agent_left_behind() {
        let mut app = app_with_agent();
        {
            let pane_id = app.state.workspaces[0].tabs[0].root_pane;
            let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
                .attached_terminal_id
                .clone();
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_agent_name("deimos".into());
            terminal.set_detected_state(Some(Agent::Omp), AgentState::Idle);
            terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: "herdr:omp".into(),
                agent: "omp".into(),
                session_ref: crate::agent_resume::AgentSessionRef::id("omp-session").unwrap(),
            });
        }
        let (mut app, _events) = restart(&app, false);
        let held = root_terminal(&app, 0);
        assert_eq!(held.agent_name.as_deref(), Some("deimos"));
        assert!(held.persisted_agent_session.is_some());
        assert_eq!(held.effective_agent_label(), None, "no agent runs there");
        {
            // Unchanged, that pane would resume the old agent.
            let (resumed, _events) = restart(&app, true);
            assert!(root_terminal(&resumed, 0)
                .pending_agent_resume_plan
                .is_some());
        }
        let held_pane = app
            .public_pane_id(0, app.state.workspaces[0].tabs[0].root_pane)
            .unwrap();
        app.state.workspaces.push(Workspace::test_new("second"));
        app.state.ensure_test_terminals();
        arm_resumable_claude_in(&mut app, 1, "deimos-2");
        groups_set(
            &mut app,
            0,
            serde_json::json!([{"id": "f1", "name": "Managers", "order": 0, "members": ["deimos"]}]),
            serde_json::json!(["deimos"]),
        );

        let taken = rename(&mut app, "deimos-2", Some("deimos"));
        assert_eq!(taken["error"]["code"], "agent_name_taken", "{taken}");
        let invalid = rename(&mut app, "deimos", Some("Deimos Old"));
        assert_eq!(invalid["error"]["code"], "invalid_agent_name", "{invalid}");
        let duplicate = rename(&mut app, "deimos", Some("deimos-2"));
        assert_eq!(
            duplicate["error"]["code"], "agent_name_taken",
            "{duplicate}"
        );

        let moved = rename(&mut app, "deimos", Some("deimos-old"));
        assert_eq!(moved["result"]["agent"]["name"], "deimos-old", "{moved}");
        assert_eq!(moved["result"]["agent"]["pane_id"], held_pane.as_str());
        assert_eq!(
            moved["result"]["agent"]["agent_session"]["value"],
            "omp-session"
        );
        let groups = groups_get(&mut app);
        assert_eq!(
            groups["folders"][0]["members"],
            serde_json::json!(["deimos-old"])
        );
        assert_eq!(groups["stars"], serde_json::json!(["deimos-old"]));

        let fresh = rename(&mut app, "deimos-2", Some("deimos"));
        assert_eq!(fresh["result"]["agent"]["name"], "deimos", "{fresh}");

        let cleared = rename(&mut app, &held_pane, None);
        assert_eq!(cleared["result"]["type"], "agent_info", "{cleared}");
        assert!(
            cleared["result"]["agent"].get("name").is_none(),
            "{cleared}"
        );
        assert!(
            cleared["result"]["agent"].get("agent_session").is_none(),
            "{cleared}"
        );
        let freed = root_terminal(&app, 0);
        assert_eq!(freed.agent_name, None);
        assert_eq!(freed.persisted_agent_session, None);
        assert!(freed.reported_resume().is_none());
        assert_eq!(
            groups_get(&mut app),
            groups,
            "a clear keeps folder and star"
        );
        let gone = rename(&mut app, &held_pane, Some("deimos-old"));
        assert_eq!(gone["error"]["code"], "agent_not_found", "{gone}");

        let (resumed, _events) = restart(&app, true);
        let freed = root_terminal(&resumed, 0);
        assert!(freed.pending_agent_resume_plan.is_none());
        assert_eq!(freed.persisted_agent_session, None);
        assert_eq!(freed.agent_name, None);
        assert_eq!(
            root_terminal(&resumed, 1).agent_name.as_deref(),
            Some("deimos")
        );
    }

    /// A pane restored with only a session, no name, can be named by pane id;
    /// not while a restart is about to relaunch its agent.
    #[cfg(unix)]
    #[tokio::test]
    async fn agent_rename_names_a_session_an_agent_left_behind() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: "herdr:omp".into(),
                agent: "omp".into(),
                session_ref: crate::agent_resume::AgentSessionRef::id("omp-session").unwrap(),
            });
        let (mut app, _events) = restart(&app, false);
        let pane = app
            .public_pane_id(0, app.state.workspaces[0].tabs[0].root_pane)
            .unwrap();
        let terminal_id = app.state.workspaces[0].tabs[0].panes
            [&app.state.workspaces[0].tabs[0].root_pane]
            .attached_terminal_id
            .clone();

        let plan = crate::agent_resume::plan(
            "herdr:omp",
            "omp",
            &crate::agent_resume::AgentSessionRef::id("omp-session").unwrap(),
        );
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .pending_agent_resume_plan = plan;
        let pending = rename(&mut app, &pane, Some("deimos-old"));
        assert_eq!(
            pending["error"]["code"], "agent_launch_pending",
            "{pending}"
        );
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .pending_agent_resume_plan = None;

        let named = rename(&mut app, &pane, Some("deimos-old"));
        assert_eq!(named["result"]["agent"]["name"], "deimos-old", "{named}");
        assert_eq!(
            app.state.terminals[&terminal_id]
                .persisted_agent_session
                .as_ref()
                .map(|session| session.session_ref.value.as_str()),
            Some("omp-session"),
            "naming keeps the session"
        );
    }

    #[test]
    fn agent_rename_refuses_a_pane_that_holds_no_agent() {
        let mut app = app_with_agent();
        let pane = app
            .public_pane_id(0, app.state.workspaces[0].tabs[0].root_pane)
            .unwrap();
        for name in [Some("deimos"), None] {
            let refused = rename(&mut app, &pane, name);
            assert_eq!(refused["error"]["code"], "agent_not_found", "{refused}");
        }
    }

    #[tokio::test]
    async fn agent_rename_clear_of_a_live_agent_keeps_its_session() {
        let mut app = app_with_agent();
        arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);

        let cleared = rename(&mut app, "reviewer", None);
        assert_eq!(cleared["result"]["agent"]["agent"], "claude", "{cleared}");
        let terminal = root_terminal(&app, 0);
        assert_eq!(terminal.agent_name, None);
        assert!(terminal.persisted_agent_session.is_some());
    }

    fn rename_expecting(
        app: &mut App,
        target: &str,
        name: Option<&str>,
        expected_name: Option<&str>,
        expect_inactive: Option<bool>,
    ) -> serde_json::Value {
        serde_json::from_str(&app.handle_agent_rename(
            "req".into(),
            AgentRenameParams {
                target: target.into(),
                name: name.map(str::to_string),
                expected_name: expected_name.map(str::to_string),
                expect_inactive,
            },
        ))
        .unwrap()
    }

    /// #377: Forge reads `agent.list`, then clears an old name. A rename that
    /// landed in between must not be wiped: `expected_name` refuses it, names
    /// the current name, and changes nothing.
    #[tokio::test]
    async fn agent_rename_applies_only_while_the_expected_name_holds() {
        let mut app = app_with_agent();
        arm_resumable_claude(&mut app, "customer", AgentState::Idle);

        for (name, expected) in [(None, "deimos"), (Some("worker"), "deimos"), (None, "")] {
            let refused = rename_expecting(&mut app, "customer", name, Some(expected), None);
            assert_eq!(refused["error"]["code"], "agent_name_changed", "{refused}");
            let message = refused["error"]["message"].as_str().unwrap();
            assert!(message.contains("\"customer\""), "{message}");
            assert_eq!(
                root_terminal(&app, 0).agent_name.as_deref(),
                Some("customer")
            );
        }

        let renamed = rename_expecting(
            &mut app,
            "customer",
            Some("customer-2"),
            Some("customer"),
            None,
        );
        assert_eq!(
            renamed["result"]["agent"]["name"], "customer-2",
            "{renamed}"
        );
        let cleared = rename_expecting(&mut app, "customer-2", None, Some("customer-2"), None);
        assert_eq!(cleared["result"]["type"], "agent_info", "{cleared}");
        assert_eq!(root_terminal(&app, 0).agent_name, None);

        let pane = app
            .public_pane_id(0, app.state.workspaces[0].tabs[0].root_pane)
            .unwrap();
        let unset = rename_expecting(&mut app, &pane, Some("late"), Some("customer-2"), None);
        assert_eq!(unset["error"]["code"], "agent_name_changed", "{unset}");
        assert!(
            unset["error"]["message"]
                .as_str()
                .unwrap()
                .contains("unset"),
            "{unset}"
        );
        assert_eq!(root_terminal(&app, 0).agent_name, None);
        let named = rename_expecting(&mut app, &pane, Some("customer"), Some(""), None);
        assert_eq!(named["result"]["agent"]["name"], "customer", "{named}");
    }

    /// #377: `expect_inactive` clears only a name an agent left behind (the
    /// #364 inactive claim), never a live agent's; without it a live agent
    /// renames as before.
    #[tokio::test]
    async fn agent_rename_expecting_inactive_refuses_a_live_agent() {
        let mut app = app_with_agent();
        arm_resumable_claude(&mut app, "customer", AgentState::Idle);
        for name in [None, Some("deimos")] {
            let refused = rename_expecting(&mut app, "customer", name, None, Some(true));
            assert_eq!(refused["error"]["code"], "agent_active", "{refused}");
            assert_eq!(
                root_terminal(&app, 0).agent_name.as_deref(),
                Some("customer")
            );
        }
        let renamed = rename_expecting(&mut app, "customer", Some("worker"), None, Some(false));
        assert_eq!(renamed["result"]["agent"]["name"], "worker", "{renamed}");

        app.state.workspaces.push(Workspace::test_new("second"));
        app.state.ensure_test_terminals();
        let tab = &app.state.workspaces[1].tabs[0];
        let left = tab.panes[&tab.root_pane].attached_terminal_id.clone();
        app.state
            .terminals
            .get_mut(&left)
            .unwrap()
            .set_agent_name("deimos".into());
        assert!(app.state.terminals[&left].holds_inactive_agent_claim());

        let cleared = rename_expecting(&mut app, "deimos", None, Some("deimos"), Some(true));
        assert_eq!(cleared["result"]["type"], "agent_info", "{cleared}");
        assert_eq!(app.state.terminals[&left].agent_name, None);
    }

    #[tokio::test]
    async fn agent_restart_arms_resume_plan_from_live_session() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_agent_name("reviewer".into());
            terminal.set_detected_state(Some(Agent::Claude), AgentState::Working);
            terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: "herdr:claude".into(),
                agent: "claude".into(),
                session_ref: crate::agent_resume::AgentSessionRef::id("sess-123").unwrap(),
            });
        }
        let (runtime, _rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(pane_id, runtime);

        let response = app.handle_agent_restart(
            "req".into(),
            AgentRestartParams {
                target: "reviewer".into(),
                account: None,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        let plan = terminal
            .pending_agent_resume_plan
            .as_ref()
            .expect("restart arms a resume plan");
        assert_eq!(
            plan.argv,
            vec![
                "claude".to_string(),
                "--resume".to_string(),
                "sess-123".to_string()
            ]
        );
        // The imminent PaneDied must respawn the pane (with resume), not close it.
        assert!(terminal.respawn_shell_on_exit);
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// Runs `script` as the `claude` process of a real pane, under a shell that
    /// outlives it, and returns the pane, its runtime epoch and the agent's pid.
    /// `script` creates `$1/ready` once its signal handlers are set.
    #[cfg(unix)]
    async fn run_claude_script(
        app: &mut App,
        dir: &std::path::Path,
        script: &str,
    ) -> (crate::layout::PaneId, u64, u32) {
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        app.state.view.terminal_area = ratatui::layout::Rect::new(0, 0, 80, 24);
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("reviewer".into());
        terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
            source: "herdr:claude".into(),
            agent: "claude".into(),
            session_ref: crate::agent_resume::AgentSessionRef::id("sess-123").unwrap(),
        });
        let agent = dir.join("agent.sh");
        std::fs::write(&agent, script).unwrap();
        let argv: Vec<String> = [
            "bash",
            "-c",
            r#"(exec -a claude bash "$1" "$2"); sleep 60"#,
            "pane",
            agent.to_str().unwrap(),
            dir.to_str().unwrap(),
        ]
        .map(String::from)
        .to_vec();
        let runtime = crate::terminal::TerminalRuntime::spawn_argv_command(
            pane_id,
            24,
            80,
            dir.to_path_buf(),
            &argv,
            &crate::pane::PaneLaunchEnv::default(),
            crate::pane::AgentDetection::Disabled,
            app.state.pane_scrollback_limit_bytes,
            app.state.host_terminal_theme,
            app.pane_host_terminal_appearance(),
            app.event_tx.clone(),
            app.render_notify.clone(),
            app.render_dirty.clone(),
        )
        .unwrap();
        let epoch = runtime.epoch();
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);
        let started = tokio::time::timeout(std::time::Duration::from_secs(20), async {
            loop {
                if dir.join("ready").exists() {
                    if let Some(pid) = app.running_agent_pid(&terminal_id) {
                        return pid;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        });
        let agent_pid = started.await.expect("the agent process is found");
        (pane_id, epoch, agent_pid)
    }

    /// Restarts the agent of [`run_claude_script`]. Its relaunch is then refused
    /// before anything is spawned, which leaves `account_resume_blocked` as the
    /// mark that a relaunch was tried.
    #[cfg(unix)]
    fn restart_claude_script(app: &mut App) {
        let response = app.handle_agent_restart(
            "req".into(),
            AgentRestartParams {
                target: "reviewer".into(),
                account: None,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        for terminal in app.state.terminals.values_mut() {
            terminal.agent_account = Some("missing-account".into());
        }
    }

    #[cfg(unix)]
    async fn next_pane_exit(app: &mut App) -> AppEvent {
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            loop {
                let event = app.event_rx.recv().await.expect("event channel is open");
                if matches!(event, AppEvent::PaneDied { .. }) {
                    return event;
                }
            }
        })
        .await
        .expect("the stopped pane reports its exit")
    }

    #[cfg(unix)]
    fn relaunch_was_tried(app: &App) -> bool {
        app.state
            .terminals
            .values()
            .any(|terminal| terminal.account_resume_blocked.is_some())
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_restart_waits_for_the_agent_to_finish_its_own_exit() {
        let mut app = app_with_agent();
        let dir = swap_temp_root("restart-waits");
        std::fs::create_dir_all(&dir).unwrap();
        let (pane_id, epoch, _) = run_claude_script(
            &mut app,
            &dir,
            "trap '' HUP\n\
             trap 'sleep 1.5; echo saved > \"$1/saved\"; exit 0' TERM\n\
             : > \"$1/ready\"\n\
             while :; do sleep 0.05; done\n",
        )
        .await;

        restart_claude_script(&mut app);

        // The request returned while the agent is still saving.
        assert!(!dir.join("saved").exists());
        // Neither an attaching client nor the scheduler may start the relaunch yet.
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        assert_eq!(
            app.start_pending_agent_resume_for_terminal(&terminal_id, 24, 80, true),
            crate::app::AgentResumeStart::Deferred
        );
        assert!(!app.start_pending_agent_resumes(std::time::Instant::now(), true));
        assert!(!relaunch_was_tried(&app));

        let exit = next_pane_exit(&mut app).await;
        assert!(
            dir.join("saved").exists(),
            "the agent was killed while it was still saving its session"
        );
        assert!(
            matches!(exit, AppEvent::PaneDied { pane_id: pane, runtime_epoch, .. }
                if pane == pane_id && runtime_epoch == Some(epoch))
        );
        app.handle_internal_event(exit);
        assert!(relaunch_was_tried(&app));
        assert!(app.relaunch_stops.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_restart_kills_an_agent_that_ignores_the_stop_before_relaunching() {
        let mut app = app_with_agent();
        app.hibernate_config.stop_grace_seconds = 1;
        let dir = swap_temp_root("restart-stubborn");
        std::fs::create_dir_all(&dir).unwrap();
        let (_, _, agent_pid) = run_claude_script(
            &mut app,
            &dir,
            "trap '' HUP TERM\n: > \"$1/ready\"\nwhile :; do sleep 0.05; done\n",
        )
        .await;

        restart_claude_script(&mut app);
        let exit = next_pane_exit(&mut app).await;

        assert!(!crate::platform::process_exists(agent_pid));
        app.handle_internal_event(exit);
        assert!(relaunch_was_tried(&app));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// An account swap copies the transcript before the stop, so it would miss what
    /// the agent writes while it stops. A live handoff has to wait for the same exit:
    /// the replacement server relaunches the agent at once.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_handoff_waits_for_the_restarted_agent_and_its_last_words_reach_the_new_account() {
        let mut app = app_with_agent();
        let dir = swap_temp_root("restart-swap");
        let (source, target) = (dir.join("old.jsonl"), dir.join("new.jsonl"));
        std::fs::write(&source, "line1\n").unwrap();
        std::fs::write(&target, "line1\n").unwrap();
        let (_, _, agent_pid) = run_claude_script(
            &mut app,
            &dir,
            "trap '' HUP\n\
             trap 'sleep 1; echo final >> \"$1/old.jsonl\"; exit 0' TERM\n\
             : > \"$1/ready\"\n\
             while :; do sleep 0.05; done\n",
        )
        .await;
        let terminal_id = app.state.terminals.keys().next().unwrap().clone();
        for terminal in app.state.terminals.values_mut() {
            terminal.respawn_shell_on_exit = true;
        }

        app.stop_terminal_runtime_for_relaunch(
            &terminal_id,
            Some(crate::app::runtime::SessionCopy {
                source,
                target: target.clone(),
            }),
        );
        app.wait_for_relaunch_stops();

        assert!(!crate::platform::process_exists(agent_pid));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "line1\nfinal\n");

        // Without a handoff the pane's exit does the same.
        std::fs::write(&target, "line1\n").unwrap();
        let exit = next_pane_exit(&mut app).await;
        app.handle_internal_event(exit);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "line1\nfinal\n");
        super::super::test_support::shutdown_test_runtimes(&mut app);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A stop whose exit never arrives must not leave the pane without its agent,
    /// also on a server no client is attached to.
    #[tokio::test]
    async fn a_restart_whose_exit_never_comes_is_relaunched_without_a_client() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        for terminal in app.state.terminals.values_mut() {
            terminal.arm_restart(crate::agent_resume::AgentResumePlan {
                agent: "claude".into(),
                argv: vec!["claude".into(), "--resume".into(), "sess-x".into()],
                dedupe_key: "claude:sess-x".into(),
            });
            terminal.agent_account = Some("missing-account".into());
        }
        let now = std::time::Instant::now();
        let until = now + std::time::Duration::from_secs(30);
        app.relaunch_stops.insert(
            pane_id,
            crate::app::runtime::RelaunchStop {
                until,
                agent_pid: 0,
                session_copy: None,
            },
        );

        assert!(!app.expire_relaunch_stops(until - std::time::Duration::from_secs(1)));
        assert_eq!(app.next_relaunch_stop_deadline(), Some(until));
        app.expire_relaunch_stops(until);

        assert!(app.relaunch_stops.is_empty());
        assert!(app
            .state
            .terminals
            .values()
            .any(|terminal| terminal.account_resume_blocked.is_some()));
        // Refused, the agent leaves a shell behind instead of an empty pane.
        let terminal_id = app.state.terminals.keys().next().unwrap().clone();
        assert!(app.terminal_runtimes.get(&terminal_id).is_some());
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// Arms an agent holding `session` of `source`/`agent` with the reported
    /// resume command `argv`, restarts it (swapping to `account` if given), and
    /// returns the argv the restart armed.
    fn restart_with_reported_resume(
        app: &mut App,
        (source, agent, detected): (&str, &str, Agent),
        session: crate::agent_resume::AgentSessionRef,
        argv: &[&str],
        account: Option<&str>,
    ) -> Vec<String> {
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_agent_name("seat".into());
            terminal.set_detected_state(Some(detected), AgentState::Idle);
            terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: source.into(),
                agent: agent.into(),
                session_ref: session,
            });
            terminal.restore_reported_resume(crate::agent_resume::ReportedAgentResume {
                source: source.into(),
                agent: agent.into(),
                argv: argv.iter().map(|arg| arg.to_string()).collect(),
            });
        }
        let (runtime, _rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(pane_id, runtime);

        let response = app.handle_agent_restart(
            "req".into(),
            AgentRestartParams {
                target: "seat".into(),
                account: account.map(str::to_string),
            },
        );
        assert!(response.contains("\"agent_info\""), "{response}");
        let argv = armed_argv(app, &terminal_id);
        super::super::test_support::shutdown_test_runtimes(app);
        argv
    }

    const AGY: (&str, &str, Agent) = ("herdr:antigravity_cli", "agy", Agent::Antigravity);

    /// A restart relaunches the agent with the resume command it reported, so the
    /// launch flags in it survive (idle-recycle dropped agy's permission mode, #569).
    #[tokio::test]
    async fn agent_restart_resumes_with_the_reported_resume_command() {
        let reported = [
            "agy",
            "--dangerously-skip-permissions",
            "--conversation",
            "conv-1",
        ];
        let argv = restart_with_reported_resume(
            &mut app_with_agent(),
            AGY,
            crate::agent_resume::AgentSessionRef::id("conv-1").unwrap(),
            &reported,
            None,
        );
        assert_eq!(argv, reported);
    }

    /// A command that opens another session than the one the pane holds is
    /// stale: the restart resumes the pane's session natively instead.
    #[tokio::test]
    async fn agent_restart_ignores_a_reported_command_for_another_session() {
        let argv = restart_with_reported_resume(
            &mut app_with_agent(),
            AGY,
            crate::agent_resume::AgentSessionRef::id("conv-new").unwrap(),
            &[
                "agy",
                "--dangerously-skip-permissions",
                "--conversation",
                "conv-old",
            ],
            None,
        );
        assert_eq!(argv, ["agy", "--conversation", "conv-new"]);
    }

    /// A command naming no session (`claude --continue`) reopened the pane's
    /// session when reported, but may open another one by the time the agent
    /// restarts: the restart resumes the pane's session natively instead.
    #[tokio::test]
    async fn agent_restart_ignores_a_reported_command_naming_no_session() {
        let argv = restart_with_reported_resume(
            &mut app_with_agent(),
            ("herdr:claude", "claude", Agent::Claude),
            crate::agent_resume::AgentSessionRef::id("claude-sess").unwrap(),
            &["claude", "--continue"],
            None,
        );
        assert_eq!(argv, ["claude", "--resume", "claude-sess"]);
    }

    /// Herdr routes a restart under an account through that account's config
    /// home, which a reported command can override (and which a config reload
    /// can move under an unchanged ID): a restart that resolves an account,
    /// swapped or remembered, resumes natively.
    #[tokio::test]
    async fn agent_restart_under_an_account_ignores_the_reported_command() {
        let pinned = ["env", "CODEX_HOME=/source", "codex", "resume", "codex-sess"];
        for (remembered, requested) in [
            (None, Some("work")),
            (Some("work"), None),
            (Some("work"), Some("work")),
        ] {
            let mut app = app_with_agent();
            app.loaded_accounts = vec![crate::config::AccountConfig {
                id: "work".into(),
                kind: "codex".into(),
                label: "Work".into(),
                config_dir: "/home/x/.codex-rotated".into(),
            }];
            let pane_id = app.state.workspaces[0].tabs[0].root_pane;
            let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
                .attached_terminal_id
                .clone();
            app.state
                .terminals
                .get_mut(&terminal_id)
                .unwrap()
                .agent_account = remembered.map(str::to_string);
            let argv = restart_with_reported_resume(
                &mut app,
                ("herdr:codex", "codex", Agent::Codex),
                crate::agent_resume::AgentSessionRef::id("codex-sess").unwrap(),
                &pinned,
                requested,
            );
            assert_eq!(
                argv,
                ["codex", "resume", "codex-sess"],
                "remembered {remembered:?}, requested {requested:?}"
            );
        }
    }

    /// Herdr picks omp's executable (the Topics build), so a reported omp command
    /// never decides which build a restart runs.
    #[tokio::test]
    async fn agent_restart_of_omp_ignores_a_reported_build() {
        let session_path = absolute_session_path("omp-sess.jsonl");
        let argv = restart_with_reported_resume(
            &mut app_with_agent(),
            ("herdr:omp", "omp", Agent::Omp),
            crate::agent_resume::AgentSessionRef::path(session_path.clone()).unwrap(),
            &["omp-topics", &format!("--resume={session_path}")],
            None,
        );
        assert_eq!(
            argv,
            ["omp".to_string(), format!("--resume={session_path}")]
        );
    }

    /// Characterize the identity/persistence boundary a same-pane replacement relies on.
    ///
    /// Arming a deliberate restart is not the ownership commit. Until the replacement
    /// reports its native session, the source session and all logical pane identity must
    /// remain authoritative so a daemon restart or launch failure can resume the source
    /// instead of forking or losing it.
    #[tokio::test]
    async fn armed_same_pane_replacement_keeps_source_ownership_and_identity() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let public_pane_id = app.public_pane_id(0, pane_id).expect("public pane id");
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let source_session = crate::agent_resume::PersistedAgentSession {
            source: "herdr:codex".into(),
            agent: "codex".into(),
            session_ref: crate::agent_resume::AgentSessionRef::id("source-thread").unwrap(),
        };
        let original_cwd = app.state.terminals[&terminal_id].cwd.clone();
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_agent_name("reviewer".into());
            terminal.set_manual_label("session-transfer".into());
            terminal.set_detected_state(Some(Agent::Codex), AgentState::Idle);
            terminal.set_persisted_agent_session(source_session.clone());
            terminal.agent_account = Some("work".into());
        }
        app.loaded_accounts = vec![crate::config::AccountConfig {
            id: "work".into(),
            kind: "codex".into(),
            label: "Work".into(),
            config_dir: "/home/x/.codex-work".into(),
        }];
        let (runtime, _rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(pane_id, runtime);

        let response = app.handle_agent_restart(
            "req".into(),
            AgentRestartParams {
                target: "reviewer".into(),
                account: None,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));

        let pane_after = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app
            .state
            .terminals
            .get(&terminal_id)
            .expect("terminal survives");
        assert_eq!(
            pane_after, terminal_id,
            "the pane keeps its terminal identity"
        );
        assert_eq!(
            app.public_pane_id(0, pane_id).as_deref(),
            Some(public_pane_id.as_str())
        );
        assert_eq!(terminal.agent_name.as_deref(), Some("reviewer"));
        assert_eq!(terminal.manual_label.as_deref(), Some("session-transfer"));
        assert_eq!(terminal.cwd, original_cwd);
        assert_eq!(terminal.agent_account.as_deref(), Some("work"));
        assert_eq!(
            terminal.persisted_agent_session.as_ref(),
            Some(&source_session)
        );
        assert!(terminal.pending_agent_resume_plan.is_some());
        assert!(terminal.respawn_shell_on_exit);
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    fn arm_ready_session_transfer(
        app: &mut App,
    ) -> (
        crate::terminal::TerminalId,
        std::path::PathBuf,
        std::path::PathBuf,
    ) {
        let terminal_id = crate::terminal::TerminalId::from_persisted(arm_resumable_claude(
            app,
            "reviewer",
            AgentState::Idle,
        ));
        let (runtime, _rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);
        let source_home = swap_temp_root("transfer-source");
        let target_home = swap_temp_root("transfer-target");
        let source_path = source_home.join("projects/source/sess-123.jsonl");
        let target_path = target_home.join("sessions/target-thread.jsonl");
        std::fs::create_dir_all(source_path.parent().unwrap()).unwrap();
        std::fs::create_dir_all(target_path.parent().unwrap()).unwrap();
        std::fs::write(
            &source_path,
            concat!(
                "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\r\n",
                "{\"type\":\"progress\",\"provider\":\"claude\"}\r\n",
                "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"world\"}]}}\r\n"
            ),
        )
        .unwrap();
        std::fs::write(
            &target_path,
            concat!(
                "{\"payload\":{\"id\":\"target-thread\"},\"type\":\"session_meta\"}\n",
                "{\"type\":\"event_msg\",\"payload\":{\"type\":\"user_message\",\"message\":\"hello\",\"images\":[],\"local_images\":[]}}\n",
                "{\"type\":\"response_item\",\"payload\":{\"content\":[{\"text\":\"hello\",\"type\":\"input_text\"}],\"role\":\"user\",\"type\":\"message\"}}\n",
                "{\"type\":\"turn_context\",\"payload\":{\"model\":\"test\"}}\n",
                "{\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"world\"}]}}\n"
            ),
        )
        .unwrap();
        let source_fingerprint =
            crate::session_transfer::fingerprint_transcript(&source_home, &source_path).unwrap();
        let target_fingerprint =
            crate::session_transfer::fingerprint_transcript(&target_home, &target_path).unwrap();
        let source_session = crate::agent_resume::PersistedAgentSession {
            source: "herdr:claude".into(),
            agent: "claude".into(),
            session_ref: crate::agent_resume::AgentSessionRef::id("sess-123").unwrap(),
        };
        app.loaded_accounts = vec![
            crate::config::AccountConfig {
                id: "claude-source".into(),
                kind: "claude".into(),
                label: "Claude source".into(),
                config_dir: source_home.to_string_lossy().into_owned(),
            },
            crate::config::AccountConfig {
                id: "codex-target".into(),
                kind: "codex".into(),
                label: "Codex target".into(),
                config_dir: target_home.to_string_lossy().into_owned(),
            },
        ];
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.manual_label = Some("session-transfer".into());
        terminal.agent_account = Some("claude-source".into());
        terminal.set_persisted_agent_session(source_session.clone());
        terminal.session_transfer = Some(crate::session_transfer::RuntimeSessionTransfer {
            id: "transfer-1".into(),
            source_kind: crate::session_transfer::HarnessKind::Claude,
            source_session,
            source_account: Some("claude-source".into()),
            source_config_home: source_home.clone(),
            source_sessions_root: source_home.clone(),
            source_cursor: None,
            source_process_pid: None,
            target_kind: crate::session_transfer::HarnessKind::Codex,
            target_account: Some("codex-target".into()),
            target_config_home: target_home.clone(),
            target_sessions_root: target_home.clone(),
            phase: AgentSessionTransferPhase::Ready,
            message_count: 3,
            omissions: Default::default(),
            error: None,
            source_path: Some(source_path),
            source_fingerprint: Some(source_fingerprint),
            target_session_ref: crate::agent_resume::AgentSessionRef::id("target-thread"),
            target_cursor: None,
            target_transcript_path: Some(target_path),
            target_fingerprint: Some(target_fingerprint),
            target_deadline: None,
            target_process: None,
            source_rollback_process: None,
            verification_in_flight: None,
            verification_observation_deadline: None,
            awaiting_deferred_target_report: false,
            target_report_accepted: false,
        });
        (terminal_id, source_home, target_home)
    }

    fn confirm_transfer_params() -> AgentTransferSessionParams {
        AgentTransferSessionParams {
            target: "reviewer".into(),
            to: AgentSessionTransferHarness::Codex,
            account: Some("codex-target".into()),
            transfer_id: Some("transfer-1".into()),
            confirm: true,
        }
    }

    fn reverse_confirm_transfer_params() -> AgentTransferSessionParams {
        AgentTransferSessionParams {
            target: "reviewer".into(),
            to: AgentSessionTransferHarness::Claude,
            account: Some("claude-source".into()),
            transfer_id: Some("transfer-1".into()),
            confirm: true,
        }
    }

    fn reverse_ready_session_transfer(
        app: &mut App,
    ) -> (
        crate::terminal::TerminalId,
        std::path::PathBuf,
        std::path::PathBuf,
    ) {
        let (terminal_id, claude_home, codex_home) = arm_ready_session_transfer(app);
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        let transfer = terminal.session_transfer.as_mut().unwrap();
        let claude_path = transfer.source_path.take().unwrap();
        let claude_fingerprint = transfer.source_fingerprint.take().unwrap();
        let codex_path = transfer.target_transcript_path.take().unwrap();
        let codex_fingerprint = transfer.target_fingerprint.take().unwrap();
        transfer.source_kind = crate::session_transfer::HarnessKind::Codex;
        transfer.source_session = crate::agent_resume::PersistedAgentSession {
            source: "herdr:codex".into(),
            agent: "codex".into(),
            session_ref: crate::agent_resume::AgentSessionRef::id("target-thread").unwrap(),
        };
        transfer.source_account = Some("codex-target".into());
        transfer.source_config_home = codex_home.clone();
        transfer.source_sessions_root = codex_home.clone();
        transfer.source_path = Some(codex_path);
        transfer.source_fingerprint = Some(codex_fingerprint);
        transfer.target_kind = crate::session_transfer::HarnessKind::Claude;
        transfer.target_account = Some("claude-source".into());
        transfer.target_config_home = claude_home.clone();
        transfer.target_sessions_root = claude_home.clone();
        transfer.target_session_ref = crate::agent_resume::AgentSessionRef::id("sess-123");
        transfer.target_transcript_path = Some(claude_path);
        transfer.target_fingerprint = Some(claude_fingerprint);
        let source_session = transfer.source_session.clone();
        terminal.hook_authority = None;
        terminal.set_detected_state(Some(Agent::Codex), AgentState::Idle);
        terminal.set_persisted_agent_session(source_session);
        terminal.agent_account = Some("codex-target".into());
        terminal.set_agent_name("reviewer".into());
        (terminal_id, claude_home, codex_home)
    }

    fn codex_resume_job(pid: u32, session_id: &str) -> crate::platform::ForegroundJob {
        crate::platform::ForegroundJob {
            process_group_id: pid,
            processes: vec![crate::platform::ForegroundProcess {
                pid,
                name: "codex".into(),
                argv0: Some("/usr/bin/codex".into()),
                argv: Some(vec![
                    "/usr/bin/codex".into(),
                    "resume".into(),
                    session_id.into(),
                ]),
                cmdline: Some(format!("/usr/bin/codex resume {session_id}")),
            }],
        }
    }

    fn confirm_and_finish_cutover_verification(
        app: &mut App,
        terminal_id: &crate::terminal::TerminalId,
    ) -> String {
        let response = app.handle_agent_transfer_session("req".into(), confirm_transfer_params());
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::AgentInfo { agent } = &success.result else {
            panic!("expected agent info");
        };
        assert_eq!(
            agent.session_transfer.as_ref().unwrap().phase,
            AgentSessionTransferPhase::VerifyingCutover
        );
        assert!(app.handle_agent_session_transfer_cutover_verified(
            terminal_id.clone(),
            "transfer-1".into(),
            Ok(())
        ));
        response
    }

    fn launch_ready_codex_transfer(
        app: &mut App,
    ) -> (
        crate::terminal::TerminalId,
        std::path::PathBuf,
        std::path::PathBuf,
    ) {
        let (terminal_id, source_home, target_home) = arm_ready_session_transfer(app);
        let response = confirm_and_finish_cutover_verification(app, &terminal_id);
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        app.mark_session_transfer_runtime_launched(&terminal_id, "codex");
        assert_eq!(
            app.state.terminals[&terminal_id]
                .session_transfer
                .as_ref()
                .unwrap()
                .phase,
            AgentSessionTransferPhase::AwaitingTarget
        );
        (terminal_id, source_home, target_home)
    }

    fn finish_codex_transfer_from_destination_proof(
        app: &mut App,
        terminal_id: &crate::terminal::TerminalId,
        pid: u32,
    ) {
        let observed_at = std::time::Instant::now();
        let job = codex_resume_job(pid, "target-thread");
        assert!(app.reconcile_codex_session_transfer_readiness_with_job(
            terminal_id,
            observed_at,
            Some(&job)
        ));
        assert_eq!(
            app.state.terminals[terminal_id]
                .session_transfer
                .as_ref()
                .unwrap()
                .phase,
            AgentSessionTransferPhase::AwaitingTarget,
            "process observation alone must not cut over before the settle point"
        );
        assert!(app.reconcile_codex_session_transfer_readiness_with_job(
            terminal_id,
            observed_at + crate::app::agents::AGENT_START_SETTLE_DELAY,
            Some(&job)
        ));
        assert_eq!(
            app.state.terminals[terminal_id]
                .session_transfer
                .as_ref()
                .unwrap()
                .verification_in_flight,
            Some(crate::session_transfer::RuntimeVerificationKind::Target)
        );
        assert!(app.handle_agent_session_transfer_runtime_verified_with_job(
            terminal_id.clone(),
            "transfer-1".into(),
            crate::session_transfer::RuntimeVerificationKind::Target,
            pid,
            Ok(()),
            Some(&job),
        ));
        finish_codex_target_blocker_observation(app, terminal_id, pid, &job);
    }

    fn finish_codex_target_blocker_observation(
        app: &mut App,
        terminal_id: &crate::terminal::TerminalId,
        pid: u32,
        job: &crate::platform::ForegroundJob,
    ) {
        let observation_deadline = app.state.terminals[terminal_id]
            .session_transfer
            .as_ref()
            .unwrap()
            .verification_observation_deadline
            .expect("the first JSONL pass starts blocker observation");
        assert_eq!(
            app.state.terminals[terminal_id]
                .session_transfer
                .as_ref()
                .unwrap()
                .phase,
            AgentSessionTransferPhase::AwaitingTarget,
            "the first JSONL pass must not complete before blocker observation"
        );
        assert!(app.reconcile_codex_session_transfer_readiness_with_job(
            terminal_id,
            observation_deadline,
            Some(job),
        ));
        assert!(app.handle_agent_session_transfer_runtime_verified_with_job(
            terminal_id.clone(),
            "transfer-1".into(),
            crate::session_transfer::RuntimeVerificationKind::Target,
            pid,
            Ok(()),
            Some(job),
        ));
    }

    #[tokio::test]
    async fn codex_fallback_completes_from_exact_destination_and_process_proof() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let (terminal_id, source_home, target_home) = launch_ready_codex_transfer(&mut app);

        finish_codex_transfer_from_destination_proof(&mut app, &terminal_id, 4242);

        let terminal = &app.state.terminals[&terminal_id];
        let transfer = terminal.session_transfer.as_ref().unwrap();
        assert_eq!(transfer.phase, AgentSessionTransferPhase::Completed);
        assert_eq!(transfer.target_process.unwrap().pid, 4242);
        assert!(transfer.awaiting_deferred_target_report);
        assert_eq!(terminal.agent_account.as_deref(), Some("codex-target"));
        assert_eq!(terminal.agent_name.as_deref(), Some("reviewer"));
        assert_eq!(terminal.manual_label.as_deref(), Some("session-transfer"));
        assert_eq!(
            terminal
                .persisted_agent_session
                .as_ref()
                .map(|session| (session.agent.as_str(), session.session_ref.value.as_str())),
            Some(("codex", "target-thread"))
        );

        let reverse_while_deferred = app.handle_agent_transfer_session(
            "reverse".into(),
            AgentTransferSessionParams {
                target: "reviewer".into(),
                to: AgentSessionTransferHarness::Claude,
                account: Some("claude-source".into()),
                transfer_id: None,
                confirm: false,
            },
        );
        let error: crate::api::schema::ErrorResponse =
            serde_json::from_str(&reverse_while_deferred).unwrap();
        assert_eq!(error.error.code, "session_transfer_in_progress");

        app.reconcile_agent_session_transfer_report(
            pane_id,
            "herdr:codex",
            "codex",
            crate::agent_resume::AgentSessionRef::id("target-thread").as_ref(),
            None,
            None,
            true,
        );
        assert!(
            !app.state.terminals[&terminal_id]
                .session_transfer
                .as_ref()
                .unwrap()
                .awaiting_deferred_target_report
        );

        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();
    }

    #[tokio::test]
    async fn codex_fallback_proceeds_at_deadline_when_jsonl_and_exact_process_verify() {
        let mut app = app_with_agent();
        let (terminal_id, source_home, target_home) = launch_ready_codex_transfer(&mut app);
        let now = std::time::Instant::now();
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .session_transfer
            .as_mut()
            .unwrap()
            .target_deadline = Some(now);
        let job = codex_resume_job(5151, "target-thread");

        assert!(app.reconcile_codex_session_transfer_readiness_with_job(
            &terminal_id,
            now,
            Some(&job)
        ));
        assert_eq!(
            app.state.terminals[&terminal_id]
                .session_transfer
                .as_ref()
                .unwrap()
                .phase,
            AgentSessionTransferPhase::AwaitingTarget,
            "the deadline starts the load-bearing JSONL check; it does not itself approve cutover"
        );
        assert!(app.handle_agent_session_transfer_runtime_verified_with_job(
            terminal_id.clone(),
            "transfer-1".into(),
            crate::session_transfer::RuntimeVerificationKind::Target,
            5151,
            Ok(()),
            Some(&job),
        ));
        finish_codex_target_blocker_observation(&mut app, &terminal_id, 5151, &job);
        assert_eq!(
            app.state.terminals[&terminal_id]
                .session_transfer
                .as_ref()
                .unwrap()
                .phase,
            AgentSessionTransferPhase::Completed,
            "verified content and process proof win after bounded blocker observation"
        );

        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();
    }

    #[tokio::test]
    async fn codex_fallback_rolls_back_when_jsonl_differs_after_settle() {
        let mut app = app_with_agent();
        let (terminal_id, source_home, target_home) = launch_ready_codex_transfer(&mut app);
        let observed_at = std::time::Instant::now();
        let job = codex_resume_job(6161, "target-thread");
        assert!(app.reconcile_codex_session_transfer_readiness_with_job(
            &terminal_id,
            observed_at,
            Some(&job)
        ));
        let target_path = app.state.terminals[&terminal_id]
            .session_transfer
            .as_ref()
            .unwrap()
            .target_transcript_path
            .clone()
            .unwrap();
        use std::io::Write as _;
        writeln!(
            std::fs::OpenOptions::new()
                .append(true)
                .open(target_path)
                .unwrap(),
            "{}",
            serde_json::json!({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{"type": "input_text", "text": "extra"}]
                }
            })
        )
        .unwrap();

        assert!(app.reconcile_codex_session_transfer_readiness_with_job(
            &terminal_id,
            observed_at + crate::app::agents::AGENT_START_SETTLE_DELAY,
            Some(&job)
        ));
        let transfer = app.state.terminals[&terminal_id]
            .session_transfer
            .as_ref()
            .unwrap()
            .clone();
        let verification = transfer.verified_visible_destination();
        assert!(verification.is_err());
        assert!(app.handle_agent_session_transfer_runtime_verified_with_job(
            terminal_id.clone(),
            "transfer-1".into(),
            crate::session_transfer::RuntimeVerificationKind::Target,
            6161,
            verification,
            Some(&job),
        ));
        let terminal = &app.state.terminals[&terminal_id];
        assert_eq!(
            terminal.session_transfer.as_ref().unwrap().phase,
            AgentSessionTransferPhase::RollingBack
        );
        assert!(terminal
            .session_transfer
            .as_ref()
            .unwrap()
            .error
            .as_deref()
            .unwrap()
            .contains("destination transcript did not verify"));
        assert_eq!(terminal.agent_account.as_deref(), Some("claude-source"));
        assert_eq!(terminal.agent_name.as_deref(), Some("reviewer"));
        assert!(terminal.pending_agent_resume_plan.is_some());

        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();
    }

    #[tokio::test]
    async fn codex_fallback_rolls_back_on_blocker_or_wrong_session_timeout() {
        let mut blocked = app_with_agent();
        let (blocked_id, source_home, target_home) = launch_ready_codex_transfer(&mut blocked);
        let observed_at = std::time::Instant::now();
        let job = codex_resume_job(7171, "target-thread");
        assert!(blocked.reconcile_codex_session_transfer_readiness_with_job(
            &blocked_id,
            observed_at,
            Some(&job)
        ));
        assert!(blocked.reconcile_codex_session_transfer_readiness_with_job(
            &blocked_id,
            observed_at + crate::app::agents::AGENT_START_SETTLE_DELAY,
            Some(&job)
        ));
        assert!(
            blocked.handle_agent_session_transfer_runtime_verified_with_job(
                blocked_id.clone(),
                "transfer-1".into(),
                crate::session_transfer::RuntimeVerificationKind::Target,
                7171,
                Ok(()),
                Some(&job),
            )
        );
        assert!(blocked.state.terminals[&blocked_id]
            .session_transfer
            .as_ref()
            .unwrap()
            .verification_observation_deadline
            .is_some());
        blocked
            .state
            .terminals
            .get_mut(&blocked_id)
            .unwrap()
            .set_detected_state(Some(Agent::Codex), AgentState::Blocked);
        assert!(blocked.reconcile_codex_session_transfer_readiness_with_job(
            &blocked_id,
            observed_at + crate::app::agents::AGENT_START_SETTLE_DELAY,
            Some(&job)
        ));
        assert_eq!(
            blocked.state.terminals[&blocked_id]
                .session_transfer
                .as_ref()
                .unwrap()
                .phase,
            AgentSessionTransferPhase::RollingBack
        );
        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();

        let mut timed_out = app_with_agent();
        let (timed_out_id, source_home, target_home) = launch_ready_codex_transfer(&mut timed_out);
        let now = std::time::Instant::now();
        timed_out
            .state
            .terminals
            .get_mut(&timed_out_id)
            .unwrap()
            .session_transfer
            .as_mut()
            .unwrap()
            .target_deadline = Some(now);
        let wrong_job = codex_resume_job(8181, "different-thread");
        assert!(
            timed_out.reconcile_codex_session_transfer_readiness_with_job(
                &timed_out_id,
                now,
                Some(&wrong_job)
            )
        );
        let transfer = timed_out.state.terminals[&timed_out_id]
            .session_transfer
            .as_ref()
            .unwrap();
        assert_eq!(transfer.phase, AgentSessionTransferPhase::RollingBack);
        assert!(transfer
            .error
            .as_deref()
            .unwrap()
            .contains("exact Codex resume process for session target-thread"));
        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();
    }

    #[tokio::test]
    async fn deferred_codex_report_mismatch_rolls_back_to_the_source() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let (terminal_id, source_home, target_home) = launch_ready_codex_transfer(&mut app);
        finish_codex_transfer_from_destination_proof(&mut app, &terminal_id, 9191);

        app.reconcile_agent_session_transfer_report(
            pane_id,
            "herdr:codex",
            "codex",
            crate::agent_resume::AgentSessionRef::id("wrong-thread").as_ref(),
            None,
            None,
            true,
        );
        let terminal = &app.state.terminals[&terminal_id];
        assert_eq!(
            terminal.session_transfer.as_ref().unwrap().phase,
            AgentSessionTransferPhase::RollingBack
        );
        assert_eq!(terminal.agent_account.as_deref(), Some("claude-source"));
        assert_eq!(terminal.agent_name.as_deref(), Some("reviewer"));
        assert_eq!(
            terminal
                .persisted_agent_session
                .as_ref()
                .map(|session| session.session_ref.value.as_str()),
            Some("sess-123")
        );

        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();
    }

    #[tokio::test]
    async fn confirmed_session_transfer_arms_target_but_keeps_source_ownership() {
        let mut app = app_with_agent();
        let (terminal_id, source_home, target_home) = arm_ready_session_transfer(&mut app);

        let response = confirm_and_finish_cutover_verification(&mut app, &terminal_id);
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::AgentInfo { agent } = success.result else {
            panic!("expected agent info");
        };
        assert_eq!(
            agent
                .session_transfer
                .as_ref()
                .and_then(|transfer| transfer.target_account.as_deref()),
            Some("codex-target"),
            "clients must be able to reopen a prepared confirmation with the exact target account"
        );
        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        let transfer = terminal.session_transfer.as_ref().unwrap();
        assert_eq!(transfer.phase, AgentSessionTransferPhase::LaunchingTarget);
        assert_eq!(terminal.agent_account.as_deref(), Some("codex-target"));
        assert_eq!(
            terminal
                .persisted_agent_session
                .as_ref()
                .map(|session| session.session_ref.value.as_str()),
            Some("sess-123"),
            "the source remains the durable owner until the target reports"
        );
        assert_eq!(
            terminal
                .pending_agent_resume_plan
                .as_ref()
                .map(|plan| plan.argv.as_slice()),
            Some(
                ["codex", "resume", "target-thread"]
                    .map(str::to_string)
                    .as_slice()
            )
        );
        assert_eq!(
            terminal.pending_launch_env,
            vec![(
                "CODEX_HOME".into(),
                target_home.to_string_lossy().into_owned()
            )]
        );

        assert!(
            app.begin_agent_session_transfer_rollback(&terminal_id, "forced target launch failure")
        );
        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(
            terminal.session_transfer.as_ref().unwrap().phase,
            AgentSessionTransferPhase::RollingBack
        );
        assert_eq!(terminal.agent_account.as_deref(), Some("claude-source"));
        assert_eq!(
            terminal
                .pending_agent_resume_plan
                .as_ref()
                .map(|plan| plan.argv.as_slice()),
            Some(
                ["claude", "--resume", "sess-123"]
                    .map(str::to_string)
                    .as_slice()
            )
        );
        assert_eq!(
            terminal.pending_launch_env,
            vec![(
                "CLAUDE_CONFIG_DIR".into(),
                source_home.to_string_lossy().into_owned()
            )]
        );
        assert!(app.fail_agent_session_transfer_rollback_launch(
            &terminal_id,
            "forced source shell failure"
        ));
        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(
            terminal.session_transfer.as_ref().unwrap().phase,
            AgentSessionTransferPhase::Failed
        );
        assert!(terminal.pending_agent_resume_plan.is_none());
        assert!(terminal.respawn_shell_on_exit);
        assert!(terminal
            .session_transfer
            .as_ref()
            .unwrap()
            .error
            .as_deref()
            .unwrap()
            .contains("source rollback could not launch"));
        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();
    }

    #[tokio::test]
    async fn target_shell_exit_during_rollback_keeps_the_source_resume_armed() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let (terminal_id, source_home, target_home) = arm_ready_session_transfer(&mut app);

        let response = confirm_and_finish_cutover_verification(&mut app, &terminal_id);
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        app.mark_session_transfer_runtime_launched(&terminal_id, "codex");
        assert!(app.begin_agent_session_transfer_rollback(
            &terminal_id,
            "target did not report the staged session"
        ));

        assert!(
            !app.session_transfer_process_exited(pane_id),
            "the target shell killed to begin rollback is not the resumed source exiting"
        );
        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(
            terminal.session_transfer.as_ref().unwrap().phase,
            AgentSessionTransferPhase::RollingBack
        );
        assert_eq!(
            terminal
                .pending_agent_resume_plan
                .as_ref()
                .map(|plan| plan.argv.as_slice()),
            Some(
                ["claude", "--resume", "sess-123"]
                    .map(str::to_string)
                    .as_slice()
            ),
            "the old target PaneDied must leave the source resume plan intact"
        );

        app.mark_session_transfer_runtime_launched(&terminal_id, "claude");
        assert!(
            app.session_transfer_process_exited(pane_id),
            "after the source launch starts, its exit is a real rollback failure"
        );
        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(
            terminal.session_transfer.as_ref().unwrap().phase,
            AgentSessionTransferPhase::Failed
        );
        assert!(terminal.pending_agent_resume_plan.is_none());

        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();
    }

    #[tokio::test]
    async fn stale_target_pane_died_cannot_fail_a_launched_source_rollback() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let (terminal_id, source_home, target_home) = arm_ready_session_transfer(&mut app);

        let response = confirm_and_finish_cutover_verification(&mut app, &terminal_id);
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        app.mark_session_transfer_runtime_launched(&terminal_id, "codex");
        assert!(app.begin_agent_session_transfer_rollback(
            &terminal_id,
            "target did not report the staged session"
        ));

        let (retired_target_runtime, _target_rx) =
            crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        let retired_target_epoch = retired_target_runtime.epoch();
        let (source_runtime, _source_rx) =
            crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        let source_epoch = source_runtime.epoch();
        assert_ne!(retired_target_epoch, source_epoch);

        app.handle_internal_event(crate::events::AppEvent::PaneDied {
            pane_id,
            runtime_epoch: Some(retired_target_epoch),
            exit_reason: crate::platform::ChildExitReason::Exited,
        });
        assert_eq!(
            app.state.terminals[&terminal_id]
                .session_transfer
                .as_ref()
                .unwrap()
                .phase,
            AgentSessionTransferPhase::RollingBack,
            "an unclaimed retired-runtime exit must be rejected during the no-runtime window"
        );

        app.terminal_runtimes
            .insert(terminal_id.clone(), source_runtime);
        app.mark_session_transfer_runtime_launched(&terminal_id, "claude");

        app.handle_internal_event(crate::events::AppEvent::PaneDied {
            pane_id,
            runtime_epoch: Some(retired_target_epoch),
            exit_reason: crate::platform::ChildExitReason::Exited,
        });

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(
            terminal.session_transfer.as_ref().unwrap().phase,
            AgentSessionTransferPhase::RollingBack,
            "a delayed target exit must not be attributed to the live source runtime"
        );
        assert_eq!(
            app.terminal_runtimes
                .get(&terminal_id)
                .map(crate::terminal::TerminalRuntime::epoch),
            Some(source_epoch),
            "the source rollback runtime must remain installed"
        );

        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.session_transfer = None;
            terminal.set_detected_state(Some(Agent::Claude), AgentState::Idle);
            terminal.set_input_prompt_kind(None);
        }
        let observed_at = std::time::Instant::now();
        assert!(!app.handle_internal_event_with_render_impact(
            crate::events::AppEvent::AgentProcessDetected {
                pane_id,
                runtime_epoch: Some(retired_target_epoch),
                agent: Agent::Codex,
                observed_at,
            }
        ));
        assert!(!app.handle_internal_event_with_render_impact(
            crate::events::AppEvent::StateChanged {
                pane_id,
                runtime_epoch: Some(retired_target_epoch),
                agent: Some(Agent::Codex),
                state: AgentState::Blocked,
                visible_blocker: true,
                visible_working: false,
                process_exited: false,
                observed_at,
            }
        ));
        assert!(!app.handle_internal_event_with_render_impact(
            crate::events::AppEvent::InputStateChanged {
                pane_id,
                runtime_epoch: Some(retired_target_epoch),
                prompt: Some(crate::detect::InputPromptKind::Confirm.into()),
            }
        ));
        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(terminal.detected_agent, Some(Agent::Claude));
        assert_eq!(terminal.fallback_state, AgentState::Idle);
        assert_eq!(terminal.input_prompt_kind, None);

        retired_target_runtime.shutdown();
        if let Some(runtime) = app.terminal_runtimes.remove(&terminal_id) {
            runtime.shutdown();
        }
        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();
    }

    #[tokio::test]
    async fn codex_source_rollback_uses_exact_process_and_native_jsonl_proof() {
        let mut app = app_with_agent();
        let (terminal_id, claude_home, codex_home) = reverse_ready_session_transfer(&mut app);
        let original_cwd = app.state.terminals[&terminal_id].cwd.clone();
        let response =
            app.handle_agent_transfer_session("req".into(), reverse_confirm_transfer_params());
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        assert!(app.handle_agent_session_transfer_cutover_verified(
            terminal_id.clone(),
            "transfer-1".into(),
            Ok(()),
        ));
        app.mark_session_transfer_runtime_launched(&terminal_id, "claude");
        assert!(
            app.begin_agent_session_transfer_rollback(&terminal_id, "forced Claude target failure")
        );
        app.mark_session_transfer_runtime_launched(&terminal_id, "codex");

        let observed_at = std::time::Instant::now();
        let job = codex_resume_job(9292, "target-thread");
        assert!(app.reconcile_codex_session_transfer_rollback_with_job(
            &terminal_id,
            observed_at,
            Some(&job),
        ));
        assert_eq!(
            app.state.terminals[&terminal_id]
                .session_transfer
                .as_ref()
                .unwrap()
                .phase,
            AgentSessionTransferPhase::RollingBack,
            "the exact process observation alone must not approve rollback"
        );
        assert!(app.reconcile_codex_session_transfer_rollback_with_job(
            &terminal_id,
            observed_at + crate::app::agents::AGENT_START_SETTLE_DELAY,
            Some(&job),
        ));
        assert_eq!(
            app.state.terminals[&terminal_id]
                .session_transfer
                .as_ref()
                .unwrap()
                .verification_in_flight,
            Some(crate::session_transfer::RuntimeVerificationKind::SourceRollback)
        );
        assert!(app.handle_agent_session_transfer_runtime_verified_with_job(
            terminal_id.clone(),
            "transfer-1".into(),
            crate::session_transfer::RuntimeVerificationKind::SourceRollback,
            9292,
            Ok(()),
            Some(&job),
        ));
        let observation_deadline = app.state.terminals[&terminal_id]
            .session_transfer
            .as_ref()
            .unwrap()
            .verification_observation_deadline
            .expect("the first source JSONL pass starts blocker observation");
        assert!(app.reconcile_codex_session_transfer_rollback_with_job(
            &terminal_id,
            observation_deadline,
            Some(&job),
        ));
        assert!(app.handle_agent_session_transfer_runtime_verified_with_job(
            terminal_id.clone(),
            "transfer-1".into(),
            crate::session_transfer::RuntimeVerificationKind::SourceRollback,
            9292,
            Ok(()),
            Some(&job),
        ));

        let terminal = &app.state.terminals[&terminal_id];
        let transfer = terminal.session_transfer.as_ref().unwrap();
        assert_eq!(transfer.phase, AgentSessionTransferPhase::RolledBack);
        assert_eq!(transfer.source_rollback_process.unwrap().pid, 9292);
        assert_eq!(terminal.agent_account.as_deref(), Some("codex-target"));
        assert_eq!(terminal.agent_name.as_deref(), Some("reviewer"));
        assert_eq!(terminal.manual_label.as_deref(), Some("session-transfer"));
        assert_eq!(terminal.cwd, original_cwd);
        assert_eq!(
            terminal
                .persisted_agent_session
                .as_ref()
                .map(|session| (session.agent.as_str(), session.session_ref.value.as_str())),
            Some(("codex", "target-thread"))
        );

        std::fs::remove_dir_all(claude_home).ok();
        std::fs::remove_dir_all(codex_home).ok();
    }

    #[tokio::test]
    async fn epoch_bound_pane_exit_starts_rollback_before_the_deadline() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let (terminal_id, source_home, target_home) = launch_ready_codex_transfer(&mut app);

        app.handle_internal_event_with_render_impact(crate::events::AppEvent::StateChanged {
            runtime_epoch: None,
            pane_id,
            agent: Some(Agent::Codex),
            state: AgentState::Unknown,
            visible_blocker: false,
            visible_working: false,
            process_exited: true,
            observed_at: std::time::Instant::now(),
        });

        assert_eq!(
            app.state.terminals[&terminal_id]
                .session_transfer
                .as_ref()
                .unwrap()
                .phase,
            AgentSessionTransferPhase::AwaitingTarget,
            "a detector exit without runtime identity is not transfer authority"
        );
        assert!(app.session_transfer_process_exited(pane_id));

        let terminal = &app.state.terminals[&terminal_id];
        let transfer = terminal.session_transfer.as_ref().unwrap();
        assert_eq!(transfer.phase, AgentSessionTransferPhase::RollingBack);
        assert!(transfer
            .error
            .as_deref()
            .unwrap()
            .contains("Codex resume command exited"));
        assert_eq!(terminal.agent_name.as_deref(), Some("reviewer"));
        assert_eq!(terminal.manual_label.as_deref(), Some("session-transfer"));
        assert_eq!(terminal.agent_account.as_deref(), Some("claude-source"));
        assert_eq!(
            terminal
                .pending_agent_resume_plan
                .as_ref()
                .map(|plan| plan.argv.as_slice()),
            Some(
                ["claude", "--resume", "sess-123"]
                    .map(str::to_string)
                    .as_slice()
            )
        );

        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();
    }

    #[tokio::test]
    async fn official_session_report_api_finishes_cutover_and_rollback() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();
        let (terminal_id, source_home, target_home) = arm_ready_session_transfer(&mut app);

        let response = confirm_and_finish_cutover_verification(&mut app, &terminal_id);
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        app.mark_session_transfer_runtime_launched(&terminal_id, "codex");
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_detected_state(Some(Agent::Codex), AgentState::Idle);
        let report = app.handle_pane_report_agent_session(
            "target-report".into(),
            PaneReportAgentSessionParams {
                pane_id: public_pane_id.clone(),
                source: "herdr:codex".into(),
                agent: "codex".into(),
                seq: Some(1),
                agent_session_id: Some("target-thread".into()),
                agent_session_path: Some(
                    target_home
                        .join("sessions/target-thread.jsonl")
                        .to_string_lossy()
                        .into_owned(),
                ),
                agent_session_cursor: None,
                agent_process_pid: None,
                resume_argv: None,
                session_start_source: Some("resume".into()),
            },
        );
        let _: SuccessResponse = serde_json::from_str(&report).unwrap();
        assert_eq!(
            app.state.terminals[&terminal_id]
                .session_transfer
                .as_ref()
                .unwrap()
                .phase,
            AgentSessionTransferPhase::Completed,
            "the real pane.report_agent_session API path must finalize target ownership"
        );
        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();

        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();
        let (terminal_id, source_home, target_home) = arm_ready_session_transfer(&mut app);
        let response = confirm_and_finish_cutover_verification(&mut app, &terminal_id);
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        app.mark_session_transfer_runtime_launched(&terminal_id, "codex");
        assert!(app.begin_agent_session_transfer_rollback(&terminal_id, "forced target failure"));
        app.mark_session_transfer_runtime_launched(&terminal_id, "claude");
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_detected_state(Some(Agent::Claude), AgentState::Idle);
        let report = app.handle_pane_report_agent_session(
            "source-report".into(),
            PaneReportAgentSessionParams {
                pane_id: public_pane_id,
                source: "herdr:claude".into(),
                agent: "claude".into(),
                seq: Some(2),
                agent_session_id: Some("sess-123".into()),
                agent_session_path: None,
                agent_session_cursor: None,
                agent_process_pid: None,
                resume_argv: None,
                session_start_source: Some("resume".into()),
            },
        );
        let _: SuccessResponse = serde_json::from_str(&report).unwrap();
        assert_eq!(
            app.state.terminals[&terminal_id]
                .session_transfer
                .as_ref()
                .unwrap()
                .phase,
            AgentSessionTransferPhase::RolledBack,
            "the source integration report must close the rollback transaction"
        );
        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();
    }

    #[tokio::test]
    async fn rejected_stale_session_report_cannot_reconcile_a_transfer() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let (terminal_id, source_home, target_home) = launch_ready_codex_transfer(&mut app);
        finish_codex_transfer_from_destination_proof(&mut app, &terminal_id, 9393);
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_detected_state(Some(Agent::Codex), AgentState::Idle);
        assert!(terminal
            .set_agent_session_ref_for_session_start(
                "herdr:codex".into(),
                "codex".into(),
                crate::agent_resume::AgentSessionRef::id("target-thread"),
                Some(100),
                Some("resume".into()),
            )
            .is_some());

        app.handle_internal_event_with_render_impact(
            crate::events::AppEvent::AgentSessionReported {
                pane_id,
                source: "herdr:codex".into(),
                agent_label: "codex".into(),
                seq: Some(99),
                session_ref: crate::agent_resume::AgentSessionRef::id("wrong-stale-thread"),
                session_path: None,
                session_cursor: None,
                process_pid: None,
                session_start_source: Some("resume".into()),
            },
        );

        let terminal = &app.state.terminals[&terminal_id];
        let transfer = terminal.session_transfer.as_ref().unwrap();
        assert_eq!(transfer.phase, AgentSessionTransferPhase::Completed);
        assert!(transfer.awaiting_deferred_target_report);
        assert_eq!(
            terminal
                .persisted_agent_session
                .as_ref()
                .map(|session| session.session_ref.value.as_str()),
            Some("target-thread")
        );

        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();
    }

    #[tokio::test]
    async fn accepted_wrong_rollback_report_fails_and_restores_intended_authority() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let (terminal_id, source_home, target_home) = launch_ready_codex_transfer(&mut app);
        assert!(app.begin_agent_session_transfer_rollback(&terminal_id, "forced target failure"));
        app.mark_session_transfer_runtime_launched(&terminal_id, "claude");
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_detected_state(Some(Agent::Claude), AgentState::Idle);

        app.handle_internal_event_with_render_impact(
            crate::events::AppEvent::AgentSessionReported {
                pane_id,
                source: "herdr:claude".into(),
                agent_label: "claude".into(),
                seq: Some(10_000),
                session_ref: crate::agent_resume::AgentSessionRef::id("wrong-source-session"),
                session_path: None,
                session_cursor: None,
                process_pid: None,
                session_start_source: Some("resume".into()),
            },
        );

        let terminal = &app.state.terminals[&terminal_id];
        let transfer = terminal.session_transfer.as_ref().unwrap();
        assert_eq!(transfer.phase, AgentSessionTransferPhase::Failed);
        assert!(transfer
            .error
            .as_deref()
            .unwrap()
            .contains("source rollback reported a different native session"));
        assert!(terminal.hook_authority.is_none());
        assert_eq!(
            terminal
                .persisted_agent_session
                .as_ref()
                .map(|session| session.session_ref.value.as_str()),
            Some("sess-123")
        );

        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();
    }

    #[tokio::test]
    async fn confirmation_refuses_changed_destination_without_stopping_source() {
        let mut app = app_with_agent();
        let (terminal_id, source_home, target_home) = arm_ready_session_transfer(&mut app);
        let target_path = app.state.terminals[&terminal_id]
            .session_transfer
            .as_ref()
            .unwrap()
            .target_transcript_path
            .clone()
            .unwrap();
        std::fs::write(target_path, b"tampered after review\n").unwrap();

        let response = app.handle_agent_transfer_session("req".into(), confirm_transfer_params());
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        let transfer = app.state.terminals[&terminal_id]
            .session_transfer
            .as_ref()
            .unwrap()
            .clone();
        let verification = crate::session_transfer::verify_unchanged_transcripts(
            &transfer.source_config_home,
            transfer.source_path.as_ref().unwrap(),
            transfer.source_fingerprint.as_ref().unwrap(),
            &transfer.target_config_home,
            transfer.target_transcript_path.as_ref().unwrap(),
            transfer.target_fingerprint.as_ref().unwrap(),
        );
        assert!(verification.is_err());
        assert!(!app.handle_agent_session_transfer_cutover_verified(
            terminal_id.clone(),
            "transfer-1".into(),
            verification,
        ));
        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(
            terminal.session_transfer.as_ref().unwrap().phase,
            AgentSessionTransferPhase::Failed
        );
        assert_eq!(terminal.agent_account.as_deref(), Some("claude-source"));
        assert!(terminal.pending_agent_resume_plan.is_none());
        assert!(app.terminal_runtimes.get(&terminal_id).is_some());
        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();
    }

    #[tokio::test]
    async fn cutover_refuses_target_account_registry_drift_before_stopping_source() {
        let mut app = app_with_agent();
        let (terminal_id, source_home, target_home) = arm_ready_session_transfer(&mut app);

        let response = app.handle_agent_transfer_session("req".into(), confirm_transfer_params());
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        app.loaded_accounts
            .retain(|account| account.id != "codex-target");

        assert!(!app.handle_agent_session_transfer_cutover_verified(
            terminal_id.clone(),
            "transfer-1".into(),
            Ok(()),
        ));
        let terminal = &app.state.terminals[&terminal_id];
        let transfer = terminal.session_transfer.as_ref().unwrap();
        assert_eq!(transfer.phase, AgentSessionTransferPhase::Failed);
        assert!(transfer
            .error
            .as_deref()
            .unwrap()
            .contains("target account routing is no longer available"));
        assert_eq!(terminal.agent_account.as_deref(), Some("claude-source"));
        assert!(terminal.pending_agent_resume_plan.is_none());
        assert!(app.terminal_runtimes.get(&terminal_id).is_some());

        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();
    }

    #[tokio::test]
    async fn cutover_verification_timeout_fails_without_stopping_source() {
        let mut app = app_with_agent();
        let (terminal_id, source_home, target_home) = arm_ready_session_transfer(&mut app);
        let response = app.handle_agent_transfer_session("req".into(), confirm_transfer_params());
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        let deadline = app.state.terminals[&terminal_id]
            .session_transfer
            .as_ref()
            .unwrap()
            .target_deadline
            .unwrap();

        assert!(app.expire_session_transfer_deadlines(deadline));
        let terminal = &app.state.terminals[&terminal_id];
        let transfer = terminal.session_transfer.as_ref().unwrap();
        assert_eq!(transfer.phase, AgentSessionTransferPhase::Failed);
        assert!(transfer
            .error
            .as_deref()
            .unwrap()
            .contains("source stayed running"));
        assert_eq!(terminal.agent_account.as_deref(), Some("claude-source"));
        assert!(terminal.pending_agent_resume_plan.is_none());
        assert!(app.terminal_runtimes.get(&terminal_id).is_some());

        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();
    }

    #[tokio::test]
    async fn rollback_refuses_source_account_registry_drift_without_false_recovery() {
        let mut app = app_with_agent();
        let (terminal_id, source_home, target_home) = launch_ready_codex_transfer(&mut app);
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .pending_agent_resume_plan = None;
        app.loaded_accounts
            .retain(|account| account.id != "claude-source");

        assert!(app.begin_agent_session_transfer_rollback(&terminal_id, "forced target failure"));
        let terminal = &app.state.terminals[&terminal_id];
        let transfer = terminal.session_transfer.as_ref().unwrap();
        assert_eq!(transfer.phase, AgentSessionTransferPhase::Failed);
        assert!(transfer
            .error
            .as_deref()
            .unwrap()
            .contains("source rollback account routing is no longer available"));
        assert_eq!(terminal.agent_account.as_deref(), Some("codex-target"));
        assert!(terminal.pending_agent_resume_plan.is_none());

        std::fs::remove_dir_all(source_home).ok();
        std::fs::remove_dir_all(target_home).ok();
    }

    #[tokio::test]
    async fn agent_restart_omp_uses_path_resume() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_agent_name("omp-seat".into());
            terminal.set_detected_state(Some(Agent::Omp), AgentState::Working);
            terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: "herdr:omp".into(),
                agent: "omp".into(),
                session_ref: crate::agent_resume::AgentSessionRef::path(absolute_session_path(
                    "omp-sess.jsonl",
                ))
                .unwrap(),
            });
        }
        let (runtime, _rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(pane_id, runtime);

        let response = app.handle_agent_restart(
            "req".into(),
            AgentRestartParams {
                target: "omp-seat".into(),
                account: None,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        let plan = app.state.terminals[&terminal_id]
            .pending_agent_resume_plan
            .as_ref()
            .expect("restart arms a resume plan");
        assert_eq!(
            plan.argv,
            vec![
                "omp".to_string(),
                format!("--resume={}", absolute_session_path("omp-sess.jsonl"))
            ]
        );
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// A fake topics build: an executable file and a config path. On Windows any
    /// regular file counts as executable, so only Unix needs the mode bits.
    fn topics_build(name: &str) -> (crate::config::TopicsConfig, String, String) {
        let dir =
            std::env::temp_dir().join(format!("herdr-topics-build-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let binary = dir.join("omp");
        std::fs::write(&binary, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let config = dir.join("topics.yml");
        let topics = crate::config::TopicsConfig {
            omp_binary: Some(binary.clone()),
            omp_config: Some(config.clone()),
        };
        (
            topics,
            binary.display().to_string(),
            config.display().to_string(),
        )
    }

    fn arm_omp_agent(app: &mut App, name: &str) -> crate::terminal::TerminalId {
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_agent_name(name.into());
            terminal.set_detected_state(Some(Agent::Omp), AgentState::Working);
            terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: "herdr:omp".into(),
                agent: "omp".into(),
                session_ref: crate::agent_resume::AgentSessionRef::path(absolute_session_path(
                    "omp-topics-sess.jsonl",
                ))
                .unwrap(),
            });
        }
        let (runtime, _rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(pane_id, runtime);
        terminal_id
    }

    fn set_topics(app: &mut App, target: &str, enabled: bool) -> String {
        app.handle_agent_topics_set_enabled(
            "req".into(),
            AgentTopicsSetEnabledParams {
                target: target.into(),
                enabled,
                when_idle: false,
            },
        )
    }

    fn set_topics_when_idle(app: &mut App, target: &str, enabled: bool) -> String {
        app.handle_agent_topics_set_enabled(
            "req".into(),
            AgentTopicsSetEnabledParams {
                target: target.into(),
                enabled,
                when_idle: true,
            },
        )
    }

    /// `(changed, topics_enabled, agent)` of a switch done now (or not needed).
    fn switched(response: &str) -> (bool, bool, crate::api::schema::AgentInfo) {
        let (changed, topics_enabled, scheduled, agent) = topics_switched(response);
        assert!(!scheduled, "{response}");
        (changed, topics_enabled, agent)
    }

    /// `(changed, topics_enabled, agent)` of a switch left for the next idle transition.
    fn scheduled_switch(response: &str) -> (bool, bool, crate::api::schema::AgentInfo) {
        let (changed, topics_enabled, scheduled, agent) = topics_switched(response);
        assert!(scheduled, "{response}");
        (changed, topics_enabled, agent)
    }

    fn topics_switched(response: &str) -> (bool, bool, bool, crate::api::schema::AgentInfo) {
        let success: SuccessResponse = serde_json::from_str(response).expect(response);
        let ResponseResult::AgentTopicsSwitched {
            agent,
            changed,
            topics_enabled,
            scheduled,
        } = success.result
        else {
            panic!("{response}");
        };
        (changed, topics_enabled, scheduled, agent)
    }

    /// The detector reports the omp agent in the root pane as `state`.
    fn report_omp_state(app: &mut App, state: AgentState) {
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        app.handle_internal_event(crate::events::AppEvent::StateChanged {
            pane_id,
            runtime_epoch: None,
            agent: Some(Agent::Omp),
            state,
            visible_blocker: false,
            visible_working: state == AgentState::Working,
            process_exited: false,
            observed_at: std::time::Instant::now(),
        });
    }

    fn listed_topics_switch_pending(app: &mut App) -> bool {
        let list: SuccessResponse = serde_json::from_str(
            &app.handle_agent_list("list".into(), AgentListParams { local_only: true }),
        )
        .expect("agent.list response");
        let ResponseResult::AgentList { agents, .. } = list.result else {
            panic!("expected an agent list");
        };
        agents
            .iter()
            .find(|agent| agent.name.as_deref() == Some("ordinals"))
            .expect("ordinals is listed")
            .topics_switch_pending
    }

    fn error_code(response: &str) -> String {
        let error: crate::api::schema::ErrorResponse =
            serde_json::from_str(response).expect(response);
        error.error.code
    }

    fn armed_argv(app: &App, terminal_id: &crate::terminal::TerminalId) -> Vec<String> {
        app.state.terminals[terminal_id]
            .pending_agent_resume_plan
            .as_ref()
            .expect("the switch arms a resume plan")
            .argv
            .clone()
    }

    fn omp_resume_arg() -> String {
        format!(
            "--resume={}",
            absolute_session_path("omp-topics-sess.jsonl")
        )
    }

    #[tokio::test]
    async fn topics_enable_relaunches_on_the_topics_build_resuming_the_same_session() {
        let mut app = app_with_agent();
        let (topics, binary, config) = topics_build("enable");
        app.topics_config = topics;
        let terminal_id = arm_omp_agent(&mut app, "ordinals");

        let (changed, enabled, _) = switched(&set_topics(&mut app, "ordinals", true));

        assert!(changed && enabled);
        assert_eq!(
            armed_argv(&app, &terminal_id),
            vec![binary, "--config".into(), config, omp_resume_arg()]
        );
        let terminal = &app.state.terminals[&terminal_id];
        assert!(terminal.agent_topics_enabled);
        // The same seat comes back: the name is kept and the restart is in flight,
        // so the relaunch on the same session reclaims it (#485).
        assert_eq!(terminal.agent_name.as_deref(), Some("ordinals"));
        assert!(terminal.restart_in_flight());
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn topics_disable_relaunches_on_the_stock_omp() {
        let mut app = app_with_agent();
        app.topics_config = topics_build("disable").0;
        let terminal_id = arm_omp_agent(&mut app, "ordinals");
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .agent_topics_enabled = true;

        let (changed, enabled, agent) = switched(&set_topics(&mut app, "ordinals", false));

        assert!(changed && !enabled);
        assert_eq!(agent.topics_enabled, Some(false));
        assert_eq!(
            armed_argv(&app, &terminal_id),
            vec!["omp".to_string(), omp_resume_arg()]
        );
        assert!(!app.state.terminals[&terminal_id].agent_topics_enabled);
        assert_eq!(
            app.state.terminals[&terminal_id].agent_name.as_deref(),
            Some("ordinals")
        );
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn a_plain_restart_keeps_the_topics_build_the_switch_chose() {
        let mut app = app_with_agent();
        let (topics, binary, config) = topics_build("restart");
        app.topics_config = topics;
        let terminal_id = arm_omp_agent(&mut app, "ordinals");
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .agent_topics_enabled = true;

        let response = app.handle_agent_restart(
            "req".into(),
            AgentRestartParams {
                target: "ordinals".into(),
                account: None,
            },
        );

        assert!(response.contains("\"agent_info\""), "{response}");
        assert_eq!(
            armed_argv(&app, &terminal_id),
            vec![binary, "--config".into(), config, omp_resume_arg()]
        );
        assert!(app.state.terminals[&terminal_id].agent_topics_enabled);
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn a_resume_after_restore_runs_on_the_build_the_terminal_records() {
        let mut app = app_with_agent();
        let (topics, binary, config) = topics_build("restore");
        app.topics_config = topics;
        let plan = crate::agent_resume::plan(
            "herdr:omp",
            "omp",
            &crate::agent_resume::AgentSessionRef::path(absolute_session_path(
                "omp-topics-sess.jsonl",
            ))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            app.topics_build_plan(plan.clone(), true).argv,
            vec![binary.clone(), "--config".into(), config, omp_resume_arg()]
        );
        // Switched off again: a plan that a topics-build agent reported comes back on stock omp.
        let on_build = app.topics_build_plan(plan.clone(), true);
        assert_eq!(
            app.topics_build_plan(on_build, false).argv,
            vec!["omp".to_string(), omp_resume_arg()]
        );
        assert_eq!(app.topics_build_plan(plan.clone(), false), plan);
    }

    #[tokio::test]
    async fn agent_list_advertises_the_topics_switch_from_the_live_config() {
        let mut app = app_with_agent();
        let advertised = |app: &mut App| {
            let list: serde_json::Value = serde_json::from_str(
                &app.handle_agent_list("list".into(), AgentListParams { local_only: true }),
            )
            .unwrap();
            list["result"]["origin_capabilities"]["agent_topics_switch"].clone()
        };
        assert_eq!(advertised(&mut app), serde_json::json!(false));
        // Federation polls agent.list, not ping: a peer with the build configured
        // must say so here, or every forwarded switch is refused at home.
        app.topics_config = topics_build("advertise").0;
        assert_eq!(advertised(&mut app), serde_json::json!(true));
    }

    #[tokio::test]
    async fn switching_off_drops_the_topics_config_from_a_bare_name_reported_argv() {
        let mut app = app_with_agent();
        let (topics, _, config) = topics_build("bare-name");
        app.topics_config = topics;
        let reported = crate::agent_resume::AgentResumePlan {
            agent: "omp".into(),
            argv: vec![
                "omp".into(),
                "--config".into(),
                config.clone(),
                omp_resume_arg(),
            ],
            dedupe_key: "omp-bare".into(),
        };
        assert_eq!(
            app.topics_build_plan(reported.clone(), false).argv,
            vec!["omp".to_string(), omp_resume_arg()]
        );
        // A config of the user's own is not the topics one, and stays.
        let own = crate::agent_resume::AgentResumePlan {
            argv: vec![
                "omp".into(),
                "--config".into(),
                "/etc/omp/mine.yml".into(),
                omp_resume_arg(),
            ],
            ..reported
        };
        assert_eq!(app.topics_build_plan(own.clone(), false), own);
    }

    #[tokio::test]
    async fn switching_to_the_state_the_agent_is_in_restarts_nothing() {
        let mut app = app_with_agent();
        app.topics_config = topics_build("noop").0;
        let terminal_id = arm_omp_agent(&mut app, "ordinals");

        let (changed, enabled, agent) = switched(&set_topics(&mut app, "ordinals", false));
        assert!(!changed && !enabled);
        assert_eq!(agent.topics_enabled, Some(false));
        assert!(app.state.terminals[&terminal_id]
            .pending_agent_resume_plan
            .is_none());

        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .agent_topics_enabled = true;
        let (changed, enabled, _) = switched(&set_topics(&mut app, "ordinals", true));
        assert!(!changed && enabled);
        assert!(app.state.terminals[&terminal_id]
            .pending_agent_resume_plan
            .is_none());
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn when_idle_on_an_idle_agent_switches_now() {
        let mut app = app_with_agent();
        let (topics, binary, config) = topics_build("when-idle-now");
        app.topics_config = topics;
        let terminal_id = arm_omp_agent(&mut app, "ordinals");
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_detected_state(Some(Agent::Omp), AgentState::Idle);

        let (changed, enabled, agent) = switched(&set_topics_when_idle(&mut app, "ordinals", true));

        assert!(changed && enabled);
        assert!(!agent.topics_switch_pending);
        assert_eq!(
            armed_argv(&app, &terminal_id),
            vec![binary, "--config".into(), config, omp_resume_arg()]
        );
        let terminal = &app.state.terminals[&terminal_id];
        assert!(terminal.agent_topics_enabled);
        assert_eq!(terminal.topics_switch_pending, None);
        assert!(terminal.restart_in_flight());
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn when_idle_on_a_busy_agent_switches_at_its_next_idle_transition_only() {
        let mut app = app_with_agent();
        let (topics, binary, config) = topics_build("when-idle-busy");
        app.topics_config = topics;
        // `arm_omp_agent` leaves the agent working, mid-turn.
        let terminal_id = arm_omp_agent(&mut app, "ordinals");
        let baseline = app
            .event_hub
            .events_after(0)
            .last()
            .map_or(0, |(sequence, _)| *sequence);

        let (changed, enabled, agent) =
            scheduled_switch(&set_topics_when_idle(&mut app, "ordinals", true));

        // Scheduled, not applied: the agent still runs the stock omp and keeps its turn.
        assert!(changed && !enabled);
        assert!(agent.topics_switch_pending);
        assert_eq!(agent.topics_enabled, Some(false));
        let terminal = &app.state.terminals[&terminal_id];
        assert!(terminal.pending_agent_resume_plan.is_none());
        assert!(!terminal.restart_in_flight());
        assert!(!terminal.agent_topics_enabled);
        assert_eq!(terminal.topics_switch_pending, Some(true));
        assert!(app
            .event_hub
            .events_after(baseline)
            .iter()
            .any(|(_, event)| { event.event == crate::api::schema::EventKind::PaneUpdated }));

        // Still working: nothing happens.
        report_omp_state(&mut app, AgentState::Working);
        assert!(app.state.terminals[&terminal_id]
            .pending_agent_resume_plan
            .is_none());
        assert_eq!(
            app.state.terminals[&terminal_id].topics_switch_pending,
            Some(true)
        );

        // The turn ends: the switch is armed, not applied in the idle handler itself.
        report_omp_state(&mut app, AgentState::Idle);
        assert!(app.state.terminals[&terminal_id]
            .pending_agent_resume_plan
            .is_none());
        assert!(!app.apply_due_topics_switches(std::time::Instant::now()));
        assert!(app.state.terminals[&terminal_id]
            .pending_agent_resume_plan
            .is_none());

        // Quiet past the window: the switch applies on the same session.
        assert!(app.apply_due_topics_switches(std::time::Instant::now() + QUIET_ELAPSED));
        assert_eq!(
            armed_argv(&app, &terminal_id),
            vec![binary, "--config".into(), config, omp_resume_arg()]
        );
        let terminal = &app.state.terminals[&terminal_id];
        assert!(terminal.agent_topics_enabled);
        assert_eq!(terminal.topics_switch_pending, None);
        assert!(terminal.restart_in_flight());
        assert_eq!(terminal.agent_name.as_deref(), Some("ordinals"));
        assert!(
            !app.agent_info_for_target("ordinals")
                .unwrap()
                .topics_switch_pending
        );
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// Comfortably past `TOPICS_SWITCH_QUIET`.
    const QUIET_ELAPSED: Duration = Duration::from_secs(10);

    /// Every byte the agent's pty was sent so far.
    fn written(rx: &mut tokio::sync::mpsc::Receiver<Bytes>) -> Vec<u8> {
        let mut bytes = Vec::new();
        while let Ok(chunk) = rx.try_recv() {
            bytes.extend_from_slice(&chunk);
        }
        bytes
    }

    /// A busy agent with a `when_idle` switch to topics on, and a pty to watch.
    fn busy_agent_with_pending_switch(
        app: &mut App,
        name: &str,
    ) -> (
        crate::terminal::TerminalId,
        tokio::sync::mpsc::Receiver<Bytes>,
    ) {
        app.topics_config = topics_build(name).0;
        let terminal_id = arm_omp_agent(app, "ordinals");
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let (runtime, rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(pane_id, runtime);
        scheduled_switch(&set_topics_when_idle(app, "ordinals", true));
        (terminal_id, rx)
    }

    /// The switch is still waiting, nothing relaunched, and it comes back at the
    /// next idle transition.
    fn assert_switch_waits_for_the_next_idle(
        app: &mut App,
        terminal_id: &crate::terminal::TerminalId,
    ) {
        assert!(!app.apply_due_topics_switches(std::time::Instant::now() + QUIET_ELAPSED));
        let terminal = &app.state.terminals[terminal_id];
        assert!(terminal.pending_agent_resume_plan.is_none());
        assert!(!terminal.restart_in_flight());
        assert_eq!(terminal.topics_switch_pending, Some(true));

        report_omp_state(app, AgentState::Working);
        report_omp_state(app, AgentState::Idle);
        assert!(app.apply_due_topics_switches(std::time::Instant::now() + QUIET_ELAPSED));
        let terminal = &app.state.terminals[terminal_id];
        assert!(terminal.pending_agent_resume_plan.is_some());
        assert!(terminal.agent_topics_enabled);
        assert_eq!(terminal.topics_switch_pending, None);
    }

    #[tokio::test]
    async fn an_agent_prompt_after_the_idle_report_is_submitted_and_defers_the_switch() {
        let mut app = app_with_agent();
        let (terminal_id, mut rx) = busy_agent_with_pending_switch(&mut app, "when-idle-prompt");

        // The turn ends, and a prompt arrives before the agent reports working again.
        report_omp_state(&mut app, AgentState::Idle);
        let response = start_deferred_agent_prompt(
            &mut app,
            "prompt",
            AgentPromptParams {
                target: "ordinals".into(),
                text: "publish the next lenscale build".into(),
                wait: None,
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
            },
        )
        .recv_timeout(Duration::from_secs(2))
        .expect("agent prompt responds after submission");

        let success: SuccessResponse = serde_json::from_str(&response).expect(&response);
        assert!(
            matches!(success.result, ResponseResult::AgentPrompted { .. }),
            "{response}"
        );
        let written = written(&mut rx);
        assert!(
            written.starts_with(b"publish the next lenscale build") && written.ends_with(b"\r"),
            "the prompt and its Enter reach the agent: {:?}",
            String::from_utf8_lossy(&written)
        );
        assert_switch_waits_for_the_next_idle(&mut app, &terminal_id);
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn pane_input_after_the_idle_report_defers_the_switch() {
        let mut app = app_with_agent();
        let (terminal_id, mut rx) = busy_agent_with_pending_switch(&mut app, "when-idle-input");
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let public_pane_id = app.public_pane_id(0, pane_id).expect("public pane id");

        report_omp_state(&mut app, AgentState::Idle);
        let response = app.handle_pane_send_text(
            "input".into(),
            crate::api::schema::PaneSendTextParams {
                pane_id: public_pane_id,
                text: "and then the docs".into(),
                input_source: None,
                bracketed: false,
            },
        );

        assert!(response.contains("\"result\""), "{response}");
        assert_eq!(written(&mut rx), b"and then the docs");
        assert_switch_waits_for_the_next_idle(&mut app, &terminal_id);
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// Deliver `events` the way `ClientShellPaneInput` does for an attached
    /// client: straight to the pane runtime, with no API handler in between.
    fn client_shell_pane_input(app: &App, events: &[crate::protocol::ClientPaneInputEvent]) {
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let runtime = app
            .state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .expect("agent runtime");
        crate::server::pane_input::test_apply_client_pane_input_events(runtime, events)
            .expect("client input applies");
    }

    #[tokio::test]
    async fn client_keystrokes_after_the_idle_report_defer_the_switch() {
        let mut app = app_with_agent();
        let (terminal_id, mut rx) = busy_agent_with_pending_switch(&mut app, "when-idle-keys");

        report_omp_state(&mut app, AgentState::Idle);
        client_shell_pane_input(
            &app,
            &[
                crate::protocol::ClientPaneInputEvent::Key {
                    code: crate::protocol::ClientKeyCode::Char('y'),
                    modifiers: 0,
                    kind: crate::protocol::ClientKeyKind::Press,
                    repeat_count: 1,
                    shifted_codepoint: None,
                    generated_text: Some("y".into()),
                    tracks_release: false,
                    physical_key_id: None,
                    windows_record: None,
                },
                crate::protocol::ClientPaneInputEvent::TextCommit("es, ship it".into()),
            ],
        );

        assert_eq!(written(&mut rx), b"yes, ship it");
        assert_switch_waits_for_the_next_idle(&mut app, &terminal_id);
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn a_client_paste_after_the_idle_report_defers_the_switch() {
        let mut app = app_with_agent();
        let (terminal_id, mut rx) = busy_agent_with_pending_switch(&mut app, "when-idle-paste");

        report_omp_state(&mut app, AgentState::Idle);
        client_shell_pane_input(
            &app,
            &[crate::protocol::ClientPaneInputEvent::Paste(
                "the release notes".into(),
            )],
        );

        let written = written(&mut rx);
        assert!(
            String::from_utf8_lossy(&written).contains("the release notes"),
            "the paste reaches the agent: {:?}",
            String::from_utf8_lossy(&written)
        );
        assert_switch_waits_for_the_next_idle(&mut app, &terminal_id);
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn a_prompt_accepted_before_a_queued_idle_report_arms_nothing() {
        let mut app = app_with_agent();
        let (terminal_id, mut rx) = busy_agent_with_pending_switch(&mut app, "when-idle-stale");
        report_omp_state(&mut app, AgentState::Working);

        // The prompt is accepted and fully written (Enter included) while the
        // agent's idle report from the end of the last turn still waits in the
        // queue; the agent has not reported the new turn yet.
        let response = run_deferred_agent_prompt(
            &mut app,
            "prompt",
            AgentPromptParams {
                target: "ordinals".into(),
                text: "now the changelog".into(),
                wait: None,
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
            },
        );
        assert!(response.contains("\"result\""), "{response}");
        assert!(written(&mut rx).ends_with(b"\r"));
        report_omp_state(&mut app, AgentState::Idle);

        assert!(!app.topics_switch_armed.contains_key(&terminal_id));
        assert_switch_waits_for_the_next_idle(&mut app, &terminal_id);
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn an_immediate_switch_over_a_pending_one_announces_it() {
        let mut app = app_with_agent();
        app.topics_config = topics_build("when-idle-takeover").0;
        let terminal_id = arm_omp_agent(&mut app, "ordinals");
        scheduled_switch(&set_topics_when_idle(&mut app, "ordinals", true));
        let baseline = app
            .event_hub
            .events_after(0)
            .last()
            .map_or(0, |(sequence, _)| *sequence);

        let (changed, enabled, agent) = switched(&set_topics(&mut app, "ordinals", true));

        assert!(changed && enabled && !agent.topics_switch_pending);
        assert_eq!(
            app.state.terminals[&terminal_id].topics_switch_pending,
            None
        );
        assert!(app
            .event_hub
            .events_after(baseline)
            .iter()
            .any(|(_, event)| event.event == crate::api::schema::EventKind::PaneUpdated));
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn unarchive_keeps_a_pending_switch_until_the_relaunch_applies_it() {
        let mut app = app_with_agent();
        app.topics_config = topics_build("when-idle-archive").0;
        let terminal_id = arm_omp_agent(&mut app, "ordinals");
        // Unarchive resumes only a session file that still exists.
        let session =
            absolute_session_path(&format!("omp-topics-archive-{}.jsonl", std::process::id()));
        std::fs::write(&session, "").expect("session file");
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: "herdr:omp".into(),
                agent: "omp".into(),
                session_ref: crate::agent_resume::AgentSessionRef::path(session.clone()).unwrap(),
            });
        scheduled_switch(&set_topics_when_idle(&mut app, "ordinals", true));
        let archived = app.handle_agent_archive(
            "archive".into(),
            AgentArchiveParams {
                target: "ordinals".into(),
                reason: None,
                by: None,
                parked_work: Vec::new(),
                force: true,
            },
        );
        assert!(archived.contains("\"result\""), "{archived}");

        // Archived, the agent still runs (and reports) the build it ran, with the
        // switch waiting.
        let record = &app.state.archived_agents[0];
        assert!(!record.topics_enabled);
        assert_eq!(record.topics_switch_pending, Some(true));
        assert!(listed_topics_switch_pending(&mut app));

        let unarchived = app.handle_agent_unarchive(
            "unarchive".into(),
            AgentUnarchiveParams {
                target: "ordinals".into(),
                fresh: false,
            },
        );
        assert!(unarchived.contains("\"result\""), "{unarchived}");

        // The relaunch is the launch the switch waited for.
        let terminal = &app.state.terminals[&terminal_id];
        assert!(terminal.agent_topics_enabled);
        assert_eq!(terminal.topics_switch_pending, None);
        super::super::test_support::shutdown_test_runtimes(&mut app);
        let _ = std::fs::remove_file(&session);
    }

    #[tokio::test]
    async fn agent_list_and_get_report_a_pending_topics_switch() {
        let mut app = app_with_agent();
        app.topics_config = topics_build("when-idle-listed").0;
        arm_omp_agent(&mut app, "ordinals");
        assert!(!listed_topics_switch_pending(&mut app));

        scheduled_switch(&set_topics_when_idle(&mut app, "ordinals", true));

        assert!(listed_topics_switch_pending(&mut app));
        let got: serde_json::Value = serde_json::from_str(&app.handle_agent_get(
            "get".into(),
            AgentTarget {
                target: "ordinals".into(),
            },
        ))
        .unwrap();
        assert_eq!(
            got["result"]["agent"]["topics_switch_pending"],
            serde_json::json!(true),
            "{got}"
        );
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn a_newer_topics_call_replaces_or_cancels_a_pending_switch() {
        let mut app = app_with_agent();
        let (topics, binary, config) = topics_build("when-idle-replace");
        app.topics_config = topics;
        let terminal_id = arm_omp_agent(&mut app, "ordinals");

        // Asking for the build the agent runs now cancels the pending switch.
        scheduled_switch(&set_topics_when_idle(&mut app, "ordinals", true));
        let (changed, enabled, agent) = switched(&set_topics(&mut app, "ordinals", false));
        assert!(!changed && !enabled);
        assert!(!agent.topics_switch_pending);
        assert_eq!(
            app.state.terminals[&terminal_id].topics_switch_pending,
            None
        );
        // A `when_idle` call back to the current state cancels it too.
        scheduled_switch(&set_topics_when_idle(&mut app, "ordinals", true));
        let (changed, _, _) = switched(&set_topics_when_idle(&mut app, "ordinals", false));
        assert!(!changed);
        assert_eq!(
            app.state.terminals[&terminal_id].topics_switch_pending,
            None
        );
        // Cancelled for good: the next idle transition relaunches nothing.
        report_omp_state(&mut app, AgentState::Idle);
        assert!(app.state.terminals[&terminal_id]
            .pending_agent_resume_plan
            .is_none());
        assert!(!app.state.terminals[&terminal_id].agent_topics_enabled);

        // An immediate call replaces a pending switch: it relaunches now.
        report_omp_state(&mut app, AgentState::Working);
        scheduled_switch(&set_topics_when_idle(&mut app, "ordinals", true));
        let (changed, enabled, _) = switched(&set_topics(&mut app, "ordinals", true));
        assert!(changed && enabled);
        assert_eq!(
            armed_argv(&app, &terminal_id),
            vec![binary, "--config".into(), config, omp_resume_arg()]
        );
        assert_eq!(
            app.state.terminals[&terminal_id].topics_switch_pending,
            None
        );
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn a_plain_restart_before_the_idle_transition_applies_the_pending_switch() {
        let mut app = app_with_agent();
        let (topics, binary, config) = topics_build("when-idle-restart");
        app.topics_config = topics;
        let terminal_id = arm_omp_agent(&mut app, "ordinals");
        scheduled_switch(&set_topics_when_idle(&mut app, "ordinals", true));

        let baseline = app
            .event_hub
            .events_after(0)
            .last()
            .map_or(0, |(sequence, _)| *sequence);

        let response = app.handle_agent_restart(
            "req".into(),
            AgentRestartParams {
                target: "ordinals".into(),
                account: None,
            },
        );

        // The response describes the relaunch: switched, nothing pending any more.
        let success: SuccessResponse = serde_json::from_str(&response).expect(&response);
        let ResponseResult::AgentInfo { agent } = success.result else {
            panic!("{response}");
        };
        assert_eq!(agent.topics_enabled, Some(true));
        assert!(!agent.topics_switch_pending);
        assert!(app
            .event_hub
            .events_after(baseline)
            .iter()
            .any(|(_, event)| event.event == crate::api::schema::EventKind::PaneUpdated));
        assert_eq!(
            armed_argv(&app, &terminal_id),
            vec![binary, "--config".into(), config, omp_resume_arg()]
        );
        let terminal = &app.state.terminals[&terminal_id];
        assert!(terminal.agent_topics_enabled);
        assert_eq!(terminal.topics_switch_pending, None);
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn only_omp_agents_have_a_topics_switch() {
        let mut app = app_with_agent();
        app.topics_config = topics_build("not-omp").0;
        let terminal_id = arm_codex_agent(&mut app, "builder");

        for enabled in [true, false] {
            assert_eq!(
                error_code(&set_topics(&mut app, "builder", enabled)),
                "not_omp"
            );
        }
        assert!(app.state.terminals[&terminal_id]
            .pending_agent_resume_plan
            .is_none());
        assert_eq!(
            app.agent_info_for_target("builder").unwrap().topics_enabled,
            None
        );
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn enabling_topics_without_a_usable_topics_build_is_refused() {
        let mut app = app_with_agent();
        let terminal_id = arm_omp_agent(&mut app, "ordinals");

        assert_eq!(
            error_code(&set_topics(&mut app, "ordinals", true)),
            "topics_build_missing"
        );
        // Configured, but not executable.
        let (mut topics, _, config) = topics_build("not-executable");
        topics.omp_binary = Some(config.into());
        app.topics_config = topics;
        assert_eq!(
            error_code(&set_topics(&mut app, "ordinals", true)),
            "topics_build_missing"
        );
        assert!(app.state.terminals[&terminal_id]
            .pending_agent_resume_plan
            .is_none());
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn the_topics_switch_refuses_a_missing_directory_like_restart() {
        let mut app = app_with_agent();
        app.topics_config = topics_build("missing-dir").0;
        let terminal_id = arm_omp_agent(&mut app, "ordinals");
        app.state.terminals.get_mut(&terminal_id).unwrap().cwd =
            std::env::temp_dir().join("herdr-topics-switch-gone");

        assert_eq!(
            error_code(&set_topics(&mut app, "ordinals", true)),
            "agent_directory_unavailable"
        );
        assert!(!app.state.terminals[&terminal_id].agent_topics_enabled);
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn omp_agents_report_whether_topics_are_enabled() {
        let mut app = app_with_agent();
        let terminal_id = arm_omp_agent(&mut app, "ordinals");
        assert_eq!(
            app.agent_info_for_target("ordinals")
                .unwrap()
                .topics_enabled,
            Some(false)
        );
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .agent_topics_enabled = true;
        let agent = app.agent_info_for_target("ordinals").unwrap();
        assert_eq!(agent.topics_enabled, Some(true));
        assert_eq!(
            serde_json::to_value(&agent).unwrap()["topics_enabled"],
            serde_json::json!(true)
        );
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn when_idle_defers_while_cached_topic_is_running_or_starting_and_applies_once_settled() {
        use crate::agent_topics::control::TopicChange;
        use crate::agent_topics::{ControlEndpoint, TopicList};
        use crate::api::schema::{
            AgentControlToken, AgentTopicChangeReason, AgentTopicInfo, AgentTopicState,
        };

        let mut app = app_with_agent();
        app.topics_config = topics_build("when-idle-active-topic").0;
        let terminal_id = arm_omp_agent(&mut app, "ordinals");
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.agent_topics_enabled = true;
            terminal.set_detected_state(Some(Agent::Omp), AgentState::Idle);
        }
        // Register a control handle with a cached active topic while Inbox is Idle.
        app.agent_controls.register(
            terminal_id.clone(),
            ControlEndpoint {
                socket_path: std::env::temp_dir().join("herdr-test-active-topic.sock"),
                token: AgentControlToken::new("t".repeat(32)),
                pid: std::process::id(),
            },
        );
        let control = app.agent_controls.handle(terminal_id.as_str()).unwrap();
        // Its topic changes are followed, so the kept list is current.
        assert!(control.updates.claim());
        let make_topic = |id: &str, state: AgentTopicState| AgentTopicInfo {
            topic_id: id.into(),
            title: id.into(),
            state,
            turns: 1,
            queued: 0,
            created_unix_ms: 1,
            last_activity_unix_ms: 2,
            last_activity: None,
        };
        let ticket = control.list.ticket();
        control.list.store(
            ticket,
            TopicList {
                topics: vec![
                    make_topic("WorkerA", AgentTopicState::Running),
                    make_topic("WorkerB", AgentTopicState::Starting),
                ],
                suggestions: None,
                as_of_unix_ms: 1,
                stale: false,
            },
        );

        // Inbox is Idle, but topics are Running/Starting: must defer, not restart!
        let (changed, enabled, agent) =
            scheduled_switch(&set_topics_when_idle(&mut app, "ordinals", false));
        assert!(changed && enabled);
        assert!(agent.topics_switch_pending);
        assert!(app.state.terminals[&terminal_id]
            .pending_agent_resume_plan
            .is_none());
        assert!(!app.topics_switch_armed.contains_key(&terminal_id));
        assert!(!app.apply_due_topics_switches(std::time::Instant::now() + QUIET_ELAPSED));

        // WorkerA settles, but WorkerB is still Starting: stays disarmed.
        control
            .list
            .apply_change("WorkerA", AgentTopicChangeReason::TurnSettled);
        app.handle_agent_topics_changed(
            terminal_id.as_str(),
            control.generation,
            TopicChange {
                topic_id: "WorkerA".into(),
                reason: AgentTopicChangeReason::TurnSettled,
                suggestion_id: None,
                code: None,
            },
        );
        assert!(!app.topics_switch_armed.contains_key(&terminal_id));
        assert!(!app.apply_due_topics_switches(std::time::Instant::now() + QUIET_ELAPSED));

        // WorkerB settles to Idle (via refreshed list): now all topics are quiet -> arms!
        let ticket = control.list.ticket();
        control.list.store(
            ticket,
            TopicList {
                topics: vec![
                    make_topic("WorkerA", AgentTopicState::Idle),
                    make_topic("WorkerB", AgentTopicState::Closed),
                ],
                suggestions: None,
                as_of_unix_ms: 2,
                stale: false,
            },
        );
        app.handle_agent_topics_changed(
            terminal_id.as_str(),
            control.generation,
            TopicChange {
                topic_id: String::new(),
                reason: AgentTopicChangeReason::Listed,
                suggestion_id: None,
                code: None,
            },
        );
        assert!(app.topics_switch_armed.contains_key(&terminal_id));

        // If a topic starts running during the quiet window, the arm is cancelled.
        control
            .list
            .apply_change("WorkerA", AgentTopicChangeReason::TurnStarted);
        app.handle_agent_topics_changed(
            terminal_id.as_str(),
            control.generation,
            TopicChange {
                topic_id: "WorkerA".into(),
                reason: AgentTopicChangeReason::TurnStarted,
                suggestion_id: None,
                code: None,
            },
        );
        assert!(!app.topics_switch_armed.contains_key(&terminal_id));
        assert!(!app.apply_due_topics_switches(std::time::Instant::now() + QUIET_ELAPSED));

        // WorkerA settles again: re-arms and applies once the quiet window elapses.
        control
            .list
            .apply_change("WorkerA", AgentTopicChangeReason::TurnSettled);
        app.handle_agent_topics_changed(
            terminal_id.as_str(),
            control.generation,
            TopicChange {
                topic_id: "WorkerA".into(),
                reason: AgentTopicChangeReason::TurnSettled,
                suggestion_id: None,
                code: None,
            },
        );
        assert!(app.topics_switch_armed.contains_key(&terminal_id));
        assert!(!app.apply_due_topics_switches(std::time::Instant::now()));
        assert!(app.apply_due_topics_switches(std::time::Instant::now() + QUIET_ELAPSED));
        let terminal = &app.state.terminals[&terminal_id];
        assert!(!terminal.agent_topics_enabled);
        assert_eq!(terminal.topics_switch_pending, None);
        assert!(terminal.pending_agent_resume_plan.is_some());
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn when_idle_after_pre_boot_shell_input_does_not_stall_on_already_idle_omp() {
        let mut app = app_with_agent();
        app.topics_config = topics_build("when-idle-boot-mark").0;
        let terminal_id = arm_omp_agent(&mut app, "ordinals");
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        // Start in Unknown (before omp has reported Idle), with shell input
        // written to the PTY to launch `omp` (moving `user_input_seq` to 1).
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_detected_state(Some(Agent::Omp), AgentState::Unknown);
        let (runtime, _rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        runtime
            .try_send_bytes(Bytes::from_static(b"omp\r"))
            .unwrap();
        app.state.insert_test_runtime(pane_id, runtime);

        // Requesting `when_idle` while still Unknown schedules it.
        scheduled_switch(&set_topics_when_idle(&mut app, "ordinals", true));

        // Boot completes (`Unknown -> Idle`): pre-boot shell input must not
        // stall the pending switch forever.
        report_omp_state(&mut app, AgentState::Idle);
        assert!(app.topics_switch_armed.contains_key(&terminal_id));
        assert!(app.apply_due_topics_switches(std::time::Instant::now() + QUIET_ELAPSED));
        let terminal = &app.state.terminals[&terminal_id];
        assert!(terminal.agent_topics_enabled);
        assert_eq!(terminal.topics_switch_pending, None);
        assert!(terminal.pending_agent_resume_plan.is_some());
        super::super::test_support::shutdown_test_runtimes(&mut app);

        // Also when `when_idle` is called *after* `Unknown -> Idle` on an
        // already-idle agent with pre-boot shell input, it switches immediately
        // instead of stalling, while post-idle unsent composer input still defers.
        let mut app = app_with_agent();
        app.topics_config = topics_build("when-idle-boot-now").0;
        let terminal_id = arm_omp_agent(&mut app, "ordinals");
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_detected_state(Some(Agent::Omp), AgentState::Unknown);
        let (runtime, _rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        runtime
            .try_send_bytes(Bytes::from_static(b"omp\r"))
            .unwrap();
        app.state.insert_test_runtime(pane_id, runtime);
        report_omp_state(&mut app, AgentState::Idle);

        let (changed, enabled, agent) = switched(&set_topics_when_idle(&mut app, "ordinals", true));
        assert!(changed && enabled && !agent.topics_switch_pending);
        assert!(app.state.terminals[&terminal_id].agent_topics_enabled);
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[tokio::test]
    async fn agent_restart_errors_without_resumable_session() {
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_agent_name("noresume".into());
            terminal.set_detected_state(Some(Agent::Claude), AgentState::Working);
            // No hook-authority session ref and no persisted session → not resumable.
        }
        let (runtime, _rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(pane_id, runtime);

        let response = app.handle_agent_restart(
            "req".into(),
            AgentRestartParams {
                target: "noresume".into(),
                account: None,
            },
        );
        let error: crate::api::schema::ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "no_resumable_session");
        assert!(app.state.terminals[&terminal_id]
            .pending_agent_resume_plan
            .is_none());
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_restart_names_a_missing_claude_integration_and_its_repair() {
        let dir = swap_temp_root("no-integration");
        let mut app = app_with_agent();
        app.loaded_accounts = vec![swap_account("work", &dir)];
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_agent_name("noresume".into());
            terminal.set_detected_state(Some(Agent::Claude), AgentState::Working);
            terminal.agent_account = Some("work".into());
        }
        let restart_error = |app: &mut App| {
            let response = app.handle_agent_restart(
                "req".into(),
                AgentRestartParams {
                    target: "noresume".into(),
                    account: None,
                },
            );
            serde_json::from_str::<crate::api::schema::ErrorResponse>(&response)
                .unwrap()
                .error
        };

        let error = restart_error(&mut app);
        assert_eq!(error.code, "no_resumable_session");
        let repair = format!(
            "CLAUDE_CONFIG_DIR='{}' herdr integration install claude",
            dir.display()
        );
        assert!(error.message.contains(&repair), "{}", error.message);

        // With the integration in place the session is missing for another reason, so
        // the error must not send the user to install it.
        let hook = dir.join("hooks/herdr-agent-state.sh");
        std::fs::create_dir_all(dir.join("hooks")).unwrap();
        std::fs::write(&hook, "#!/bin/sh\n").unwrap();
        std::fs::write(
            dir.join("settings.json"),
            serde_json::json!({"hooks": {"SessionStart": [{"hooks": [{
                "type": "command",
                "command": format!("bash '{}' session", hook.display()),
            }]}]}})
            .to_string(),
        )
        .unwrap();
        let error = restart_error(&mut app);
        assert_eq!(error.code, "no_resumable_session");
        assert!(
            !error.message.contains("integration install"),
            "{}",
            error.message
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    fn arm_codex_agent(app: &mut App, name: &str) -> crate::terminal::TerminalId {
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_agent_name(name.into());
            terminal.set_detected_state(Some(Agent::Codex), AgentState::Working);
            terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: "herdr:codex".into(),
                agent: "codex".into(),
                session_ref: crate::agent_resume::AgentSessionRef::id("codex-sess").unwrap(),
            });
        }
        let (runtime, _rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(pane_id, runtime);
        terminal_id
    }

    #[tokio::test]
    async fn agent_restart_with_account_threads_env_and_remembers_swap() {
        let mut app = app_with_agent();
        app.loaded_accounts = vec![crate::config::AccountConfig {
            id: "work".into(),
            kind: "codex".into(),
            label: "Work".into(),
            config_dir: "/home/x/.codex-work".into(),
        }];
        let terminal_id = arm_codex_agent(&mut app, "codexseat");

        // Explicit swap: the account env lands on pending_launch_env — exactly the
        // pairs the resume relaunch injects at its fresh-shell spawn.
        let response = app.handle_agent_restart(
            "req".into(),
            AgentRestartParams {
                target: "codexseat".into(),
                account: Some("work".into()),
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        {
            let terminal = app.state.terminals.get(&terminal_id).unwrap();
            assert_eq!(
                terminal.pending_launch_env,
                vec![("CODEX_HOME".to_string(), "/home/x/.codex-work".to_string())]
            );
            assert_eq!(terminal.agent_account.as_deref(), Some("work"));
        }

        // Simulate the relaunch consuming the armed env, then a plain restart
        // (no account param) must resume under the remembered account.
        arm_codex_agent(&mut app, "codexseat");
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .pending_launch_env
            .clear();
        let response = app.handle_agent_restart(
            "req".into(),
            AgentRestartParams {
                target: "codexseat".into(),
                account: None,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(
            terminal.pending_launch_env,
            vec![("CODEX_HOME".to_string(), "/home/x/.codex-work".to_string())],
            "a plain restart keeps the remembered account"
        );
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// THE POINT OF THE WHOLE DIAGNOSTIC: an agent says which account it is on.
    ///
    /// During the incident nothing did. The API answered `ok`, the pane count was right,
    /// and the only evidence that 11 agents had come back on the WRONG account lived in
    /// each child's `/proc/<pid>/environ`. This is that fact, reported by the daemon.
    #[tokio::test]
    async fn an_agent_reports_the_account_it_runs_under() {
        let mut app = app_with_agent();
        app.loaded_accounts = vec![crate::config::AccountConfig {
            id: "work".into(),
            kind: "codex".into(),
            label: "Work".into(),
            config_dir: "/home/x/.codex-work".into(),
        }];
        let terminal_id = arm_codex_agent(&mut app, "codexseat");
        app.state
            .terminals
            .get_mut(&terminal_id)
            .expect("terminal")
            .agent_account = Some("work".to_string());

        let info = app
            .agent_info_for_target("codexseat")
            .expect("agent info for a live agent");
        assert_eq!(info.account.as_deref(), Some("work"));
        assert_eq!(
            info.account_config_dir.as_deref(),
            Some("/home/x/.codex-work"),
            "the config-home is the fact that decides which transcript is written"
        );
        assert!(!info.account_unresolved);
    }

    /// A recorded account that is GONE is an error state a person must see, not an agent
    /// that quietly looks idle. This pane will refuse to resume rather than come back on
    /// the default account, and the reason has to reach the surface.
    #[tokio::test]
    async fn an_account_that_no_longer_resolves_is_reported_as_an_error_state() {
        let mut app = app_with_agent();
        // Registry deliberately does NOT contain "retired".
        app.loaded_accounts = vec![crate::config::AccountConfig {
            id: "work".into(),
            kind: "codex".into(),
            label: "Work".into(),
            config_dir: "/home/x/.codex-work".into(),
        }];
        let terminal_id = arm_codex_agent(&mut app, "codexseat");
        app.state
            .terminals
            .get_mut(&terminal_id)
            .expect("terminal")
            .agent_account = Some("retired".to_string());

        let info = app
            .agent_info_for_target("codexseat")
            .expect("agent info for a live agent");
        assert_eq!(info.account.as_deref(), Some("retired"));
        assert!(
            info.account_unresolved,
            "an unresolvable account must be surfaced; it is why the agent will not resume"
        );
        assert!(
            info.account_config_dir.is_none(),
            "there is no config-home to report for an account that is not registered"
        );
    }

    /// The NEGATIVE half: a pane with no account invents nothing. Without this, the two
    /// tests above would pass just as well against a builder that hard-coded a value.
    #[tokio::test]
    async fn an_agent_without_an_account_reports_none_and_no_error() {
        let mut app = app_with_agent();
        arm_codex_agent(&mut app, "codexseat");

        let info = app
            .agent_info_for_target("codexseat")
            .expect("agent info for a live agent");
        assert_eq!(info.account, None);
        assert_eq!(info.account_config_dir, None);
        assert!(!info.account_unresolved);
    }

    #[tokio::test]
    async fn agent_restart_unknown_account_errors() {
        let mut app = app_with_agent();
        arm_codex_agent(&mut app, "codexseat");

        let response = app.handle_agent_restart(
            "req".into(),
            AgentRestartParams {
                target: "codexseat".into(),
                account: Some("missing".into()),
            },
        );
        let error: crate::api::schema::ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "unknown_account");
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// Arm a live, resumable Claude agent named `name` on the root pane and return
    /// its terminal id.
    fn arm_resumable_claude(app: &mut App, name: &str, state: AgentState) -> String {
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_agent_name(name.into());
            terminal.set_detected_state(Some(Agent::Claude), state);
            terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: "herdr:claude".into(),
                agent: "claude".into(),
                session_ref: crate::agent_resume::AgentSessionRef::id("sess-123").unwrap(),
            });
        }
        let (runtime, _rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(pane_id, runtime);
        terminal_id.to_string()
    }

    #[tokio::test]
    async fn agent_archive_moves_agent_into_store_and_persists() {
        let mut app = app_with_agent();
        let terminal_id = arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);

        let response = app.handle_agent_archive(
            "req".into(),
            AgentArchiveParams {
                target: "reviewer".into(),
                reason: Some("parked".into()),
                by: Some("tester".into()),
                parked_work: vec![serde_json::json!({"pr": 42})],
                force: false,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::AgentInfo { agent } = success.result else {
            panic!("expected agent info");
        };
        assert!(
            agent.archived.is_some(),
            "response marks the agent archived"
        );
        assert_eq!(agent.parked_work, vec![serde_json::json!({"pr": 42})]);

        assert_eq!(app.state.archived_agents.len(), 1);
        let record = &app.state.archived_agents[0];
        assert_eq!(record.name.as_deref(), Some("reviewer"));
        assert_eq!(record.kind, "claude");
        assert_eq!(record.terminal_id, terminal_id);
        assert_eq!(record.agent_session.source, "herdr:claude");
        assert_eq!(record.agent_session.value, "sess-123");
        assert_eq!(record.archived.by, "tester");
        assert_eq!(record.archived.reason.as_deref(), Some("parked"));
        assert!(!record.archived.at.is_empty());
        assert_eq!(record.parked_work, vec![serde_json::json!({"pr": 42})]);
        // The pane's terminal is released (this was the workspace's only pane).
        assert!(!app
            .state
            .terminals
            .contains_key(&crate::terminal::TerminalId::from_persisted(
                terminal_id.clone()
            )));
        assert!(app.state.session_dirty);
    }

    #[tokio::test]
    async fn agent_archive_rejects_working_agent_without_force() {
        let mut app = app_with_agent();
        arm_resumable_claude(&mut app, "reviewer", AgentState::Working);

        let response = app.handle_agent_archive(
            "req".into(),
            AgentArchiveParams {
                target: "reviewer".into(),
                reason: None,
                by: None,
                parked_work: Vec::new(),
                force: false,
            },
        );
        let error: crate::api::schema::ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "agent_working");
        assert!(app.state.archived_agents.is_empty());

        // With force it archives anyway.
        let forced = app.handle_agent_archive(
            "req".into(),
            AgentArchiveParams {
                target: "reviewer".into(),
                reason: None,
                by: None,
                parked_work: Vec::new(),
                force: true,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&forced).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        assert_eq!(app.state.archived_agents.len(), 1);
    }

    #[tokio::test]
    async fn agent_archive_is_idempotent() {
        let mut app = app_with_agent();
        arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        let params = || AgentArchiveParams {
            target: "reviewer".into(),
            reason: None,
            by: Some("tester".into()),
            parked_work: Vec::new(),
            force: false,
        };
        let first = app.handle_agent_archive("req".into(), params());
        assert!(serde_json::from_str::<SuccessResponse>(&first).is_ok());
        // A second archive of the same (now archived) name is a no-op ok.
        let second = app.handle_agent_archive("req".into(), params());
        let success: SuccessResponse = serde_json::from_str(&second).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        assert_eq!(app.state.archived_agents.len(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_unarchive_resumes_the_session_and_removes_record() {
        let mut app = app_with_agent();
        let terminal_id = arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        app.handle_agent_archive(
            "req".into(),
            AgentArchiveParams {
                target: "reviewer".into(),
                reason: None,
                by: Some("tester".into()),
                parked_work: Vec::new(),
                force: false,
            },
        );
        assert_eq!(app.state.archived_agents.len(), 1);

        let response = app.handle_agent_unarchive(
            "req".into(),
            AgentUnarchiveParams {
                target: "reviewer".into(),
                fresh: false,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        assert!(app.state.archived_agents.is_empty());

        // Round-trip preserves the terminal identity and resumes the archived session.
        //
        // The plan is CONSUMED, not left pending: unarchive now spawns the runtime
        // itself instead of arming a plan for a render loop that a headless daemon never
        // runs. A still-pending plan here would mean a second resume fires later.
        let tid = crate::terminal::TerminalId::from_persisted(terminal_id.clone());
        let terminal = app
            .state
            .terminals
            .get(&tid)
            .expect("unarchive resumes into the same terminal id");
        assert!(
            terminal.pending_agent_resume_plan.is_none(),
            "the resume plan must be consumed by the spawn, or it resumes twice"
        );
        // The session that was resumed is the archived one — asserted through the
        // durable field the spawn does not clear, since the plan itself is gone.
        assert_eq!(
            terminal
                .persisted_agent_session
                .as_ref()
                .map(|session| session.session_ref.value.as_str()),
            Some("sess-123")
        );
        // The argv that session produces (`claude --resume <id>`) is asserted where it is
        // built, in `agent_resume`'s own plan tests. Re-deriving it here would only test
        // this test's copy of the call, not the one unarchive made.
        assert_eq!(terminal.agent_name.as_deref(), Some("reviewer"));
        // The resumed agent lives on a real pane again.
        assert!(app
            .state
            .workspaces
            .iter()
            .flat_map(|ws| ws.tabs.iter())
            .flat_map(|tab| tab.panes.values())
            .any(|pane| pane.attached_terminal_id == tid));
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// An unarchived pane must come back with a LIVE RUNTIME, not just live state.
    ///
    /// This is the assertion whose absence let the bug ship. The sibling test above
    /// checks the terminal, the plan, the name and that some pane references the
    /// terminal id — all of which were TRUE while the pane was unusable, because the
    /// PTY spawn was deferred to a render loop gated on view geometry a headless daemon
    /// never has. `agent.list` and `pane.list` read state and treat the runtime as
    /// optional, so they advertised the pane; `pane.read`, `pane.stream` and
    /// `agent.read` all require the runtime and answered `pane_not_found` for it.
    ///
    /// Asserting through the registry rather than a state field is the point: it is the
    /// thing every runtime-requiring API path actually consults.
    #[cfg(unix)]
    #[tokio::test]
    async fn agent_unarchive_leaves_the_pane_with_a_live_runtime() {
        let mut app = app_with_agent();
        let terminal_id = arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        app.handle_agent_archive(
            "req".into(),
            AgentArchiveParams {
                target: "reviewer".into(),
                reason: None,
                by: Some("tester".into()),
                parked_work: Vec::new(),
                force: false,
            },
        );
        let tid = crate::terminal::TerminalId::from_persisted(terminal_id.clone());
        // Archiving really did release the runtime — otherwise a leftover one would let
        // this test pass without unarchive spawning anything.
        assert!(
            app.terminal_runtimes.get(&tid).is_none(),
            "archive must release the pane's runtime, or this test proves nothing"
        );

        app.handle_agent_unarchive(
            "req".into(),
            AgentUnarchiveParams {
                target: "reviewer".into(),
                fresh: false,
            },
        );

        assert!(
            app.terminal_runtimes.get(&tid).is_some(),
            "unarchive advertised a pane with no runtime: every read/stream call on it \
             answers pane_not_found and a client retries forever"
        );
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// Issue #477: unarchiving an agent whose directory is missing for now (a mount not
    /// up yet) waits for it like a restore does — no restore error, and no plain shell
    /// standing in for the agent — and the agent starts once the directory appears.
    #[cfg(unix)]
    #[tokio::test]
    async fn agent_unarchive_waits_for_a_missing_directory_instead_of_a_plain_shell() {
        let mut app = app_with_agent();
        let terminal_id = arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        app.handle_agent_archive(
            "req".into(),
            AgentArchiveParams {
                target: "reviewer".into(),
                reason: None,
                by: Some("tester".into()),
                parked_work: Vec::new(),
                force: false,
            },
        );
        let missing =
            std::env::temp_dir().join(format!("herdr-unarchive-dir-wait-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&missing);
        assert_eq!(app.state.archived_agents.len(), 1);
        app.state.archived_agents[0].cwd = missing.clone();
        let tid = crate::terminal::TerminalId::from_persisted(terminal_id);

        let response = app.handle_agent_unarchive(
            "req".into(),
            AgentUnarchiveParams {
                target: "reviewer".into(),
                fresh: false,
            },
        );
        let err: crate::api::schema::ErrorResponse = serde_json::from_str(&response)
            .unwrap_or_else(|_| panic!("a pending wait must not read as success: {response}"));
        assert_eq!(err.error.code, "agent_waiting_for_directory");
        assert!(
            err.error.message.contains(&missing.display().to_string()),
            "{response}"
        );

        assert!(
            app.terminal_runtimes.get(&tid).is_none(),
            "a plain shell replaced the agent that is waiting for its directory"
        );
        let terminal = &app.state.terminals[&tid];
        assert!(terminal.restore_error.is_none(), "unarchive failed at once");
        assert!(terminal.pending_agent_resume_plan.is_some());
        assert!(terminal
            .restore_dir_wait
            .and_then(|wait| wait.retry_at())
            .is_some());

        std::fs::create_dir_all(&missing).unwrap();
        let started = app.start_pending_agent_resume_for_terminal(&tid, 24, 80, true);
        std::fs::remove_dir_all(&missing).unwrap();
        assert_eq!(started, crate::app::AgentResumeStart::Started);
        assert!(app.terminal_runtimes.get(&tid).is_some());
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// Issue #477: when the wait for an unarchived agent's directory runs out (here at
    /// once), the call fails loudly with the pane's reason, and the failure stays visible
    /// on the pane and in `agent.list`.
    #[cfg(unix)]
    #[tokio::test]
    async fn agent_unarchive_into_a_missing_directory_fails_loudly_when_the_wait_runs_out() {
        let mut app = app_with_agent();
        app.missing_dir_wait_window = std::time::Duration::ZERO;
        let terminal_id = arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        app.handle_agent_archive(
            "req".into(),
            AgentArchiveParams {
                target: "reviewer".into(),
                reason: None,
                by: Some("tester".into()),
                parked_work: Vec::new(),
                force: false,
            },
        );
        let missing =
            std::env::temp_dir().join(format!("herdr-unarchive-dir-gone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&missing);
        app.state.archived_agents[0].cwd = missing;
        let tid = crate::terminal::TerminalId::from_persisted(terminal_id);

        let response = app.handle_agent_unarchive(
            "req".into(),
            AgentUnarchiveParams {
                target: "reviewer".into(),
                fresh: false,
            },
        );

        let reason =
            "Saved directory is unavailable. Restore the directory and restart this session.";
        let err: crate::api::schema::ErrorResponse = serde_json::from_str(&response)
            .unwrap_or_else(|_| panic!("a failed resume must not read as success: {response}"));
        assert_eq!(err.error.code, "agent_resume_failed");
        assert!(err.error.message.ends_with(reason), "{response}");
        assert!(
            app.terminal_runtimes.get(&tid).is_none(),
            "a plain shell hid the failed resume"
        );
        assert_eq!(
            app.state.terminals[&tid].restore_error.as_deref(),
            Some(reason)
        );
        let agent = app
            .agent_info_for_target("reviewer")
            .unwrap_or_else(|_| panic!("the failed agent must stay listed"));
        assert_eq!(agent.restore_error.as_deref(), Some(reason));
    }

    /// Issue #477: restarting an agent whose directory is gone must refuse BEFORE
    /// killing it — a restart there could only end in a pane waiting on, or failed for,
    /// that directory — and say why.
    #[tokio::test]
    async fn restart_refuses_a_missing_directory_and_leaves_the_agent_running() {
        let mut app = app_with_agent();
        let terminal_id = arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        let tid = crate::terminal::TerminalId::from_persisted(terminal_id);
        let missing =
            std::env::temp_dir().join(format!("herdr-restart-dir-gone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&missing);
        app.state.terminals.get_mut(&tid).unwrap().cwd = missing.clone();

        let response = app.handle_agent_restart(
            "req".into(),
            crate::api::schema::AgentRestartParams {
                target: "reviewer".into(),
                account: None,
            },
        );

        let err: crate::api::schema::ErrorResponse = serde_json::from_str(&response)
            .unwrap_or_else(|_| panic!("a restart into a missing directory must fail: {response}"));
        assert_eq!(err.error.code, "agent_directory_unavailable");
        assert!(
            err.error.message.contains(&missing.display().to_string()),
            "{response}"
        );
        // Nothing armed and nothing marked for respawn: the restart arms before it
        // kills, so the agent was never torn down.
        let terminal = &app.state.terminals[&tid];
        assert!(terminal.pending_agent_resume_plan.is_none());
        assert!(!terminal.respawn_shell_on_exit);
        assert!(terminal.restore_dir_wait.is_none());
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// Issue #174: on Windows an unarchived agent must come back in a terminal that
    /// takes input, and closing it must end its shell. The steps run on their own
    /// thread, so one that blocks fails here by name instead of holding the test run
    /// until the job is cancelled.
    #[cfg(windows)]
    #[test]
    fn windows_unarchived_agent_comes_back_in_a_working_terminal() {
        let (done, steps) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            // The server's kind of runtime, ended the way the server ends it.
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                for (fresh, typed) in [(true, true), (false, true), (true, false)] {
                    let mut app = app_with_agent();
                    let terminal_id = arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
                    app.handle_agent_archive(
                        "req".into(),
                        AgentArchiveParams {
                            target: "reviewer".into(),
                            reason: None,
                            by: Some("tester".into()),
                            parked_work: Vec::new(),
                            force: false,
                        },
                    );
                    app.state.archived_agents[0].cwd = std::env::temp_dir();

                    let response = app.handle_agent_unarchive(
                        "req".into(),
                        AgentUnarchiveParams {
                            target: "reviewer".into(),
                            fresh,
                        },
                    );
                    serde_json::from_str::<SuccessResponse>(&response)
                        .unwrap_or_else(|_| panic!("unarchive failed: {response}"));
                    done.send((fresh, typed, "unarchive answered")).unwrap();

                    let tid = crate::terminal::TerminalId::from_persisted(terminal_id);
                    let runtime = app.terminal_runtimes.get(&tid).expect("live terminal");
                    if typed {
                        runtime
                            .try_send_bytes(Bytes::from_static(b"echo ('unarch' + 'ived')\r"))
                            .unwrap();
                        while !runtime.recent_unwrapped_text(200).contains("unarchived") {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                    done.send((fresh, typed, "the shell ran a command"))
                        .unwrap();

                    let shell = runtime.child_pid().expect("shell process");
                    super::super::test_support::shutdown_test_runtimes(&mut app);
                    while crate::platform::process_exists(shell) {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    done.send((fresh, typed, "the closed shell ended")).unwrap();
                }
            });
            rt.shutdown_timeout(Duration::from_millis(100));
        });

        let mut last = None;
        loop {
            match steps.recv_timeout(Duration::from_secs(60)) {
                Ok(step) => {
                    println!("{step:?}");
                    last = Some(step);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    panic!("blocked for 60 s; the last (fresh, typed, step) done: {last:?}")
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        worker.join().unwrap();
    }

    /// The `--fresh` escape hatch arms no resume plan, so the resume launcher declines —
    /// and the pane must still get a shell. A pane you cannot open is not an escape
    /// hatch. Kept separate because `fresh` takes the other branch entirely, and a test
    /// of the default path cannot reach it.
    // Unix-only, and NOT because the assertions are unix-specific: these restore a
    // pane, which spawns a real PTY child, and on a Windows runner they block
    // forever inside that spawn - 1360 s each, aborted by the job timeout. Four of
    // them saturate a 4-core runner, which is what stalled the whole suite at
    // 345/3419 while everything that ran passed.
    //
    // They ran on Windows for the first time in this merge, because the fork's
    // windows_check.ps1 ran a filtered list and upstream's runs everything. The
    // unarchive itself does not block there:
    // `windows_unarchived_agent_comes_back_in_a_working_terminal` runs it (#174).
    #[cfg(unix)]
    #[tokio::test]
    async fn agent_unarchive_fresh_also_leaves_the_pane_with_a_live_runtime() {
        let mut app = app_with_agent();
        let terminal_id = arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        app.handle_agent_archive(
            "req".into(),
            AgentArchiveParams {
                target: "reviewer".into(),
                reason: None,
                by: Some("tester".into()),
                parked_work: Vec::new(),
                force: false,
            },
        );

        app.handle_agent_unarchive(
            "req".into(),
            AgentUnarchiveParams {
                target: "reviewer".into(),
                fresh: true,
            },
        );

        let tid = crate::terminal::TerminalId::from_persisted(terminal_id);
        assert!(
            app.terminal_runtimes.get(&tid).is_some(),
            "a fresh unarchive left the pane with no runtime, so it cannot be opened"
        );
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// AN UNARCHIVED AGENT MUST COME BACK WHERE IT LEFT, WITH ITS LABEL.
    ///
    /// This is the assertion whose absence let the defect ship. The sibling round-trip
    /// test accepts a pane in ANY workspace, so restoring into a brand-new one passed it
    /// while, in production, every restored agent silently lost the pane LABEL that
    /// fleet tooling binds a role to — healthy-looking and unaddressable.
    /// `arm_resumable_claude` for a workspace other than the first.
    ///
    /// The duplicate-session tests need a SECOND agent holding the same session, and it
    /// has to exist BEFORE the archive: archiving the last agent in a workspace closes
    /// that workspace, so a stand-in armed afterwards has nowhere to live.
    fn arm_resumable_claude_in(app: &mut App, ws_idx: usize, name: &str) -> String {
        let pane_id = app.state.workspaces[ws_idx].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[ws_idx].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_agent_name(name.into());
            terminal.set_detected_state(Some(Agent::Claude), AgentState::Idle);
            terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: "herdr:claude".into(),
                agent: "claude".into(),
                session_ref: crate::agent_resume::AgentSessionRef::id("sess-123").unwrap(),
            });
        }
        let (runtime, _rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(pane_id, runtime);
        terminal_id.to_string()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_unarchive_restores_the_original_workspace_tab_and_label() {
        let mut app = app_with_agent();
        let terminal_id = arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        // A SECOND pane in the same tab, so the origin workspace SURVIVES the archive.
        // Without it, archiving the last agent closes the workspace and the origin is
        // gone — the test would then silently exercise the new-workspace fallback and
        // could not tell a real restore from it.
        let root = app.state.workspaces[0].tabs[0].root_pane;
        let filler = crate::workspace::MovedPane {
            pane_id: crate::layout::PaneId::alloc(),
            pane_state: crate::pane::PaneState::new(crate::terminal::TerminalId::alloc()),
        };
        app.state.workspaces[0]
            .insert_moved_pane_into_tab(
                0,
                root,
                filler,
                ratatui::layout::Direction::Horizontal,
                0.5,
                false,
            )
            .unwrap_or_else(|_| panic!("second pane must insert, or the origin dies on archive"));
        // Give the pane a label, the thing that has to survive the round trip.
        let tid = crate::terminal::TerminalId::from_persisted(terminal_id.clone());
        app.state
            .terminals
            .get_mut(&tid)
            .expect("terminal")
            .set_manual_label("reviewer".into());
        let origin_ws = app.public_workspace_id(0);
        let origin_tab = app.public_tab_id(0, 0).expect("tab id");

        app.handle_agent_archive(
            "req".into(),
            AgentArchiveParams {
                target: "reviewer".into(),
                reason: None,
                by: Some("tester".into()),
                parked_work: Vec::new(),
                force: false,
            },
        );
        // The origin really was captured — otherwise the restore below could only be
        // passing by luck of there being one workspace.
        let record = app.state.archived_agents.first().expect("archived");
        assert_eq!(
            record.origin_workspace_id.as_deref(),
            Some(origin_ws.as_str())
        );
        assert_eq!(record.origin_tab_id.as_deref(), Some(origin_tab.as_str()));
        assert_eq!(record.pane_label.as_deref(), Some("reviewer"));

        app.handle_agent_unarchive(
            "req".into(),
            AgentUnarchiveParams {
                target: "reviewer".into(),
                fresh: false,
            },
        );

        // Back in the SAME workspace AND the same tab — asserted by ID, not by count.
        // A count cannot discriminate here: the fallback also yields one workspace, so
        // an id-blind assertion would pass on the very behaviour this test exists to
        // reject.
        let (restored_ws, restored_tab) = app
            .state
            .workspaces
            .iter()
            .enumerate()
            .find_map(|(ws_idx, workspace)| {
                workspace
                    .tabs
                    .iter()
                    .enumerate()
                    .find_map(|(tab_idx, tab)| {
                        tab.panes
                            .values()
                            .any(|pane| pane.attached_terminal_id == tid)
                            .then_some((ws_idx, tab_idx))
                    })
            })
            .expect("the restored pane must exist somewhere");
        assert_eq!(
            app.public_workspace_id(restored_ws),
            origin_ws,
            "unarchive stranded the agent in a different workspace instead of its own"
        );
        assert_eq!(
            app.public_tab_id(restored_ws, restored_tab),
            Some(origin_tab),
            "unarchive restored into the right workspace but the wrong tab"
        );
        // And the label is back, which is the whole point.
        assert_eq!(
            app.state
                .terminals
                .get(&tid)
                .and_then(|terminal| terminal.manual_label.clone())
                .as_deref(),
            Some("reviewer"),
            "the restored pane lost its label, so a role bound to it cannot resolve"
        );
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// An archive can outlive its workspace. When the origin is gone the restore must
    /// still succeed in a new workspace — the old behaviour, kept as the last tier.
    #[cfg(unix)]
    #[tokio::test]
    async fn agent_unarchive_falls_back_to_a_new_workspace_when_the_origin_is_gone() {
        let mut app = app_with_agent();
        arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        app.handle_agent_archive(
            "req".into(),
            AgentArchiveParams {
                target: "reviewer".into(),
                reason: None,
                by: Some("tester".into()),
                parked_work: Vec::new(),
                force: false,
            },
        );
        // Destroy the origin between archive and unarchive.
        app.state.workspaces.clear();

        let response = app.handle_agent_unarchive(
            "req".into(),
            AgentUnarchiveParams {
                target: "reviewer".into(),
                fresh: false,
            },
        );
        let success: SuccessResponse =
            serde_json::from_str(&response).expect("a lost origin must still restore, not error");
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        assert_eq!(
            app.state.workspaces.len(),
            1,
            "restored into a fresh workspace"
        );
        assert!(app.state.archived_agents.is_empty());
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// TWO PROCESSES MUST NEVER SHARE ONE SESSION.
    ///
    /// Reproduces the shape seen in production: an agent is archived, a replacement is
    /// started on the SAME session as a workaround, and then the original is unarchived.
    /// Without the guard that yields two harness processes appending to one transcript,
    /// and org actions that cannot be attributed to either.
    #[cfg(unix)]
    #[tokio::test]
    async fn agent_unarchive_refuses_a_session_a_live_agent_already_holds() {
        let mut app = app_with_agent();
        arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        // The stand-in holding the same session must exist BEFORE the archive —
        // archiving the last agent in a workspace closes that workspace.
        app.state.workspaces.push(Workspace::test_new("standin"));
        app.state.ensure_test_terminals();
        arm_resumable_claude_in(&mut app, 1, "reviewer-2");

        app.handle_agent_archive(
            "req".into(),
            AgentArchiveParams {
                target: "reviewer".into(),
                reason: None,
                by: Some("tester".into()),
                parked_work: Vec::new(),
                force: false,
            },
        );
        assert_eq!(app.state.archived_agents.len(), 1);

        let response = app.handle_agent_unarchive(
            "req".into(),
            AgentUnarchiveParams {
                target: "reviewer".into(),
                fresh: false,
            },
        );
        let err: crate::api::schema::ErrorResponse =
            serde_json::from_str(&response).expect("a duplicate resume must be refused");
        assert_eq!(err.error.code, "session_in_use");
        // Refusal must be recoverable: the record survives so it can be unarchived once
        // the other agent is retired.
        assert_eq!(
            app.state.archived_agents.len(),
            1,
            "a refused unarchive must leave the archive intact"
        );
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// The guard must not fire for `--fresh`, which resumes nothing and therefore cannot
    /// duplicate anything. A guard that blocked the escape hatch would be worse than no
    /// guard, because it would strand the operator with no way forward.
    #[cfg(unix)]
    #[tokio::test]
    async fn agent_unarchive_fresh_is_not_blocked_by_a_live_session_holder() {
        let mut app = app_with_agent();
        arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        app.state.workspaces.push(Workspace::test_new("standin"));
        app.state.ensure_test_terminals();
        arm_resumable_claude_in(&mut app, 1, "reviewer-2");

        app.handle_agent_archive(
            "req".into(),
            AgentArchiveParams {
                target: "reviewer".into(),
                reason: None,
                by: Some("tester".into()),
                parked_work: Vec::new(),
                force: false,
            },
        );

        let response = app.handle_agent_unarchive(
            "req".into(),
            AgentUnarchiveParams {
                target: "reviewer".into(),
                fresh: true,
            },
        );
        let success: SuccessResponse =
            serde_json::from_str(&response).expect("--fresh must remain available");
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        assert!(app.state.archived_agents.is_empty());
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[cfg(unix)]
    #[test]
    fn agent_unarchive_missing_record_errors() {
        let mut app = app_with_agent();
        let response = app.handle_agent_unarchive(
            "req".into(),
            AgentUnarchiveParams {
                target: "ghost".into(),
                fresh: false,
            },
        );
        let error: crate::api::schema::ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "archived_agent_not_found");
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// Push an archived record directly into the store, bypassing the archive
    /// flow, so a test can pin the exact session ref kind/value under test.
    fn push_archived(
        app: &mut App,
        name: &str,
        kind: &str,
        source: &str,
        agent: &str,
        ref_kind: crate::agent_resume::AgentSessionRefKind,
        value: &str,
        cwd: &str,
    ) {
        app.state
            .archived_agents
            .push(crate::persist::ArchivedAgentSnapshot {
                name: Some(name.into()),
                kind: kind.into(),
                terminal_id: format!("term-{name}"),
                agent_session: crate::persist::PaneAgentSessionSnapshot {
                    source: source.into(),
                    agent: agent.into(),
                    kind: ref_kind,
                    value: value.into(),
                },
                cwd: std::path::PathBuf::from(cwd),
                occupant_generation: 2,
                archived: crate::persist::ArchivedAgentMeta {
                    at: "2026-08-26T00:00:00Z".into(),
                    by: "tester".into(),
                    reason: None,
                },
                parked_work: Vec::new(),
                // Origin deliberately absent: these fixtures model a record written
                // BEFORE the origin was captured, which is the tier-3 fallback path.
                origin_workspace_id: None,
                origin_tab_id: None,
                pane_label: None,
                fence: None,
                topics_enabled: false,
                topics_switch_pending: None,
            });
    }

    /// Names of the agents `agent.list` reports, split into (live, archived).
    fn listed_agent_names(app: &mut App) -> (Vec<String>, Vec<String>) {
        let success: SuccessResponse = serde_json::from_str(
            &app.handle_agent_list("list".into(), AgentListParams { local_only: true }),
        )
        .expect("agent.list response");
        let ResponseResult::AgentList { agents, .. } = success.result else {
            panic!("expected agent list");
        };
        let (archived, live): (Vec<_>, Vec<_>) = agents
            .into_iter()
            .partition(|agent| agent.archived.is_some());
        let names = |agents: Vec<crate::api::schema::AgentInfo>| {
            agents
                .into_iter()
                .filter_map(|agent| agent.name)
                .collect::<Vec<_>>()
        };
        (names(live), names(archived))
    }

    fn push_archived_claude(app: &mut App, name: &str) {
        push_archived(
            app,
            name,
            "claude",
            "herdr:claude",
            "claude",
            crate::agent_resume::AgentSessionRefKind::Id,
            &format!("sess-{name}"),
            "/tmp",
        );
    }

    fn forget(app: &mut App, target: &str) -> String {
        app.handle_agent_forget(
            "req".into(),
            AgentForgetParams {
                target: target.into(),
            },
        )
    }

    #[test]
    fn agent_forget_removes_only_the_matching_record() {
        let mut app = app_with_agent();
        push_archived_claude(&mut app, "alpha");
        push_archived_claude(&mut app, "beta");
        push_archived_claude(&mut app, "gamma");
        app.state.session_dirty = false;

        let success: SuccessResponse = serde_json::from_str(&forget(&mut app, "beta"))
            .expect("forgetting an archived agent succeeds");
        let ResponseResult::AgentInfo { agent } = success.result else {
            panic!("expected agent info");
        };
        // The response is the record exactly as `agent.list` rendered it.
        assert_eq!(agent.name.as_deref(), Some("beta"));
        assert_eq!(agent.terminal_id, "term-beta");
        assert_eq!(
            agent.archived.as_ref().map(|archived| archived.by.as_str()),
            Some("tester")
        );
        assert_eq!(
            agent
                .agent_session
                .as_ref()
                .map(|session| session.value.as_str()),
            Some("sess-beta")
        );

        let remaining: Vec<_> = app
            .state
            .archived_agents
            .iter()
            .map(|record| record.name.clone().unwrap())
            .collect();
        assert_eq!(remaining, ["alpha", "gamma"]);
        let (_, archived) = listed_agent_names(&mut app);
        assert_eq!(archived, ["alpha", "gamma"]);
        assert!(
            app.state.session_dirty,
            "forgetting must schedule a session save, or it is lost on restart"
        );

        // Terminal id addresses a record too, exactly like unarchive.
        let success: SuccessResponse = serde_json::from_str(&forget(&mut app, "term-gamma"))
            .expect("forgetting by terminal id succeeds");
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        let (_, archived) = listed_agent_names(&mut app);
        assert_eq!(archived, ["alpha"]);
    }

    #[test]
    fn agent_forget_stays_gone_after_persist_and_reload() {
        let mut app = app_with_agent();
        push_archived_claude(&mut app, "alpha");
        push_archived_claude(&mut app, "beta");
        forget(&mut app, "alpha");

        // Capture exactly what the session save writes, round-trip it through
        // JSON, and rehydrate a fresh app from it the way `App::new` does.
        let snapshot = crate::persist::capture(
            &app.state.workspaces,
            &app.state.terminals,
            &app.terminal_runtimes,
            app.state.active,
            app.state.selected,
            &app.state.archived_agents,
        );
        let json = serde_json::to_string(&snapshot).unwrap();
        let reloaded: crate::persist::SessionSnapshot = serde_json::from_str(&json).unwrap();

        let mut restarted = app_with_agent();
        restarted.state.archived_agents = reloaded.archived_agents.clone();
        let (_, archived) = listed_agent_names(&mut restarted);
        assert_eq!(
            archived,
            ["beta"],
            "the forgotten record must not come back"
        );

        let error: crate::api::schema::ErrorResponse =
            serde_json::from_str(&forget(&mut restarted, "alpha")).unwrap();
        assert_eq!(error.error.code, "agent_not_found");
    }

    #[test]
    fn agent_forget_unknown_target_is_agent_not_found() {
        let mut app = app_with_agent();
        push_archived_claude(&mut app, "alpha");
        app.state.session_dirty = false;

        let error: crate::api::schema::ErrorResponse =
            serde_json::from_str(&forget(&mut app, "ghost")).unwrap();
        assert_eq!(error.error.code, "agent_not_found");
        assert_eq!(app.state.archived_agents.len(), 1);
        assert!(
            !app.state.session_dirty,
            "a miss must not touch the session"
        );
    }

    #[tokio::test]
    async fn agent_forget_refuses_a_live_agent() {
        let mut app = app_with_agent();
        let terminal_id = arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        push_archived_claude(&mut app, "alpha");
        app.state.session_dirty = false;

        for target in ["reviewer", terminal_id.as_str()] {
            let error: crate::api::schema::ErrorResponse =
                serde_json::from_str(&forget(&mut app, target)).unwrap();
            assert_eq!(
                error.error.code, "archived_agent_not_found",
                "target {target}"
            );
            assert!(
                error.error.message.contains("live"),
                "the refusal must say why: {}",
                error.error.message
            );
        }

        // Still live, still not archived, and the unrelated record is untouched.
        let (live, archived) = listed_agent_names(&mut app);
        assert_eq!(live, ["reviewer"]);
        assert_eq!(archived, ["alpha"]);
        assert!(app.resolve_agent_target("reviewer").is_ok());
        assert!(!app.state.session_dirty);
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    /// Several records answering to one name: forget takes the first, the same
    /// record `agent.unarchive` would resume, and leaves the rest.
    #[test]
    fn agent_forget_with_duplicate_names_takes_the_record_unarchive_would() {
        let mut app = app_with_agent();
        push_archived_claude(&mut app, "twin");
        push_archived_claude(&mut app, "twin");
        app.state.archived_agents[1].terminal_id = "term-twin-2".into();

        let success: SuccessResponse = serde_json::from_str(&forget(&mut app, "twin")).unwrap();
        let ResponseResult::AgentInfo { agent } = success.result else {
            panic!("expected agent info");
        };
        assert_eq!(agent.terminal_id, "term-twin");
        assert_eq!(app.state.archived_agents.len(), 1);
        assert_eq!(app.state.archived_agents[0].terminal_id, "term-twin-2");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_unarchive_fresh_starts_clean_and_removes_record() {
        let mut app = app_with_agent();
        let terminal_id = arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        app.handle_agent_archive(
            "req".into(),
            AgentArchiveParams {
                target: "reviewer".into(),
                reason: None,
                by: Some("tester".into()),
                parked_work: Vec::new(),
                force: false,
            },
        );
        let cwd = app.state.archived_agents[0].cwd.clone();
        assert_eq!(app.state.archived_agents.len(), 1);

        let response = app.handle_agent_unarchive(
            "req".into(),
            AgentUnarchiveParams {
                target: "reviewer".into(),
                fresh: true,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        assert!(app.state.archived_agents.is_empty());

        let tid = crate::terminal::TerminalId::from_persisted(terminal_id.clone());
        let terminal = app
            .state
            .terminals
            .get(&tid)
            .expect("fresh unarchive resumes into the same terminal id");
        // No resume plan is armed — the agent starts clean.
        assert!(
            terminal.pending_agent_resume_plan.is_none(),
            "fresh unarchive must not attach a pending resume plan"
        );
        // Identity and launch cwd are still preserved.
        assert_eq!(terminal.agent_name.as_deref(), Some("reviewer"));
        assert_eq!(terminal.cwd, cwd);
        assert!(app
            .state
            .workspaces
            .iter()
            .flat_map(|ws| ws.tabs.iter())
            .flat_map(|tab| tab.panes.values())
            .any(|pane| pane.attached_terminal_id == tid));
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_unarchive_path_kind_missing_session_errors_then_fresh_succeeds() {
        let mut app = app_with_agent();
        let missing = "/nonexistent/herdr-h2-test/omp-session.json";
        assert!(
            !std::path::Path::new(missing).exists(),
            "test fixture path must not exist"
        );
        push_archived(
            &mut app,
            "omp-one",
            "omp",
            "herdr:omp",
            "omp",
            crate::agent_resume::AgentSessionRefKind::Path,
            missing,
            "/tmp/omp",
        );

        // Without --fresh the lost session file is fatal, and the record stays
        // archived so the operator can retry.
        let response = app.handle_agent_unarchive(
            "req".into(),
            AgentUnarchiveParams {
                target: "omp-one".into(),
                fresh: false,
            },
        );
        let error: crate::api::schema::ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "session_lost");
        assert_eq!(app.state.archived_agents.len(), 1, "archive left intact");

        // With --fresh the probe is skipped and the agent starts clean.
        let response = app.handle_agent_unarchive(
            "req".into(),
            AgentUnarchiveParams {
                target: "omp-one".into(),
                fresh: true,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        assert!(app.state.archived_agents.is_empty());
        let tid = crate::terminal::TerminalId::from_persisted("term-omp-one".to_string());
        let terminal = app
            .state
            .terminals
            .get(&tid)
            .expect("fresh unarchive brings the terminal back");
        assert!(terminal.pending_agent_resume_plan.is_none());
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_unarchive_id_kind_ignores_existence_probe_and_resumes() {
        // Regression guard: the existence probe is PATH-kind only. An ID-kind
        // ref whose value happens to look like a missing path must still resume.
        let mut app = app_with_agent();
        let path_shaped_id = "/nonexistent/herdr-h2-test/looks-like-a-path";
        assert!(!std::path::Path::new(path_shaped_id).exists());
        push_archived(
            &mut app,
            "claude-one",
            "claude",
            "herdr:claude",
            "claude",
            crate::agent_resume::AgentSessionRefKind::Id,
            path_shaped_id,
            // An existing directory: a missing one would make the resume wait (#477).
            "/tmp",
        );

        let response = app.handle_agent_unarchive(
            "req".into(),
            AgentUnarchiveParams {
                target: "claude-one".into(),
                fresh: false,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(success.result, ResponseResult::AgentInfo { .. }));
        assert!(app.state.archived_agents.is_empty());

        let tid = crate::terminal::TerminalId::from_persisted("term-claude-one".to_string());
        let terminal = app
            .state
            .terminals
            .get(&tid)
            .expect("id-kind unarchive resumes into the same terminal id");
        // Resumed, not merely armed — unarchive spawns the runtime itself now, so the
        // plan is consumed. The point of this test is unchanged: an id-kind ref that
        // merely LOOKS like a path is not probed for existence, and still resumes.
        assert!(terminal.pending_agent_resume_plan.is_none());
        assert_eq!(
            terminal
                .persisted_agent_session
                .as_ref()
                .map(|session| session.session_ref.value.as_str()),
            Some(path_shaped_id)
        );
        super::super::test_support::shutdown_test_runtimes(&mut app);
    }

    #[test]
    fn collect_agent_infos_emits_archived_and_marks_active() {
        let mut app = app_with_agent();
        // One live agent on the pane.
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_agent_name("live-one".into());
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_detected_state(Some(Agent::Claude), AgentState::Idle);

        // One archived agent in the store.
        app.state
            .archived_agents
            .push(crate::persist::ArchivedAgentSnapshot {
                name: Some("archived-one".into()),
                kind: "codex".into(),
                terminal_id: "term-archived".into(),
                agent_session: crate::persist::PaneAgentSessionSnapshot {
                    source: "herdr:codex".into(),
                    agent: "codex".into(),
                    kind: crate::agent_resume::AgentSessionRefKind::Id,
                    value: "sess-arch".into(),
                },
                cwd: std::path::PathBuf::from("/tmp/arch"),
                occupant_generation: 3,
                archived: crate::persist::ArchivedAgentMeta {
                    at: "2026-08-26T00:00:00Z".into(),
                    by: "tester".into(),
                    reason: None,
                },
                parked_work: vec![serde_json::json!({"task": "x"})],
                origin_workspace_id: None,
                origin_tab_id: None,
                pane_label: None,
                fence: None,
                topics_enabled: false,
                topics_switch_pending: None,
            });

        let agents = app.collect_agent_infos();
        let live = agents
            .iter()
            .find(|a| a.name.as_deref() == Some("live-one"))
            .expect("live agent present");
        assert!(
            live.archived.is_none(),
            "active agents omit the archived block"
        );
        assert!(live.parked_work.is_empty());

        let archived = agents
            .iter()
            .find(|a| a.name.as_deref() == Some("archived-one"))
            .expect("archived agent present");
        let block = archived.archived.as_ref().expect("archived block present");
        assert_eq!(block.by, "tester");
        assert_eq!(archived.terminal_id, "term-archived");
        assert_eq!(archived.parked_work, vec![serde_json::json!({"task": "x"})]);
        // Paneless: no live pane ids.
        assert!(archived.pane_id.is_empty());
    }

    fn avatar_set(app: &mut App, target: &str, params: serde_json::Value) -> serde_json::Value {
        let mut params = params;
        params["target"] = serde_json::json!(target);
        let response = app.handle_agent_avatar_set(
            "req".into(),
            serde_json::from_value(params).expect("avatar.set params"),
        );
        serde_json::from_str(&response).unwrap()
    }

    fn avatar_get(app: &mut App, target: &str, sha256: &str) -> serde_json::Value {
        let response = app.handle_agent_avatar_get(
            "req".into(),
            crate::api::schema::AgentAvatarGetParams {
                target: target.into(),
                sha256: sha256.into(),
            },
        );
        serde_json::from_str(&response).unwrap()
    }

    fn listed_avatar(app: &App, terminal_id: &str) -> Option<crate::api::schema::AgentAvatar> {
        app.collect_agent_infos()
            .into_iter()
            .find(|agent| agent.terminal_id == terminal_id)
            .expect("agent listed")
            .avatar
    }

    fn b64(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    #[tokio::test]
    async fn agent_avatar_mascot_and_image_round_trip_and_clear() {
        use crate::persist::agent_avatars::tests::{JPEG, PNG};
        let mut app = app_with_agent();
        let terminal_id = arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        assert_eq!(listed_avatar(&app, &terminal_id), None);
        let unset = serde_json::to_value(app.agent_info_for_target("reviewer").unwrap()).unwrap();
        assert!(
            unset.get("avatar").is_none(),
            "unset avatar is omitted: {unset}"
        );

        let set = avatar_set(
            &mut app,
            "reviewer",
            serde_json::json!({"avatar": {"style": "mascot", "mascot": "bot"}}),
        );
        assert_eq!(set["result"]["type"], "agent_avatar_set");
        assert_eq!(set["result"]["avatar"]["style"], "mascot");
        assert_eq!(set["result"]["avatar"]["mascot"], "bot");
        let listed = listed_avatar(&app, &terminal_id).expect("mascot listed");
        assert_eq!(listed.mascot.as_deref(), Some("bot"));
        let wire = serde_json::to_value(app.agent_info_for_target("reviewer").unwrap()).unwrap();
        assert_eq!(wire["avatar"]["style"], "mascot");
        assert_eq!(wire["avatar"]["sha256"], serde_json::Value::Null);

        let set = avatar_set(
            &mut app,
            &terminal_id,
            serde_json::json!({"avatar": {"style": "image"}, "image_base64": b64(PNG), "mime": "image/png"}),
        );
        let sha = set["result"]["avatar"]["sha256"]
            .as_str()
            .expect("sha256")
            .to_string();
        assert_eq!(sha.len(), 64);
        let got = avatar_get(&mut app, "reviewer", &sha);
        assert_eq!(got["result"]["type"], "agent_avatar_image");
        assert_eq!(got["result"]["mime"], "image/png");
        assert_eq!(got["result"]["data_base64"], b64(PNG));

        // Replacing the image deletes the old blob.
        let set = avatar_set(
            &mut app,
            "reviewer",
            serde_json::json!({"avatar": {"style": "image"}, "image_base64": b64(JPEG)}),
        );
        let jpeg_sha = set["result"]["avatar"]["sha256"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            !app.agent_avatars.root().join(&sha).exists(),
            "old blob collected"
        );
        assert_eq!(
            avatar_get(&mut app, "reviewer", &sha)["error"]["code"],
            "avatar_not_found"
        );
        assert_eq!(
            avatar_get(&mut app, "reviewer", &jpeg_sha)["result"]["mime"],
            "image/jpeg"
        );

        // null clears back to the default and collects the blob.
        let cleared = avatar_set(&mut app, "reviewer", serde_json::json!({"avatar": null}));
        assert_eq!(cleared["result"]["avatar"], serde_json::Value::Null);
        assert_eq!(listed_avatar(&app, &terminal_id), None);
        assert!(!app.agent_avatars.root().join(&jpeg_sha).exists());
    }

    #[tokio::test]
    async fn agent_avatar_set_rejects_bad_input() {
        let mut app = app_with_agent();
        let terminal_id = arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        let code = |value: serde_json::Value| {
            value["error"]["code"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        };

        let mut big = vec![0xFF, 0xD8, 0xFF];
        big.resize(64 * 1024 + 1, 0);
        assert_eq!(
            code(avatar_set(
                &mut app,
                "reviewer",
                serde_json::json!({"avatar": {"style": "image"}, "image_base64": b64(&big)})
            )),
            "avatar_too_large"
        );
        assert_eq!(
            code(avatar_set(
                &mut app,
                "reviewer",
                serde_json::json!({"avatar": {"style": "image"}, "image_base64": b64(b"GIF89a not a picture")})
            )),
            "invalid_avatar"
        );
        assert_eq!(
            code(avatar_set(
                &mut app,
                "reviewer",
                serde_json::json!({"avatar": {"style": "image"}})
            )),
            "invalid_avatar"
        );
        assert_eq!(
            code(avatar_set(
                &mut app,
                "reviewer",
                serde_json::json!({"avatar": {"style": "image"}, "image_base64": "!!!"})
            )),
            "invalid_avatar"
        );
        assert_eq!(
            code(avatar_set(
                &mut app,
                "reviewer",
                serde_json::json!({"avatar": {"style": "mascot", "mascot": "Not/OK"}})
            )),
            "invalid_avatar"
        );
        assert_eq!(
            code(avatar_set(
                &mut app,
                "reviewer",
                serde_json::json!({"avatar": {"style": "mascot", "mascot": "bot"}, "image_base64": "AAAA"})
            )),
            "invalid_avatar"
        );
        assert_eq!(
            code(avatar_set(
                &mut app,
                "nobody",
                serde_json::json!({"avatar": {"style": "mascot", "mascot": "bot"}})
            )),
            "agent_not_found"
        );
        assert_eq!(
            listed_avatar(&app, &terminal_id),
            None,
            "nothing was stored"
        );
    }

    fn groups_set(
        app: &mut App,
        revision: u64,
        folders: serde_json::Value,
        stars: serde_json::Value,
    ) -> serde_json::Value {
        let params = serde_json::from_value(
            serde_json::json!({"revision": revision, "folders": folders, "stars": stars}),
        )
        .unwrap();
        serde_json::from_str(&app.handle_agent_groups_set("req".into(), params)).unwrap()
    }

    fn groups_get(app: &mut App) -> serde_json::Value {
        let response: serde_json::Value =
            serde_json::from_str(&app.handle_agent_groups_get("req".into())).unwrap();
        response["result"].clone()
    }

    #[tokio::test]
    async fn agent_groups_set_get_conflict_and_invalid_on_the_wire() {
        let mut app = app_with_agent();
        assert_eq!(
            groups_get(&mut app),
            serde_json::json!({"type": "agent_groups", "revision": 0, "folders": [], "stars": []})
        );
        let folders = serde_json::json!([
            {"id": "f1", "name": "Reviews", "order": 0, "members": ["enyo-review", "enyo-efm"]},
        ]);
        let set = groups_set(&mut app, 0, folders.clone(), serde_json::json!(["llm-opt"]));
        let expected = serde_json::json!({
            "type": "agent_groups",
            "revision": 1,
            "folders": folders,
            "stars": ["llm-opt"],
        });
        assert_eq!(set["result"], expected);
        assert_eq!(groups_get(&mut app), expected);

        // Another device still at revision 0 loses, and learns the current
        // document from the error.
        let stale = groups_set(&mut app, 0, serde_json::json!([]), serde_json::json!([]));
        assert_eq!(stale["error"]["code"], "groups_conflict", "{stale}");
        assert_eq!(stale["error"]["current"]["revision"], 1);
        assert_eq!(stale["error"]["current"]["folders"], expected["folders"]);
        assert_eq!(stale["error"]["current"]["stars"], expected["stars"]);

        let invalid = groups_set(
            &mut app,
            1,
            serde_json::json!([
                {"id": "f1", "name": "A", "order": 0, "members": ["x"]},
                {"id": "f2", "name": "B", "order": 1, "members": ["x"]},
            ]),
            serde_json::json!([]),
        );
        assert_eq!(invalid["error"]["code"], "invalid_groups", "{invalid}");
        assert_eq!(groups_get(&mut app), expected, "refusals change nothing");
    }

    #[tokio::test]
    async fn agent_groups_follow_a_rename_and_a_rename_after_a_clear() {
        let mut app = app_with_agent();
        arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        groups_set(
            &mut app,
            0,
            serde_json::json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["reviewer", "other"]}]),
            serde_json::json!(["reviewer"]),
        );
        let rename = |app: &mut App, target: &str, name: Option<&str>| -> serde_json::Value {
            serde_json::from_str(&app.handle_agent_rename(
                "req".into(),
                AgentRenameParams {
                    target: target.into(),
                    name: name.map(str::to_string),
                    expected_name: None,
                    expect_inactive: None,
                },
            ))
            .unwrap()
        };

        let renamed = rename(&mut app, "reviewer", Some("critic"));
        let pane_id = renamed["result"]["agent"]["pane_id"]
            .as_str()
            .unwrap_or_else(|| panic!("{renamed}"))
            .to_string();
        let groups = groups_get(&mut app);
        assert_eq!(groups["revision"], 2);
        assert_eq!(
            groups["folders"][0]["members"],
            serde_json::json!(["critic", "other"])
        );
        assert_eq!(groups["stars"], serde_json::json!(["critic"]));

        let cleared = rename(&mut app, &pane_id, None);
        assert_eq!(cleared["result"]["type"], "agent_info", "{cleared}");
        assert_eq!(
            groups_get(&mut app),
            groups,
            "a clear keeps folder and star"
        );

        rename(&mut app, &pane_id, Some("auditor"));
        let groups = groups_get(&mut app);
        assert_eq!(groups["revision"], 3);
        assert_eq!(
            groups["folders"][0]["members"],
            serde_json::json!(["auditor", "other"])
        );
        assert_eq!(groups["stars"], serde_json::json!(["auditor"]));
    }

    /// t1 ("old", filed and starred) is cleared; t2 then takes "old", by
    /// `agent.rename` or by `agent.start --name`. Naming t1 again must leave
    /// "old"'s folder and star with t2.
    #[cfg(unix)]
    #[tokio::test]
    async fn agent_groups_stay_with_the_agent_that_took_a_cleared_name() {
        for by_start in [false, true] {
            let mut app = app_with_agent();
            app.state.workspaces.push(Workspace::test_new("second"));
            app.state.ensure_test_terminals();
            arm_resumable_claude_in(&mut app, 0, "old");
            let t1_pane = app
                .pane_info(0, app.state.workspaces[0].tabs[0].root_pane)
                .unwrap()
                .pane_id;
            groups_set(
                &mut app,
                0,
                serde_json::json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["old"]}]),
                serde_json::json!(["old"]),
            );
            let rename = |app: &mut App, target: &str, name: Option<&str>| -> serde_json::Value {
                serde_json::from_str(&app.handle_agent_rename(
                    "req".into(),
                    AgentRenameParams {
                        target: target.into(),
                        name: name.map(str::to_string),
                        expected_name: None,
                        expect_inactive: None,
                    },
                ))
                .unwrap()
            };
            let cleared = rename(&mut app, &t1_pane, None);
            assert_eq!(cleared["result"]["type"], "agent_info", "{cleared}");

            // Keep the channel open so the start's typed command is accepted.
            let mut _t2_input = None;
            if by_start {
                let t2_root = app.state.workspaces[1].tabs[0].root_pane;
                let (runtime, rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
                _t2_input = Some(rx);
                let t2_terminal = app.state.workspaces[1].tabs[0].panes[&t2_root]
                    .attached_terminal_id
                    .clone();
                app.terminal_runtimes.insert(t2_terminal, runtime);
                let started: serde_json::Value = serde_json::from_str(&app.handle_agent_start(
                    "req".into(),
                    AgentStartParams {
                        name: "old".into(),
                        kind: "pi".into(),
                        pane_id: app.pane_info(1, t2_root).unwrap().pane_id,
                        args: Vec::new(),
                        timeout_ms: Some(4_000),
                        account: None,
                    },
                ))
                .unwrap();
                assert_eq!(started["result"]["type"], "agent_started", "{started}");
            } else {
                arm_resumable_claude_in(&mut app, 1, "x");
                let took = rename(&mut app, "x", Some("old"));
                assert_eq!(took["result"]["agent"]["name"], "old", "{took}");
            }

            let named = rename(&mut app, &t1_pane, Some("new"));
            assert_eq!(named["result"]["agent"]["name"], "new", "{named}");
            let groups = groups_get(&mut app);
            assert_eq!(
                groups["folders"][0]["members"],
                serde_json::json!(["old"]),
                "by_start={by_start}"
            );
            assert_eq!(
                groups["stars"],
                serde_json::json!(["old"]),
                "by_start={by_start}"
            );
        }
    }

    /// #480: t1 ("ordinals", filed and starred) exits; t2 takes "ordinals"
    /// and clears it again; t1 resumes its session and takes the name back.
    /// Renaming t2 later must leave "ordinals"'s folder and star with t1.
    #[tokio::test]
    async fn agent_groups_stay_with_an_agent_that_took_its_name_back_on_resume() {
        use crate::events::AppEvent;
        let mut app = app_with_agent();
        app.state.workspaces.push(Workspace::test_new("second"));
        app.state.ensure_test_terminals();
        let t1_root = app.state.workspaces[0].tabs[0].root_pane;
        let t1_terminal = app.state.workspaces[0].tabs[0].panes[&t1_root]
            .attached_terminal_id
            .clone();
        let (runtime, _t1_input) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.state.insert_test_runtime(t1_root, runtime);
        let session = crate::agent_resume::AgentSessionRef::path(
            std::env::current_dir()
                .unwrap()
                .join("ordinals-groups-omp.jsonl")
                .display()
                .to_string(),
        )
        .unwrap();
        let detection = |app: &mut App, agent: Option<Agent>, process_exited: bool| {
            app.handle_internal_event(AppEvent::StateChanged {
                pane_id: t1_root,
                runtime_epoch: None,
                agent,
                state: AgentState::Idle,
                visible_blocker: false,
                visible_working: false,
                process_exited,
                observed_at: std::time::Instant::now(),
            });
        };
        let omp_starts = |app: &mut App, pid: u32, seq: u64| {
            app.handle_internal_event(AppEvent::AgentSessionReported {
                pane_id: t1_root,
                source: "herdr:omp".into(),
                agent_label: "omp".into(),
                seq: Some(seq),
                session_ref: Some(session.clone()),
                session_path: None,
                session_cursor: None,
                process_pid: Some(pid),
                session_start_source: Some("startup".into()),
            });
            app.handle_internal_event(AppEvent::HookStateReported {
                pane_id: t1_root,
                source: "herdr:omp".into(),
                agent_label: "omp".into(),
                state: AgentState::Idle,
                message: None,
                seq: Some(seq + 1),
                session_ref: Some(session.clone()),
                session_cursor: None,
                process_pid: Some(pid),
                background_jobs: None,
                compacting: None,
                stop_reason: None,
                provider_wait: None,
                setup_required: None,
                heartbeat: false,
            });
        };
        let rename = |app: &mut App, target: &str, name: Option<&str>| -> serde_json::Value {
            serde_json::from_str(&app.handle_agent_rename(
                "req".into(),
                AgentRenameParams {
                    target: target.into(),
                    name: name.map(str::to_string),
                    expected_name: None,
                    expect_inactive: None,
                },
            ))
            .unwrap()
        };

        detection(&mut app, Some(Agent::Omp), false);
        omp_starts(&mut app, 1001, 100);
        let t1_pane = app.pane_info(0, t1_root).unwrap().pane_id;
        let named = rename(&mut app, &t1_pane, Some("ordinals"));
        assert_eq!(named["result"]["agent"]["name"], "ordinals", "{named}");
        groups_set(
            &mut app,
            0,
            serde_json::json!([{"id": "f1", "name": "Pilot", "order": 0, "members": ["ordinals"]}]),
            serde_json::json!(["ordinals"]),
        );
        detection(&mut app, Some(Agent::Omp), true);
        detection(&mut app, None, false);
        assert_eq!(app.state.terminals[&t1_terminal].agent_name, None);

        arm_resumable_claude_in(&mut app, 1, "x");
        let t2_pane = app
            .pane_info(1, app.state.workspaces[1].tabs[0].root_pane)
            .unwrap()
            .pane_id;
        let took = rename(&mut app, "x", Some("ordinals"));
        assert_eq!(took["result"]["agent"]["name"], "ordinals", "{took}");
        let cleared = rename(&mut app, &t2_pane, None);
        assert_eq!(cleared["result"]["type"], "agent_info", "{cleared}");

        detection(&mut app, Some(Agent::Omp), false);
        omp_starts(&mut app, 2002, 200);
        assert_eq!(
            app.state.terminals[&t1_terminal].agent_name.as_deref(),
            Some("ordinals")
        );

        let renamed = rename(&mut app, &t2_pane, Some("other"));
        assert_eq!(renamed["result"]["agent"]["name"], "other", "{renamed}");
        let groups = groups_get(&mut app);
        assert_eq!(
            groups["folders"][0]["members"],
            serde_json::json!(["ordinals"])
        );
        assert_eq!(groups["stars"], serde_json::json!(["ordinals"]));
    }

    /// The fence follows the name an agent was STARTED as. A fenced agent may rename
    /// itself (own-pane right), so a rename must not move it to another
    /// `[fence.agents]` entry at its next respawn or after a save and restore.
    #[cfg(unix)]
    #[tokio::test]
    async fn fence_identity_is_the_started_name_through_rename_and_save() {
        use crate::fence::FenceIdentity;
        let mut app = app_with_agent();
        let root = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&root]
            .attached_terminal_id
            .clone();
        let (runtime, _input) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);
        let pane_id = app.pane_info(0, root).unwrap().pane_id;
        let started: serde_json::Value = serde_json::from_str(&app.handle_agent_start(
            "req".into(),
            AgentStartParams {
                name: "reviewer".into(),
                kind: "pi".into(),
                pane_id: pane_id.clone(),
                args: Vec::new(),
                timeout_ms: Some(4_000),
                account: None,
            },
        ))
        .unwrap();
        assert_eq!(started["result"]["type"], "agent_started", "{started}");
        // The agent came up and went idle, so it may be renamed.
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_detected_state(Some(crate::detect::Agent::Pi), AgentState::Idle);
            assert!(terminal.reconcile_managed_agent_at(
                std::time::Instant::now() + std::time::Duration::from_secs(5),
                false
            ));
            assert!(!terminal.managed_agent_launch_pending());
        }
        let renamed: serde_json::Value = serde_json::from_str(&app.handle_agent_rename(
            "req".into(),
            AgentRenameParams {
                target: pane_id,
                name: Some("exempt".into()),
                expected_name: None,
                expect_inactive: None,
            },
        ))
        .unwrap();
        assert_eq!(renamed["result"]["agent"]["name"], "exempt", "{renamed}");

        let started_as = FenceIdentity::Agent("reviewer".into());
        assert_eq!(app.state.terminals[&terminal_id].fence_identity, started_as);
        let snapshot = crate::persist::capture(
            &app.state.workspaces,
            &app.state.terminals,
            &app.terminal_runtimes,
            app.state.active,
            app.state.selected,
            &app.state.archived_agents,
        );
        let json = serde_json::to_string(&snapshot).unwrap();
        let reloaded: crate::persist::SessionSnapshot = serde_json::from_str(&json).unwrap();
        let pane = reloaded.workspaces[0].tabs[0]
            .panes
            .values()
            .next()
            .expect("pane snapshot");
        assert_eq!(pane.agent_name.as_deref(), Some("exempt"));
        assert_eq!(pane.fence_identity(), started_as);
    }

    #[tokio::test]
    async fn agent_avatar_survives_rename_archive_unarchive_and_reload_then_forget_drops_it() {
        use crate::persist::agent_avatars::{tests::PNG, AgentAvatarStore};
        let mut app = app_with_agent();
        let terminal_id = arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        let set = avatar_set(
            &mut app,
            "reviewer",
            serde_json::json!({"avatar": {"style": "image"}, "image_base64": b64(PNG)}),
        );
        let sha = set["result"]["avatar"]["sha256"]
            .as_str()
            .unwrap()
            .to_string();
        let blob = app.agent_avatars.root().join(&sha);

        app.handle_agent_rename(
            "req".into(),
            AgentRenameParams {
                target: "reviewer".into(),
                name: Some("critic".into()),
                expected_name: None,
                expect_inactive: None,
            },
        );
        assert_eq!(
            listed_avatar(&app, &terminal_id).and_then(|a| a.sha256),
            Some(sha.clone())
        );
        app.handle_agent_rename(
            "req".into(),
            AgentRenameParams {
                target: "critic".into(),
                name: Some("reviewer".into()),
                expected_name: None,
                expect_inactive: None,
            },
        );

        app.handle_agent_archive(
            "req".into(),
            AgentArchiveParams {
                target: "reviewer".into(),
                reason: None,
                by: None,
                parked_work: Vec::new(),
                force: false,
            },
        );
        assert_eq!(app.state.archived_agents.len(), 1);
        assert_eq!(
            listed_avatar(&app, &terminal_id).and_then(|a| a.sha256),
            Some(sha.clone())
        );
        // An archived agent's picture can still be fetched and changed.
        assert_eq!(
            avatar_get(&mut app, "reviewer", &sha)["result"]["mime"],
            "image/png"
        );

        // A daemon restart reads the same index.
        let reloaded = AgentAvatarStore::open(app.agent_avatars.root().to_path_buf());
        assert_eq!(
            reloaded.get(&terminal_id).and_then(|a| a.sha256.clone()),
            Some(sha.clone())
        );

        let forgot = app.handle_agent_forget(
            "req".into(),
            AgentForgetParams {
                target: "reviewer".into(),
            },
        );
        assert!(forgot.contains("\"result\""), "{forgot}");
        assert!(app.agent_avatars.get(&terminal_id).is_none());
        assert!(!blob.exists(), "forget collects the unreferenced blob");
        let reloaded = AgentAvatarStore::open(app.agent_avatars.root().to_path_buf());
        assert!(reloaded.get(&terminal_id).is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_avatar_survives_unarchive() {
        let mut app = app_with_agent();
        let terminal_id = arm_resumable_claude(&mut app, "reviewer", AgentState::Idle);
        avatar_set(
            &mut app,
            "reviewer",
            serde_json::json!({"avatar": {"style": "mascot", "mascot": "cub"}}),
        );
        app.handle_agent_archive(
            "req".into(),
            AgentArchiveParams {
                target: "reviewer".into(),
                reason: None,
                by: None,
                parked_work: Vec::new(),
                force: false,
            },
        );
        app.handle_agent_unarchive(
            "req".into(),
            AgentUnarchiveParams {
                target: "reviewer".into(),
                fresh: false,
            },
        );
        assert!(app.state.archived_agents.is_empty());
        assert_eq!(
            listed_avatar(&app, &terminal_id).and_then(|avatar| avatar.mascot),
            Some("cub".to_string())
        );
    }

    /// Turn origin through the real write and hook paths, observed at the push
    /// sink and filtered the way a registered device filters it.
    mod turn_origin {
        use super::*;
        use crate::api::schema::InputSource;
        use crate::persist::devices::RegisteredDevice;
        use crate::push::{test_sink::Capture, PushKind, PushNotification};
        use crate::terminal::TurnOrigin;

        struct Harness {
            app: App,
            pane: String,
            terminal_id: crate::terminal::TerminalId,
            capture: Capture,
            seq: u64,
            _rx: tokio::sync::mpsc::Receiver<bytes::Bytes>,
        }

        fn harness() -> Harness {
            let mut app = app_with_agent();
            app.state.push_config = crate::config::PushConfig {
                mode: crate::config::PushMode::Direct,
                enabled: true,
                key_path: Some("/tmp/AuthKey.p8".to_string()),
                key_id: Some("ABC123DEFG".to_string()),
                team_id: Some("TEAM123456".to_string()),
                topic: Some("app.herdr.ios".to_string()),
                ..crate::config::PushConfig::default()
            };
            let pane_id = app.state.workspaces[0].tabs[0].root_pane;
            let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
                .attached_terminal_id
                .clone();
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_agent_name("reviewer".into());
            terminal.set_detected_state(Some(Agent::Codex), AgentState::Idle);
            let (runtime, rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
            app.state.insert_test_runtime(pane_id, runtime);
            let pane = app.public_pane_id(0, pane_id).unwrap();
            let mut harness = Harness {
                app,
                pane,
                terminal_id,
                capture: Capture::install(),
                seq: 0,
                _rx: rx,
            };
            harness.report("idle");
            harness.capture.take();
            harness
        }

        impl Harness {
            fn report(&mut self, state: &str) {
                self.seq += 1;
                let params = serde_json::from_value(serde_json::json!({
                    "pane_id": self.pane,
                    "source": "custom:worker",
                    "agent": "codex",
                    "state": state,
                    "seq": self.seq,
                }))
                .unwrap();
                let response = self.app.handle_pane_report_agent("report".into(), params);
                let terminal = &self.app.state.terminals[&self.terminal_id];
                assert_eq!(
                    crate::detect::manifest::agent_state_label(terminal.state),
                    state,
                    "{response}"
                );
            }

            fn prompt(&mut self, text: &str, input_source: Option<InputSource>) {
                let response = run_deferred_agent_prompt(
                    &mut self.app,
                    "prompt",
                    AgentPromptParams {
                        target: self.pane.clone(),
                        text: text.into(),
                        wait: None,
                        input_source,
                        guest_prompt: None,
                        expected_occupant: None,
                    },
                );
                assert!(response.contains("\"result\""), "{response}");
            }

            fn send_text(&mut self, input_source: Option<InputSource>) {
                let response = self.app.handle_pane_send_text(
                    "send".into(),
                    crate::api::schema::PaneSendTextParams {
                        pane_id: self.pane.clone(),
                        text: "also this".into(),
                        input_source,
                        bracketed: false,
                    },
                );
                assert!(response.contains("\"result\""), "{response}");
            }

            /// Runs the turn to completion and returns the finished push.
            fn finish(&mut self) -> PushNotification {
                self.report("idle");
                let mut alerts = self.capture.take().alerts;
                alerts.retain(|alert| alert.kind == PushKind::Finished);
                assert_eq!(alerts.len(), 1, "{alerts:?}");
                alerts.remove(0)
            }
        }

        fn device(mine_only: bool) -> RegisteredDevice {
            RegisteredDevice {
                device_token: "ab".repeat(32),
                platform: "ios".into(),
                notify_needs_input: true,
                notify_dies: true,
                notify_finishes: true,
                notify_finishes_mine_only: mine_only,
                notify_gram: false,
                muted_panes: Vec::new(),
                registered_unix_ms: 0,
                relay_capability: None,
            }
        }

        fn delivered(alert: &PushNotification) -> (bool, bool) {
            (
                crate::push::device_accepts(&device(true), alert),
                crate::push::device_accepts(&device(false), alert),
            )
        }

        #[tokio::test]
        async fn an_app_prompt_turn_pushes_to_a_mine_only_device() {
            let mut h = harness();
            h.prompt("fix the build", Some(InputSource::App));
            h.report("working");
            let alert = h.finish();
            assert_eq!(alert.turn_origin, Some(TurnOrigin::Mine));
            assert_eq!(delivered(&alert), (true, true));
            let turns: serde_json::Value = serde_json::from_str(&h.app.handle_pane_turns(
                "turns".into(),
                serde_json::from_value(serde_json::json!({"pane_id": h.pane})).unwrap(),
            ))
            .unwrap();
            assert_eq!(
                turns["result"]["turns"]["records"][0]["turn_origin"], "mine",
                "{turns}"
            );
            assert_eq!(remembered_origins(&h), [TurnOrigin::Mine]);
        }

        /// Who sent each prompt the pane remembers for its transcript marks.
        fn remembered_origins(h: &Harness) -> Vec<TurnOrigin> {
            h.app.state.terminals[&h.terminal_id]
                .brokered_prompts
                .delivered()
                .iter()
                .map(|prompt| prompt.origin)
                .collect()
        }

        #[tokio::test]
        async fn a_guest_prompt_is_remembered_as_not_the_owners() {
            let mut h = harness();
            let response = run_deferred_agent_prompt(
                &mut h.app,
                "prompt",
                AgentPromptParams {
                    target: h.pane.clone(),
                    text: "Ana (via HerdrUp): fix the build".into(),
                    wait: None,
                    input_source: None,
                    guest_prompt: Some(crate::api::schema::GuestPromptContext {
                        id: "guest-1".into(),
                        name: "Ana".into(),
                        via: None,
                        raw_text: "fix the build".into(),
                        revoked: crate::api::schema::GuestRevocationCheck::new(|| false),
                    }),
                    expected_occupant: None,
                },
            );
            assert!(response.contains("\"result\""), "{response}");
            h.report("working");
            assert_eq!(remembered_origins(&h), [TurnOrigin::Other]);
        }

        #[tokio::test]
        async fn a_sourceless_prompt_turn_skips_a_mine_only_device_only() {
            let mut h = harness();
            h.prompt("gitmoot: review PR 12", None);
            h.report("working");
            let alert = h.finish();
            assert_eq!(alert.turn_origin, Some(TurnOrigin::Other));
            assert_eq!(delivered(&alert), (false, true));
            let terminal = &h.app.state.terminals[&h.terminal_id];
            assert_eq!(remembered_origins(&h), [TurnOrigin::Other]);
            assert_eq!(terminal.brokered_prompts.len(), 1);
        }

        #[tokio::test]
        async fn the_owner_joining_a_working_turn_makes_it_mine() {
            let mut h = harness();
            h.prompt("gitmoot: review PR 12", None);
            h.report("working");
            h.send_text(Some(InputSource::App));
            assert_eq!(h.finish().turn_origin, Some(TurnOrigin::Mine));
        }

        #[tokio::test]
        async fn other_input_during_an_owner_turn_keeps_it_mine() {
            let mut h = harness();
            h.prompt("fix the build", Some(InputSource::App));
            h.report("working");
            h.send_text(None);
            assert_eq!(h.finish().turn_origin, Some(TurnOrigin::Mine));
        }

        #[tokio::test]
        async fn typing_in_an_attached_terminal_counts_as_mine() {
            let mut h = harness();
            h.prompt("gitmoot: review PR 12", None);
            h.report("working");
            // What the headless server records for attached-terminal keystrokes.
            let terminal_id = h.terminal_id.clone();
            h.app.handle_input_attribution_committed(
                terminal_id.as_str(),
                None,
                None,
                crate::pty::actor::next_pty_write_seq(),
                None,
                &[TurnOrigin::Mine],
            );
            assert_eq!(h.finish().turn_origin, Some(TurnOrigin::Mine));
        }

        fn send_keys(h: &mut Harness, keys: &[&str]) -> String {
            h.app.handle_pane_send_keys(
                "keys".into(),
                crate::api::schema::PaneSendKeysParams {
                    pane_id: h.pane.clone(),
                    keys: keys.iter().map(|key| (*key).to_owned()).collect(),
                    input_source: Some(InputSource::App),
                },
            )
        }

        #[tokio::test]
        async fn an_owner_request_that_writes_nothing_leaves_the_origin_alone() {
            let mut h = harness();
            h.prompt("gitmoot: review PR 12", None);
            h.report("working");
            let response = send_keys(&mut h, &[]);
            assert!(response.contains("\"result\""), "{response}");
            assert_eq!(h.finish().turn_origin, Some(TurnOrigin::Other));
        }

        #[tokio::test]
        async fn accepted_owner_keys_count_even_when_a_later_key_fails() {
            let mut h = harness();
            h.prompt("gitmoot: review PR 12", None);
            h.report("working");
            // Room for one write only, so the second key is refused.
            let pane_id = h.app.state.workspaces[0].tabs[0].root_pane;
            let (runtime, _rx) =
                crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                    80, 24, 0, b"", 1,
                );
            h.app.state.insert_test_runtime(pane_id, runtime);
            let response = send_keys(&mut h, &["a", "b"]);
            assert!(response.contains("pane_send_failed"), "{response}");
            assert_eq!(h.finish().turn_origin, Some(TurnOrigin::Mine));
        }

        #[tokio::test]
        async fn a_failed_automation_prompt_leaves_no_record_to_claim_the_owners() {
            let mut h = harness();
            let pane_id = h.app.state.workspaces[0].tabs[0].root_pane;
            // The PTY side is gone, so the delayed write fails.
            let (runtime, rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
            drop(rx);
            h.app.state.insert_test_runtime(pane_id, runtime);
            let response = run_deferred_agent_prompt(
                &mut h.app,
                "prompt",
                AgentPromptParams {
                    target: h.pane.clone(),
                    text: "continue".into(),
                    wait: None,
                    input_source: None,
                    guest_prompt: None,
                    expected_occupant: None,
                },
            );
            assert!(response.contains("\"error\""), "{response}");
            h.report("working");
            let terminal = &h.app.state.terminals[&h.terminal_id];
            assert_eq!(
                terminal.brokered_prompts.len(),
                0,
                "the failed record is gone"
            );

            // The owner then sends the same text; its transcript turn stays
            // unmarked.
            let mut session = crate::agent_transcript::tests::Fixture::new("failed-automation");
            session.user("continue");
            let page = crate::agent_transcript::read_page(
                &session.path,
                &crate::agent_transcript::PageRequest {
                    brokered_prompts: terminal.brokered_prompts.delivered(),
                    ..Default::default()
                },
            )
            .unwrap();
            assert!(page.entries.iter().all(|entry| !matches!(
                entry,
                crate::api::schema::TranscriptEntry::User {
                    origin: Some(_),
                    ..
                }
            )));
        }

        #[tokio::test]
        async fn a_delivered_automation_prompt_is_kept_and_saved() {
            let mut h = harness();
            h.prompt("continue", None);
            h.report("working");
            let terminal = &h.app.state.terminals[&h.terminal_id];
            assert_eq!(terminal.brokered_prompts.len(), 1);
            assert_eq!(terminal.brokered_prompts.delivered().len(), 1);
        }

        #[tokio::test]
        async fn a_confirmed_delivery_saves_the_span_it_widened_without_a_state_change() {
            use crate::agent_transcript::{BrokeredPrompt, BrokeredPromptLog, ForgottenText};
            let mut h = harness();
            // A span from a second before: a delivery widens a span only to a
            // strictly later end, so one admitted in the same millisecond
            // would leave it as it was.
            let forgotten = ForgottenText::of(&BrokeredPrompt::new(
                "continue",
                crate::app::actions::current_unix_ms().saturating_sub(1_000),
                TurnOrigin::Other,
            ));
            h.app
                .state
                .terminals
                .get_mut(&h.terminal_id)
                .unwrap()
                .brokered_prompts = BrokeredPromptLog::restored([], vec![forgotten.clone()]);
            // The same text again meets the forgotten span, so its delivery
            // widens it. The agent never reports a state change afterwards.
            h.prompt("continue", None);
            h.app.state.session_dirty = false;
            while let Ok(event) = h.app.event_rx.try_recv() {
                h.app.handle_internal_event(event);
            }
            assert!(
                h.app.state.session_dirty,
                "the delivery schedules a snapshot"
            );
            let (prompts, spans) = h.app.state.terminals[&h.terminal_id]
                .brokered_prompts
                .saved();
            assert!(prompts.is_empty(), "the forgotten prompt is not kept");
            assert_eq!(spans.len(), 1);
            assert_ne!(spans[0], forgotten, "the saved span is the widened one");
        }

        #[tokio::test]
        async fn a_non_owner_prompt_is_refused_unwritten_while_too_many_are_pending() {
            let mut h = harness();
            let pane_id = h.app.state.workspaces[0].tabs[0].root_pane;
            let (runtime, mut rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
            h.app.state.insert_test_runtime(pane_id, runtime);
            let terminal = h.app.state.terminals.get_mut(&h.terminal_id).unwrap();
            let _in_flight: Vec<_> = (0..crate::agent_transcript::PENDING_PROMPT_LIMIT)
                .map(|n| {
                    terminal
                        .brokered_prompts
                        .admit(&format!("job {n}"), 1, TurnOrigin::Other)
                        .unwrap()
                })
                .collect();
            let response = start_deferred_agent_prompt(
                &mut h.app,
                "prompt",
                AgentPromptParams {
                    target: h.pane.clone(),
                    text: "one more".into(),
                    wait: None,
                    input_source: None,
                    guest_prompt: None,
                    expected_occupant: None,
                },
            )
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
            assert!(response.contains("too_many_pending_prompts"), "{response}");
            assert!(rx.try_recv().is_err(), "nothing was written");
            // The owner's prompts are limited on their own, so they still go
            // out and are remembered.
            h.prompt("owner prompt", Some(InputSource::App));
            h.report("working");
            assert_eq!(remembered_origins(&h), [TurnOrigin::Mine]);
        }

        #[tokio::test]
        async fn an_owner_prompt_goes_out_untracked_while_too_many_are_pending() {
            let mut h = harness();
            let terminal = h.app.state.terminals.get_mut(&h.terminal_id).unwrap();
            let _in_flight: Vec<_> = (0..crate::agent_transcript::PENDING_PROMPT_LIMIT)
                .map(|n| {
                    terminal
                        .brokered_prompts
                        .admit(&format!("app {n}"), 1, TurnOrigin::Mine)
                        .unwrap()
                })
                .collect();
            h.prompt("owner prompt", Some(InputSource::App));
            h.report("working");
            assert!(
                remembered_origins(&h).is_empty(),
                "sent, but its turn is left unmarked"
            );
        }

        #[tokio::test]
        async fn an_unknown_origin_still_notifies_a_mine_only_device() {
            let mut h = harness();
            // No brokered input: e.g. a pane restored mid-turn.
            h.report("working");
            let alert = h.finish();
            assert_eq!(alert.turn_origin, None);
            assert_eq!(delivered(&alert), (true, true));
        }

        #[tokio::test]
        async fn needs_input_and_exit_pushes_ignore_origin() {
            let mut h = harness();
            h.prompt("gitmoot: review PR 12", None);
            h.report("working");
            h.report("blocked");
            let alerts = h.capture.take().alerts;
            let needs = alerts
                .iter()
                .find(|alert| alert.kind == PushKind::NeedsInput)
                .expect("needs-input push");
            assert_eq!(delivered(needs), (true, true));
            let died = PushNotification {
                kind: PushKind::Died,
                turn_origin: Some(TurnOrigin::Other),
                ..needs.clone()
            };
            assert_eq!(delivered(&died), (true, true));
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn agent_get_and_list_resolve_newly_opened_agy_conversation_after_initial_miss() {
        use crate::api::schema::{Method, Request};

        let unique = format!(
            "herdr-agy-agent-get-list-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        let conv_dir = root.join("conversations");
        std::fs::create_dir_all(&conv_dir).unwrap();
        let conv_get = "aaaaaaaa-bbbb-cccc-dddd-111111111111";
        let conv_list = "aaaaaaaa-bbbb-cccc-dddd-222222222222";
        let db_get = conv_dir.join(format!("{conv_get}.db"));
        let db_list = conv_dir.join(format!("{conv_list}.db"));
        let marker_get = root.join("opened-get");
        let marker_list = root.join("opened-list");
        std::fs::write(&db_get, b"").unwrap();
        std::fs::write(&db_list, b"").unwrap();

        let mut config = crate::config::Config::default();
        config.terminal.default_shell = "/bin/sh".to_string();
        let mut app = App::new(
            &config,
            crate::app::AppPolicy::TEST,
            None,
            tokio::sync::mpsc::unbounded_channel().1,
            crate::api::EventHub::default(),
        );
        let ws_get = app
            .create_workspace_with_options(root.clone(), true)
            .expect("create workspace for agent.get");
        let ws_list = app
            .create_workspace_with_options(root.clone(), false)
            .expect("create workspace for agent.list");

        let pane_get_id = app.state.workspaces[ws_get].tabs[0].root_pane;
        let pane_list_id = app.state.workspaces[ws_list].tabs[0].root_pane;
        let term_get = app.state.workspaces[ws_get]
            .terminal_id(pane_get_id)
            .unwrap()
            .clone();
        let term_list = app.state.workspaces[ws_list]
            .terminal_id(pane_list_id)
            .unwrap()
            .clone();
        app.state
            .terminals
            .get_mut(&term_get)
            .unwrap()
            .set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
        app.state
            .terminals
            .get_mut(&term_list)
            .unwrap()
            .set_detected_state(Some(Agent::Antigravity), AgentState::Idle);

        let public_get = app.public_pane_id(ws_get, pane_get_id).unwrap();
        let public_list = app.public_pane_id(ws_list, pane_list_id).unwrap();

        // 1) Initial startup lookups see no conversation descriptor yet.
        let initial_get: serde_json::Value =
            serde_json::from_str(&app.handle_api_request(Request {
                id: "agy-get-1".into(),
                method: Method::AgentGet(AgentTarget {
                    target: public_get.clone(),
                }),
            }))
            .unwrap();
        assert!(
            initial_get["result"]["agent"]["agent_session"].is_null(),
            "expected startup miss before descriptor opens: {initial_get}"
        );

        let initial_list: serde_json::Value =
            serde_json::from_str(&app.handle_api_request(Request {
                id: "agy-list-1".into(),
                method: Method::AgentList(AgentListParams { local_only: true }),
            }))
            .unwrap();
        let initial_list_agent = initial_list["result"]["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["pane_id"].as_str() == Some(public_list.as_str()))
            .expect("agy-list pane present");
        assert!(
            initial_list_agent["agent_session"].is_null(),
            "expected startup miss on list pane: {initial_list_agent}"
        );

        // 2) Open conversation descriptors in both live pane shells.
        let open_cmd_get = format!(
            "exec 3< '{}' && : > '{}'\n",
            db_get.display(),
            marker_get.display()
        );
        let open_cmd_list = format!(
            "exec 3< '{}' && : > '{}'\n",
            db_list.display(),
            marker_list.display()
        );
        app.terminal_runtimes
            .get(&term_get)
            .unwrap()
            .try_send_bytes(bytes::Bytes::from(open_cmd_get))
            .unwrap();
        app.terminal_runtimes
            .get(&term_list)
            .unwrap()
            .try_send_bytes(bytes::Bytes::from(open_cmd_list))
            .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while (!marker_get.exists() || !marker_list.exists())
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(marker_get.exists(), "shell failed to open db_get");
        assert!(marker_list.exists(), "shell failed to open db_list");

        // 3a) Explicit agent.get performs a fresh lookup and resolves immediately.
        let fresh_get: serde_json::Value = serde_json::from_str(&app.handle_api_request(Request {
            id: "agy-get-2".into(),
            method: Method::AgentGet(AgentTarget {
                target: public_get.clone(),
            }),
        }))
        .unwrap();

        // 3b) Polling agent.list also performs a fresh lookup and resolves immediately.
        let fresh_list: serde_json::Value =
            serde_json::from_str(&app.handle_api_request(Request {
                id: "agy-list-2".into(),
                method: Method::AgentList(AgentListParams { local_only: true }),
            }))
            .unwrap();

        app.shutdown_terminal_runtime(term_get);
        app.shutdown_terminal_runtime(term_list);
        let _ = std::fs::remove_dir_all(&root);

        assert_eq!(
            fresh_get["result"]["agent"]["agent_session"]["value"].as_str(),
            Some(conv_get),
            "explicit agent.get must resolve newly opened conversation on fresh lookup: {fresh_get}"
        );
        let fresh_list_agent = fresh_list["result"]["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["pane_id"].as_str() == Some(public_list.as_str()))
            .expect("agy-list pane present after open");
        assert_eq!(
            fresh_list_agent["agent_session"]["value"].as_str(),
            Some(conv_list),
            "agent.list must resolve newly opened conversation on fresh lookup: {fresh_list_agent}"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn agy_fd_reuse_from_dev_null_to_preexisting_db_resolves_immediately_for_get_and_list() {
        use crate::api::schema::{Method, Request};

        let unique = format!(
            "herdr-agy-fd-reuse-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        let conv_dir = root.join("conversations");
        std::fs::create_dir_all(&conv_dir).unwrap();
        let conv_get = "bbbbbbbb-cccc-dddd-eeee-111111111111";
        let conv_list = "bbbbbbbb-cccc-dddd-eeee-222222222222";
        let db_get = conv_dir.join(format!("{conv_get}.db"));
        let db_list = conv_dir.join(format!("{conv_list}.db"));
        // Pre-create both conversation DBs before the initial miss so directory stamps do not change.
        std::fs::write(&db_get, b"").unwrap();
        std::fs::write(&db_list, b"").unwrap();
        let pre_get = root.join("pre-get");
        let pre_list = root.join("pre-list");
        let post_get = root.join("post-get");
        let post_list = root.join("post-list");

        let mut config = crate::config::Config::default();
        config.terminal.default_shell = "/bin/sh".to_string();
        let mut app = App::new(
            &config,
            crate::app::AppPolicy::TEST,
            None,
            tokio::sync::mpsc::unbounded_channel().1,
            crate::api::EventHub::default(),
        );
        let ws_get = app
            .create_workspace_with_options(root.clone(), true)
            .expect("create workspace for agent.get");
        let ws_list = app
            .create_workspace_with_options(root.clone(), false)
            .expect("create workspace for agent.list");

        let pane_get_id = app.state.workspaces[ws_get].tabs[0].root_pane;
        let pane_list_id = app.state.workspaces[ws_list].tabs[0].root_pane;
        let term_get = app.state.workspaces[ws_get]
            .terminal_id(pane_get_id)
            .unwrap()
            .clone();
        let term_list = app.state.workspaces[ws_list]
            .terminal_id(pane_list_id)
            .unwrap()
            .clone();
        app.state
            .terminals
            .get_mut(&term_get)
            .unwrap()
            .set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
        app.state
            .terminals
            .get_mut(&term_list)
            .unwrap()
            .set_detected_state(Some(Agent::Antigravity), AgentState::Idle);

        let public_get = app.public_pane_id(ws_get, pane_get_id).unwrap();
        let public_list = app.public_pane_id(ws_list, pane_list_id).unwrap();

        // 1) Open fd 3 to /dev/null in both shells BEFORE the initial lookup.
        for (term_id, marker) in [(&term_get, &pre_get), (&term_list, &pre_list)] {
            let cmd = format!("exec 3< /dev/null && : > '{}'\n", marker.display());
            app.terminal_runtimes
                .get(term_id)
                .unwrap()
                .try_send_bytes(bytes::Bytes::from(cmd))
                .unwrap();
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while (!pre_get.exists() || !pre_list.exists()) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(pre_get.exists() && pre_list.exists());

        // 2) Initial lookups see no conversation DB yet.
        let initial_get: serde_json::Value =
            serde_json::from_str(&app.handle_api_request(Request {
                id: "agy-reuse-get-1".into(),
                method: Method::AgentGet(AgentTarget {
                    target: public_get.clone(),
                }),
            }))
            .unwrap();
        assert!(initial_get["result"]["agent"]["agent_session"].is_null());

        let initial_list: serde_json::Value =
            serde_json::from_str(&app.handle_api_request(Request {
                id: "agy-reuse-list-1".into(),
                method: Method::AgentList(AgentListParams { local_only: true }),
            }))
            .unwrap();
        let initial_list_agent = initial_list["result"]["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["pane_id"].as_str() == Some(public_list.as_str()))
            .expect("agy-list pane present");
        assert!(initial_list_agent["agent_session"].is_null());

        // 3) Rebind the SAME fd 3 from /dev/null to the pre-existing conversation DB.
        for (term_id, db, marker) in [
            (&term_get, &db_get, &post_get),
            (&term_list, &db_list, &post_list),
        ] {
            let cmd = format!("exec 3< '{}' && : > '{}'\n", db.display(), marker.display());
            app.terminal_runtimes
                .get(term_id)
                .unwrap()
                .try_send_bytes(bytes::Bytes::from(cmd))
                .unwrap();
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while (!post_get.exists() || !post_list.exists()) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(post_get.exists() && post_list.exists());

        // 4) Both agent.list and agent.get MUST pick up the reopened fd 3 immediately.
        let fresh_list: serde_json::Value =
            serde_json::from_str(&app.handle_api_request(Request {
                id: "agy-reuse-list-2".into(),
                method: Method::AgentList(AgentListParams { local_only: true }),
            }))
            .unwrap();
        let fresh_get: serde_json::Value = serde_json::from_str(&app.handle_api_request(Request {
            id: "agy-reuse-get-2".into(),
            method: Method::AgentGet(AgentTarget {
                target: public_get.clone(),
            }),
        }))
        .unwrap();

        app.shutdown_terminal_runtime(term_get);
        app.shutdown_terminal_runtime(term_list);
        let _ = std::fs::remove_dir_all(&root);

        let fresh_list_agent = fresh_list["result"]["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["pane_id"].as_str() == Some(public_list.as_str()))
            .expect("agy-list pane present after fd reuse");
        assert_eq!(
            fresh_list_agent["agent_session"]["value"].as_str(),
            Some(conv_list),
            "agent.list must pick up fd 3 switched from /dev/null to a pre-existing DB: {fresh_list_agent}"
        );
        assert_eq!(
            fresh_get["result"]["agent"]["agent_session"]["value"].as_str(),
            Some(conv_get),
            "agent.get must pick up fd 3 switched from /dev/null to a pre-existing DB: {fresh_get}"
        );
    }

    #[tokio::test]
    async fn fresh_composer_withholds_attempt_evidence_when_newer_write_intervenes() {
        // Repro for R4 P2 #7: Attempt A completes with `write_seq = seq_a`,
        // then writer B writes to the same runtime (`write_seq = seq_b > seq_a`)
        // leaving B's draft on screen BEFORE A's completion waiter calls
        // `fresh_composer(Some(seq_a))`. A MUST NOT claim B's draft as A's
        // `DraftPresent` or set `watch_a.draft_observed = true`.
        let (runtime, mut pty_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        let input = runtime.direct_input_handle();
        let (event_tx, _event_rx) = crate::events::app_event_channel(8);
        let attribution_queue = crate::app::creation::ByteZeroAttributionQueue::new();

        // Write A via submission so runtime's latest_write_seq == seq_a.
        let ack_a = runtime
            .queue_user_input_submission_guarded(
                Bytes::from_static(b"PROMPT_A"),
                Bytes::from_static(b"\r"),
                Duration::ZERO,
                None,
                None,
            )
            .unwrap()
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        assert!(ack_a.text_written);
        let seq_a = ack_a.write_seq.expect("attempt A write_seq");
        assert_eq!(pty_rx.try_recv().unwrap(), Bytes::from_static(b"PROMPT_A"));
        assert_eq!(pty_rx.try_recv().unwrap(), Bytes::from_static(b"\r"));

        let draft_screen = "\
────────────────────────────────────────
> Writer B's draft text
────────────────────────────────────────
? for shortcuts
"
        .to_string();
        let sample_composer: ComposerFrameSampler = std::sync::Arc::new(move || {
            (
                crate::pane::TerminalComposerFrame {
                    screen: draft_screen.clone(),
                    cursor: Some(crate::pane::TerminalCursorState {
                        x: 23,
                        y: 1,
                        visible: true,
                        shape: 0,
                    }),
                    frame_stable: true,
                },
                10,
            )
        });

        // Control check: when no newer write has intervened (`latest_write_seq == seq_a`),
        // `fresh_composer(Some(seq_a))` attributes the live draft to attempt A.
        let watch_matching = std::sync::Arc::new(crate::terminal::PromptSubmitWatch::default());
        let attr_matching = PromptAttributionState::new(
            "t_fresh_match".into(),
            runtime.epoch(),
            crate::detect::Agent::Antigravity,
            "cmp-attempt-a".into(),
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(5)),
            crate::terminal::TurnOrigin::Mine,
            std::sync::Arc::clone(&watch_matching),
            false,
            std::sync::Arc::clone(&sample_composer),
            input.clone(),
            std::sync::Arc::clone(&attribution_queue),
            event_tx.clone(),
        );
        let matched = attr_matching.fresh_composer(Some(seq_a));
        assert_eq!(matched.attempt_id.as_deref(), Some("cmp-attempt-a"));
        assert_eq!(
            matched.state,
            crate::api::schema::ComposerState::DraftPresent
        );
        assert!(watch_matching
            .draft_observed
            .load(std::sync::atomic::Ordering::SeqCst));

        // Now writer B writes to the SAME runtime, advancing `latest_write_seq > seq_a`.
        input
            .try_send_bytes_with_hook(Bytes::from_static(b"WRITER_B"), None)
            .expect("writer B writes");
        assert_eq!(pty_rx.try_recv().unwrap(), Bytes::from_static(b"WRITER_B"));
        assert!(input.latest_write_seq() > seq_a);

        let watch_superseded = std::sync::Arc::new(crate::terminal::PromptSubmitWatch::default());
        let attr_superseded = PromptAttributionState::new(
            "t_fresh_superseded".into(),
            runtime.epoch(),
            crate::detect::Agent::Antigravity,
            "cmp-attempt-a".into(),
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(5)),
            crate::terminal::TurnOrigin::Mine,
            std::sync::Arc::clone(&watch_superseded),
            false,
            sample_composer,
            input,
            attribution_queue,
            event_tx,
        );
        let withheld = attr_superseded.fresh_composer(Some(seq_a));
        assert_eq!(
            withheld.attempt_id, None,
            "superseded attempt A must NOT tag B's draft with A's attempt_id: {withheld:?}"
        );
        assert_eq!(
            withheld.state,
            crate::api::schema::ComposerState::Unknown,
            "superseded attempt A must withhold DraftPresent for B's frame: {withheld:?}"
        );
        assert!(
            !watch_superseded
                .draft_observed
                .load(std::sync::atomic::Ordering::SeqCst),
            "superseded attempt A must NOT set draft_observed=true from B's frame"
        );
    }

    #[tokio::test]
    async fn focus_event_does_not_erase_prompt_attempt_id_in_fresh_composer() {
        // Repro for R5 P1 #1: Switching panes after Enter is acknowledged writes
        // a DECSET 1004 focus report (`\x1b[O` / `\x1b[I`) to the PTY. Focus
        // reports must NOT advance `latest_write_seq` or erase the prompt's
        // `attempt_id` in `fresh_composer`.
        let (runtime, mut pty_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        runtime.test_process_pty_bytes(b"\x1b[?1004h");
        assert!(runtime.focus_reporting_enabled());

        let input = runtime.direct_input_handle();
        let (event_tx, _event_rx) = crate::events::app_event_channel(8);
        let attribution_queue = crate::app::creation::ByteZeroAttributionQueue::new();

        let ack = runtime
            .queue_user_input_submission_guarded(
                Bytes::from_static(b"PROMPT_A"),
                Bytes::from_static(b"\r"),
                Duration::ZERO,
                None,
                None,
            )
            .unwrap()
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        assert!(ack.text_written);
        let seq_a = ack.write_seq.expect("attempt A write_seq");
        assert_eq!(pty_rx.try_recv().unwrap(), Bytes::from_static(b"PROMPT_A"));
        assert_eq!(pty_rx.try_recv().unwrap(), Bytes::from_static(b"\r"));

        // Focus-out and focus-in reports arrive before fresh_composer samples.
        assert!(runtime.try_send_focus_event(crate::ghostty::FocusEvent::Lost));
        assert!(runtime.try_send_focus_event(crate::ghostty::FocusEvent::Gained));
        assert_eq!(pty_rx.recv().await.unwrap(), Bytes::from_static(b"\x1b[O"));
        assert_eq!(pty_rx.recv().await.unwrap(), Bytes::from_static(b"\x1b[I"));
        assert_eq!(
            input.latest_write_seq(),
            seq_a,
            "focus events must NOT advance latest_write_seq past prompt seq_a"
        );

        let draft_screen = "\
────────────────────────────────────────
> Prompt A draft text
────────────────────────────────────────
? for shortcuts
"
        .to_string();
        let sample_composer: ComposerFrameSampler = std::sync::Arc::new(move || {
            (
                crate::pane::TerminalComposerFrame {
                    screen: draft_screen.clone(),
                    cursor: Some(crate::pane::TerminalCursorState {
                        x: 21,
                        y: 1,
                        visible: true,
                        shape: 0,
                    }),
                    frame_stable: true,
                },
                10,
            )
        });
        let watch = std::sync::Arc::new(crate::terminal::PromptSubmitWatch::default());
        let attr = PromptAttributionState::new(
            "t_focus_keeps_attempt".into(),
            runtime.epoch(),
            crate::detect::Agent::Antigravity,
            "cmp-attempt-focus".into(),
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(5)),
            crate::terminal::TurnOrigin::Mine,
            std::sync::Arc::clone(&watch),
            false,
            sample_composer,
            input,
            attribution_queue,
            event_tx,
        );
        let info = attr.fresh_composer(Some(seq_a));
        assert_eq!(
            info.attempt_id.as_deref(),
            Some("cmp-attempt-focus"),
            "focus reports must NOT erase the acknowledged attempt_id: {info:?}"
        );
        assert_eq!(info.state, crate::api::schema::ComposerState::DraftPresent);
    }

    #[test]
    fn agy_survey_deadline_preserves_internal_cap_classification_on_late_wake() {
        // Repro for R4 P2 #9: When the internal survey cap (`dismiss_deadline`)
        // is earlier than the caller's deadline (`submit_deadline`), a late OS
        // wake after BOTH instants have passed MUST still classify the failure
        // as `agent_prompt_failed` (InternalCap), NOT `timeout` (Caller).
        let now = std::time::Instant::now();
        let internal_cap = now + Duration::from_millis(5);
        let caller_deadline = now + Duration::from_millis(15);
        let (selected_deadline, kind) =
            select_agy_survey_deadline(Some(caller_deadline), internal_cap);
        assert_eq!(selected_deadline, internal_cap);
        assert_eq!(kind, SurveyDeadlineKind::InternalCap);

        // Simulate a late OS wake past BOTH `internal_cap` and `caller_deadline`.
        std::thread::sleep(Duration::from_millis(20));
        assert!(std::time::Instant::now() >= caller_deadline);
        match agy_survey_timeout_error(kind, "internal survey cap reached") {
            PromptWaitResult::Error { code, message } => {
                assert_eq!(
                    code, "agent_prompt_failed",
                    "late wake after InternalCap must NOT misclassify as caller timeout"
                );
                assert_eq!(message, "internal survey cap reached");
            }
            PromptWaitResult::Completion { .. } => panic!("expected error result"),
        }

        // Conversely, when `submit_deadline <= dismiss_deadline`, it classifies as `timeout`.
        let tight_caller = now + Duration::from_millis(2);
        let (selected_caller, caller_kind) =
            select_agy_survey_deadline(Some(tight_caller), internal_cap);
        assert_eq!(selected_caller, tight_caller);
        assert_eq!(caller_kind, SurveyDeadlineKind::Caller);
        match agy_survey_timeout_error(caller_kind, "internal survey cap reached") {
            PromptWaitResult::Error { code, .. } => assert_eq!(code, "timeout"),
            PromptWaitResult::Completion { .. } => panic!("expected error result"),
        }
    }

    #[test]
    fn expected_occupant_never_redirects_prompt_to_different_terminal() {
        let mut app = app_with_agent();
        app.state
            .workspaces
            .push(crate::workspace::Workspace::test_new("other-ws"));
        app.state.ensure_test_terminals();
        let pane_a = app.state.workspaces[0].tabs[0].root_pane;
        let pane_b = app.state.workspaces[1].tabs[0].root_pane;
        let pane_a_pub = app.public_pane_id(0, pane_a).unwrap();
        let t_a = app.state.workspaces[0].terminal_id(pane_a).unwrap().clone();
        let t_b = app.state.workspaces[1].terminal_id(pane_b).unwrap().clone();
        assert_ne!(t_a, t_b);

        for (tid, name, sess) in [(&t_a, "granted", "sess-a"), (&t_b, "secret", "sess-b")] {
            let term = app.state.terminals.get_mut(tid).unwrap();
            term.agent_name = Some(name.into());
            term.set_detected_state(
                Some(crate::detect::Agent::Claude),
                crate::detect::AgentState::Idle,
            );
            term.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: "herdr".into(),
                agent: "claude".into(),
                session_ref: crate::agent_resume::AgentSessionRef::id(sess).unwrap(),
            });
        }

        // Caller targets `pane_a` (`t_a`), but passes `expected_occupant`
        // pointing at `t_b` (a DIFFERENT live running agent terminal).
        // `validate_agent_prompt` MUST resolve strictly from `params.target`
        // (`t_a`) and reject the mismatched pin — NEVER redirect to `t_b`!
        let params = crate::api::schema::AgentPromptParams {
            target: pane_a_pub,
            text: "attempt redirect".into(),
            wait: None,
            input_source: None,
            guest_prompt: None,
            expected_occupant: Some(crate::api::schema::OccupantIdentity {
                terminal_id: t_b.to_string(),
                agent: Some("claude".into()),
                session: Some(crate::api::schema::AgentSessionInfo {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    kind: crate::agent_resume::AgentSessionRefKind::Id,
                    value: "sess-b".into(),
                }),
                agent_incarnation: None,
            }),
        };
        let err_json = match app.validate_agent_prompt("redirect-1".into(), &params) {
            Ok(_) => panic!("mismatched expected_occupant must be rejected"),
            Err(err) => err,
        };
        let parsed: serde_json::Value = serde_json::from_str(&err_json).unwrap();
        assert_eq!(parsed["error"]["code"], "agent_not_found", "{parsed}");
        assert!(
            parsed["error"]["message"]
                .as_str()
                .unwrap()
                .contains("different terminal"),
            "must reject terminal mismatch against resolved target, got: {parsed}"
        );
    }

    /// [9] P1 (Round 6): Deferred prompt folder guard MUST check the pinned
    /// terminal's CURRENT live name and eligibility (not the name captured at
    /// request start):
    /// (a) Renaming the agent while waiting for Antigravity's composer moves
    ///     the folder entry to the new name and MUST remain allowed!
    /// (b) Clearing the agent's name without replacing the process leaves the
    ///     old folder entry in place and MUST be denied with `guest_forbidden`!
    #[cfg(unix)]
    #[tokio::test]
    async fn deferred_folder_prompt_guard_tracks_live_rename_and_denies_name_clear() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let groups_root = std::env::temp_dir().join(format!(
            "herdr-deferred-folder-guard-{}-{nanos}",
            std::process::id()
        ));
        let mut app = app_with_agent();
        app.agent_groups =
            crate::persist::agent_groups::AgentGroupsStore::open(groups_root.clone());
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();

        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                100, 24, 0, b"", 16,
            );
        let survey_screen = "\
How's the CLI experience so far?\r\n\
Help us improve:\r\n\
[1] Good  [2] Fine  [3] Bad  [0] Skip\r\n";
        let composer_screen = "\x1b[2J\x1b[H\
────────────────────────────────────────────────────\r\n\
>\r\n\
────────────────────────────────────────────────────\r\n\
? for shortcuts\r\n";
        runtime.test_process_pty_bytes(survey_screen.as_bytes());
        app.state.insert_test_runtime(pane_id, runtime);

        {
            let term = app.state.terminals.get_mut(&terminal_id).unwrap();
            term.set_agent_name("alpha".into());
            term.set_detected_state(Some(Agent::Antigravity), AgentState::Idle);
        }
        app.agent_groups
            .set(
                0,
                vec![crate::api::schema::AgentGroupFolder {
                    id: "f1".into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: vec!["alpha".into()],
                }],
                Vec::new(),
                |_| true,
            )
            .unwrap();
        let inc = app
            .agent_groups
            .try_get_snapshot()
            .unwrap()
            .incarnation("f1")
            .unwrap()
            .to_string();

        // (a) Start deferred Antigravity prompt while survey is active, then
        //     rename `alpha` -> `beta` (moving the folder member) BEFORE the
        //     survey clears -> MUST succeed!
        let (resp_tx, resp_rx) = std::sync::mpsc::channel();
        let req_a = crate::api::schema::Request {
            id: "def-rename".into(),
            method: crate::api::schema::Method::AgentPrompt(
                crate::api::schema::AgentPromptParams {
                    target: public_pane_id.clone(),
                    text: "after rename".into(),
                    wait: None,
                    input_source: None,
                    guest_prompt: None,
                    expected_occupant: None,
                },
            ),
        };
        assert!(app.handle_deferred_agent_api_request_with_folder_scope(
            req_a,
            resp_tx,
            Some(ActiveGuestFolderScope {
                folder_id: "f1".into(),
                folder_incarnation: inc.clone(),
            }),
        ));
        // Wait for the survey dismiss key `0` to be written, then rename + clear survey.
        let dismiss_key = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("dismiss key timeout")
            .expect("pty open");
        assert_eq!(dismiss_key, Bytes::from_static(b"0"));
        {
            let term = app.state.terminals.get_mut(&terminal_id).unwrap();
            term.begin_agent_rename_sync(Some("alpha"));
            term.set_agent_name("beta".into());
        }
        app.agent_groups
            .follow_rename(terminal_id.as_str(), Some("alpha"), Some("beta"), |_| true)
            .unwrap();
        app.state
            .terminals
            .get(&terminal_id)
            .unwrap()
            .finish_agent_rename_sync();
        app.runtime_for_terminal_id(&terminal_id)
            .unwrap()
            .test_process_pty_bytes(composer_screen.as_bytes());
        let resp_a: serde_json::Value = serde_json::from_str(
            &resp_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("rename prompt response"),
        )
        .unwrap();
        assert_eq!(
            resp_a["result"]["type"], "agent_prompted",
            "renamed folder member must remain authorized for deferred prompt: {resp_a}"
        );
        while rx.try_recv().is_ok() {}

        // (b) Re-show survey, start second deferred prompt, then CLEAR the
        //     terminal's name (leaving `beta` in folder `f1`!) BEFORE composer
        //     clears -> MUST be denied with `guest_forbidden` and write NO text!
        app.runtime_for_terminal_id(&terminal_id)
            .unwrap()
            .test_process_pty_bytes(format!("\x1b[2J\x1b[H{survey_screen}").as_bytes());
        // Reset survey dismiss cooldown so dismiss runs cleanly.
        app.state
            .terminals
            .get(&terminal_id)
            .unwrap()
            .agy_survey_dismiss
            .lock()
            .unwrap()
            .last_delivered_at = None;
        let (resp_tx2, resp_rx2) = std::sync::mpsc::channel();
        let req_b = crate::api::schema::Request {
            id: "def-clear".into(),
            method: crate::api::schema::Method::AgentPrompt(
                crate::api::schema::AgentPromptParams {
                    target: public_pane_id,
                    text: "must be denied".into(),
                    wait: None,
                    input_source: None,
                    guest_prompt: None,
                    expected_occupant: None,
                },
            ),
        };
        assert!(app.handle_deferred_agent_api_request_with_folder_scope(
            req_b,
            resp_tx2,
            Some(ActiveGuestFolderScope {
                folder_id: "f1".into(),
                folder_incarnation: inc,
            }),
        ));
        let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await;
        // Clear terminal's name without removing "beta" from folder `f1`!
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .clear_agent_name();
        app.runtime_for_terminal_id(&terminal_id)
            .unwrap()
            .test_process_pty_bytes(composer_screen.as_bytes());
        let resp_b: serde_json::Value = serde_json::from_str(
            &resp_rx2
                .recv_timeout(Duration::from_secs(3))
                .expect("clear-name prompt response"),
        )
        .unwrap();
        assert_eq!(
            resp_b["error"]["code"], "guest_forbidden",
            "clearing terminal name while waiting must deny deferred prompt: {resp_b}"
        );
        while let Ok(bytes) = rx.try_recv() {
            assert_eq!(
                bytes,
                Bytes::from_static(b"0"),
                "prompt text must NOT be written after terminal name was cleared: {bytes:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&groups_root);
    }

    /// [10] P1 (Round 6): When folder membership is removed AFTER prompt text
    /// has been written to the PTY but BEFORE the delayed Enter submit key
    /// fires, the submit-key boundary MUST withhold Enter and return
    /// `agent_prompt_unsubmitted`.
    #[cfg(unix)]
    #[tokio::test]
    async fn delayed_enter_withheld_when_agent_removed_from_folder_after_text_write() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let groups_root = std::env::temp_dir().join(format!(
            "herdr-delayed-enter-folder-revoke-{}-{nanos}",
            std::process::id()
        ));
        let mut app = app_with_agent();
        app.agent_groups =
            crate::persist::agent_groups::AgentGroupsStore::open(groups_root.clone());
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();

        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80, 24, 0, b"", 8,
            );
        app.state.insert_test_runtime(pane_id, runtime);
        {
            let term = app.state.terminals.get_mut(&terminal_id).unwrap();
            term.set_agent_name("alpha".into());
            term.set_detected_state(Some(Agent::OpenCode), AgentState::Idle);
        }
        app.agent_groups
            .set(
                0,
                vec![crate::api::schema::AgentGroupFolder {
                    id: "f1".into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: vec!["alpha".into()],
                }],
                Vec::new(),
                |_| true,
            )
            .unwrap();
        let inc = app
            .agent_groups
            .try_get_snapshot()
            .unwrap()
            .incarnation("f1")
            .unwrap()
            .to_string();

        let (resp_tx, resp_rx) = std::sync::mpsc::channel();
        let req = crate::api::schema::Request {
            id: "enter-revoke-1".into(),
            method: crate::api::schema::Method::AgentPrompt(
                crate::api::schema::AgentPromptParams {
                    target: public_pane_id,
                    text: "hello before removal".into(),
                    wait: None,
                    input_source: None,
                    guest_prompt: None,
                    expected_occupant: None,
                },
            ),
        };
        assert!(app.handle_deferred_agent_api_request_with_folder_scope(
            req,
            resp_tx,
            Some(ActiveGuestFolderScope {
                folder_id: "f1".into(),
                folder_incarnation: inc,
            }),
        ));

        // Prompt text reaches the PTY immediately; BEFORE the 300ms submit
        // delay elapses, owner removes `alpha` from folder `f1`!
        let written_text = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("prompt text should be written before submit delay")
            .expect("pty open");
        assert!(
            String::from_utf8_lossy(&written_text).contains("hello before removal"),
            "expected prompt text chunk, got {written_text:?}"
        );
        app.agent_groups
            .set(
                1,
                vec![crate::api::schema::AgentGroupFolder {
                    id: "f1".into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: Vec::new(),
                }],
                Vec::new(),
                |_| true,
            )
            .unwrap();

        let resp: serde_json::Value = serde_json::from_str(
            &resp_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("prompt completion response"),
        )
        .unwrap();
        assert_eq!(
            resp["error"]["code"], "agent_prompt_unsubmitted",
            "withholding delayed Enter after folder removal must report agent_prompt_unsubmitted: {resp}"
        );
        // Confirm NO Enter key (`\r`) ever reached the PTY!
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            rx.try_recv().is_err(),
            "Enter MUST NOT be written after agent was removed from folder during submit delay"
        );
        let _ = std::fs::remove_dir_all(&groups_root);
    }

    /// A deferred folder decision whose index read races a change to the
    /// terminal's name (cleared, or renamed without moving the folder entry)
    /// must be discarded rather than pair the stale name with the fresh index.
    #[cfg(unix)]
    #[test]
    fn deferred_folder_decision_discards_index_read_racing_a_name_change() {
        let live = std::sync::Mutex::new(crate::terminal::state::LiveTerminalFolderState {
            agent_name: Some("alpha".into()),
            ..Default::default()
        });
        assert!(
            !live_terminal_listed_in_folder(&live, |name, _| {
                live.lock().unwrap().agent_name = None;
                name == "alpha"
            }),
            "a name cleared during the index read must deny"
        );
        live.lock().unwrap().agent_name = Some("alpha".into());
        assert!(
            !live_terminal_listed_in_folder(&live, |name, _| {
                live.lock().unwrap().agent_name = Some("beta".into());
                name == "alpha"
            }),
            "a name changed during the index read must deny"
        );
        assert!(
            live_terminal_listed_in_folder(&live, |name, _| name == "beta"),
            "a stable listed name is allowed"
        );
    }

    /// A settled session transfer record (kept only to report `Completed`,
    /// `RolledBack` or `Failed`) must not keep a folder member hidden, in the
    /// app-loop checks or in the mirrored state the deferred guard reads;
    /// a live transfer still does.
    #[cfg(unix)]
    #[test]
    fn settled_session_transfer_keeps_folder_member_eligible() {
        use crate::api::schema::AgentSessionTransferPhase as Phase;
        let mut app = app_with_agent();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_agent_name("alpha".into());
        let folder = crate::api::schema::AgentGroupFolder {
            id: "f1".into(),
            name: "Reviews".into(),
            order: 0,
            members: vec!["alpha".into()],
        };
        let source_session = crate::agent_resume::PersistedAgentSession {
            source: "herdr:claude".into(),
            agent: "claude".into(),
            session_ref: crate::agent_resume::AgentSessionRef::id("source-session").unwrap(),
        };
        for (phase, awaiting_report, eligible) in [
            (Phase::Completed, false, true),
            (Phase::RolledBack, false, true),
            (Phase::Failed, false, true),
            (Phase::Completed, true, false),
            (Phase::AwaitingTarget, false, false),
            (Phase::RollingBack, false, false),
        ] {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.session_transfer = Some(crate::session_transfer::RuntimeSessionTransfer {
                id: "transfer-1".into(),
                source_kind: crate::session_transfer::HarnessKind::Claude,
                source_session: source_session.clone(),
                source_account: None,
                source_config_home: std::path::PathBuf::from("/tmp/claude-source"),
                source_sessions_root: std::path::PathBuf::from("/tmp/claude-source"),
                source_cursor: None,
                source_process_pid: None,
                target_kind: crate::session_transfer::HarnessKind::Codex,
                target_account: None,
                target_config_home: std::path::PathBuf::from("/tmp/codex-target"),
                target_sessions_root: std::path::PathBuf::from("/tmp/codex-target"),
                phase,
                message_count: 0,
                omissions: Default::default(),
                error: None,
                source_path: None,
                source_fingerprint: None,
                target_session_ref: None,
                target_cursor: None,
                target_transcript_path: None,
                target_fingerprint: None,
                target_deadline: None,
                target_process: None,
                source_rollback_process: None,
                verification_in_flight: None,
                verification_observation_deadline: None,
                awaiting_deferred_target_report: awaiting_report,
                target_report_accepted: false,
            });
            terminal.sync_live_folder_state();
            let mirrored_active = terminal.live_folder_state().lock().unwrap().transfer_active;
            let label = format!("{phase:?} (awaiting report: {awaiting_report})");
            assert_eq!(
                !mirrored_active, eligible,
                "deferred guard mirror for {label}"
            );
            assert_eq!(
                app.terminal_matches_folder(0, pane_id, &folder),
                eligible,
                "folder pre-filter for {label}"
            );
            let agent = app.agent_info(0, pane_id).unwrap();
            assert_eq!(
                app.is_folder_agent_eligible(&folder, &agent),
                eligible,
                "folder eligibility for {label}"
            );
            let occupants = app.folder_member_occupants_map(std::slice::from_ref(&folder));
            assert_eq!(
                !occupants["f1"].is_empty(),
                eligible,
                "folder occupants for {label}"
            );
        }
    }
}
