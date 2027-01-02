//! Guest principal gate: an explicit allowlist bound to one agent grant (or
//! shared folder). Everything else answers `guest_forbidden`. Prompts are
//! labeled, and a guest answers the agent's questions as the owner can:
//! `agent.answer` for an ask, `agent.answer_form` for an omp form ask,
//! `agent.dismiss_ask` to cancel either, and menu keys (arrows, Enter, Tab,
//! Escape, Space, 1-9, y, n) through `pane.send_keys` only while the agent
//! awaits menu input; a choosing key ends its batch, and no more keys are
//! taken until a new menu is seen. The terminal takes no other input: no text,
//! no other keys, nothing while the agent is not awaiting a menu, so a guest
//! can never type into a shell. A guest may watch the terminal, read its
//! scrollback and, while watching, resize it for everyone viewing. Guests see
//! the granted agent's full transcript (including notes, step details,
//! subagent/review conversations, CI checks, recap, and plan blockers; keeping
//! only owner-relative `mine` origin marks private) and may browse/read files
//! strictly inside the granted agent's canonical working directory via
//! `fs.list_dir` and `fs.read_file` (read-only). Streams close with
//! `guest_paused` when the agent leaves the foreground or `guest_revoked` on
//! revoke. With `share_gram` the guest also reads the agent's Grams (see
//! `crate::guest::gram`), and any guest may register a phone for the agent's
//! push notifications (see `crate::guest::push`).

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{
    answer_agent_form_scoped, answer_agent_scoped, api_response_outcome, dismiss_agent_ask_scoped,
    dispatch_scoped_to_app_with_timeout, dispatch_to_app_with_timeout, error_response_json,
    finish_wait_response, handle_request, pane_output_stream, prompt_agent_scoped,
    write_text_line_allow_disconnect, ActiveGuestFolderScope, ApiRequestSender,
    ConnectionPrincipal, EventHub,
};
use crate::api::schema::{
    AgentFilesParams, AgentGroupFolder, AgentInfo, AgentTranscriptImageParams,
    AgentTranscriptParams, EmptyParams, ErrorResponse, FsListDirParams, FsReadFileParams,
    FsReadRangeParams, FsStatFileParams, GramGetFileChunkParams, GramGetFileParams, GramPostParams,
    GramRelayBoundPostParams, GramRelayCall, GramRelayParams, GramRelayPostParams,
    GramUploadChunkParams, GramUploadDiscardParams, GuestAgentProbeParams, GuestAuditEvent,
    GuestAuditFile, GuestFolderTarget, GuestGrantInfo, Method, PaneHistoryParams,
    PanePtyLeaseReleaseParams, PaneReadParams, PaneSetPtySizeParams, PromptLogListParams,
    ReadIntent, ReadSource, Request, ResponseResult, SuccessResponse, TranscriptEntry,
};
use crate::api::transport::ApiStream;
use crate::guest::mcp::{McpGrantSnapshot, McpPrincipal};
use crate::guest::mirror::RelaySendCutoffLookup;
use crate::guest::GuestPrincipal;
use crate::persist::agent_groups::AgentGroupsSnapshot;
use crate::persist::gram::GramItem;

use super::remote_gate::{
    audit_due, clamp_resize, load_agent_groups_snapshot, load_folder_agents, menu_batch,
    next_request, probe_target, probe_target_in_folder, send_menu_keys, Probe, PROBE_TIMEOUT,
    WATCH_INTERVAL,
};

/// Prompt text cap, before the label is prefixed.
const PROMPT_MAX_BYTES: usize = 32 * 1024;
/// How long a guest connection waits for its next request after answering
/// one. The relay caps a guest's connects per minute, so the app keeps one
/// connection for its polling and calls instead of reconnecting per request.
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Most scrollback lines one guest `agent.read` returns.
const READ_MAX_LINES: u32 = 1000;

/// The viewer a guest's width lease and stream are tied to, whatever viewer
/// id the guest sent, so its stream closing drops its lease.
fn guest_viewer_id(guest_id: &str) -> String {
    format!("guest:{guest_id}")
}

/// Monotonic server-owned token tying each guest resize request to the exact
/// width lease it installed so stale cleanup never releases a newer lease.
static NEXT_GUEST_RESIZE_LEASE_TOKEN: AtomicU64 = AtomicU64::new(1);

/// Drop all of a guest's width leases now, for a resize that landed after a
/// full guest revoke: its streams close on their own, but only at their next
/// watch.
fn release_lease(api_tx: &ApiRequestSender, guest_id: &str) {
    dispatch_to_app_with_timeout(
        Request {
            id: "guest:release".into(),
            method: Method::PanePtyLeaseRelease(PanePtyLeaseReleaseParams {
                viewer_id: guest_viewer_id(guest_id),
                terminal_id: None,
                lease_token: None,
            }),
        },
        api_tx,
        Some(PROBE_TIMEOUT),
    );
}

/// Drop a guest's width lease on ONE specific terminal ONLY if it matches the
/// exact `lease_token` installed by this request (so active streams on OTHER
/// shared members keep theirs, and a newer resize on the SAME terminal is
/// never cleared by stale cleanup from an earlier request).
fn release_terminal_lease(
    api_tx: &ApiRequestSender,
    guest_id: &str,
    terminal_id: &str,
    lease_token: Option<u64>,
) {
    dispatch_to_app_with_timeout(
        Request {
            id: "guest:release_terminal".into(),
            method: Method::PanePtyLeaseRelease(PanePtyLeaseReleaseParams {
                viewer_id: guest_viewer_id(guest_id),
                terminal_id: Some(terminal_id.to_string()),
                lease_token,
            }),
        },
        api_tx,
        Some(PROBE_TIMEOUT),
    );
}

/// Atomically verify a folder guest's live `scope` in the app loop before a
/// non-app-loop operation (relayed upload, mirrored file/thumbnail/chunk reply).
/// Returns `Ok(())` when authorized or `Err(error_json)` when rejected.
fn verify_folder_scope(
    id: &str,
    scope: &ActiveGuestFolderScope,
    api_tx: &ApiRequestSender,
) -> Result<(), String> {
    let response = dispatch_scoped_to_app_with_timeout(
        Request {
            id: id.to_string(),
            method: Method::GuestFolderScopeCheck(EmptyParams::default()),
        },
        Some(scope),
        api_tx,
        Some(PROBE_TIMEOUT),
    );
    if api_response_outcome(&response) == "ok" {
        Ok(())
    } else {
        Err(response)
    }
}

/// Atomically verify a folder guest's live `Terminal` scope in the app loop
/// right before forwarding a relayed `gram.post`, returning the live agent
/// (with its current post-rename name) or `Err(error_json)` when rejected.
fn verify_folder_terminal_for_relay_post(
    id: &str,
    scope: &ActiveGuestFolderScope,
    terminal_id: &str,
    api_tx: &ApiRequestSender,
) -> Result<AgentInfo, String> {
    let response = dispatch_scoped_to_app_with_timeout(
        Request {
            id: id.to_string(),
            method: Method::GuestAgentProbe(GuestAgentProbeParams {
                terminal_id: Some(terminal_id.to_string()),
                target: None,
                folder_id: None,
                folder_incarnation: None,
            }),
        },
        Some(scope),
        api_tx,
        Some(PROBE_TIMEOUT),
    );
    match serde_json::from_str::<SuccessResponse>(&response) {
        Ok(SuccessResponse {
            result:
                ResponseResult::GuestAgentProbed {
                    agent: Some(agent),
                    running: true,
                    folder_denied: false,
                    ..
                },
            ..
        }) if agent
            .name
            .as_deref()
            .is_some_and(|name| !name.trim().is_empty()) =>
        {
            Ok(agent)
        }
        Ok(_) => Err(guest_error(id, "guest_paused")),
        Err(_) => Err(response),
    }
}

/// Build an atomic app-loop folder authorization scope for a folder guest.
/// Returns `None` for single-agent grants.
fn folder_scope(
    guest: &GuestPrincipal,
    target: GuestFolderTarget,
) -> Option<ActiveGuestFolderScope> {
    let folder_id = guest.grant.folder_id()?;
    let folder_incarnation = guest
        .folder_incarnation
        .as_deref()
        .filter(|inc| !inc.is_empty())?;
    Some(ActiveGuestFolderScope {
        folder_id: folder_id.to_string(),
        folder_incarnation: folder_incarnation.to_string(),
        target,
    })
}

/// Observe whether an app-loop `GuestFolderScoped` rejection returned
/// `guest_paused` or `guest_forbidden`, preserving session-termination and
/// audit semantics identically to pre-dispatch gate checks.
fn note_scoped_gate_rejection(
    response: &str,
    guest: &GuestPrincipal,
    method: &str,
    ends: &Cell<bool>,
) {
    if let Ok(error) = serde_json::from_str::<ErrorResponse>(response) {
        match error.error.code.as_str() {
            "guest_revoked" => {
                ends.set(true);
            }
            "guest_paused" => {
                ends.set(true);
                guest.audit(GuestAuditEvent::Paused, Some(method), None, None);
            }
            "guest_forbidden" => {
                guest.audit(GuestAuditEvent::Denied, Some(method), None, None);
            }
            _ => {}
        }
    }
}

/// Run one scoped MCP API connection. The stream closes when this returns.
pub(crate) fn serve_mcp_stream(principal: McpPrincipal, stream: std::os::unix::net::UnixStream) {
    let Some(context) = super::remote_gate::context() else {
        tracing::warn!("mcp connection before the API server started; closing");
        return;
    };
    if let Err(err) = serve_mcp_with(
        &context.api_tx,
        &context.event_hub,
        &context.running,
        principal,
        stream,
    ) {
        tracing::debug!(err = %err, "mcp connection ended with an error");
    }
}

fn serve_mcp_with(
    api_tx: &ApiRequestSender,
    event_hub: &EventHub,
    running: &Arc<AtomicBool>,
    principal: McpPrincipal,
    stream: std::os::unix::net::UnixStream,
) -> std::io::Result<()> {
    let stream = ApiStream::Local(crate::ipc::LocalStream::from(
        interprocess::os::unix::uds_local_socket::Stream::from(stream),
    ));
    super::handle_principal_connection(
        stream,
        api_tx,
        event_hub,
        running,
        None,
        None,
        ConnectionPrincipal::Mcp(principal),
        &HashMap::new(),
        None,
    )
}

/// Run one guest API connection. The stream closes when this returns.
pub(crate) fn serve_guest_stream(
    principal: GuestPrincipal,
    stream: std::os::unix::net::UnixStream,
) {
    let Some(context) = super::remote_gate::context() else {
        tracing::warn!("guest connection before the API server started; closing");
        return;
    };
    if let Err(err) = serve_guest_with(
        &context.api_tx,
        &context.event_hub,
        &context.running,
        principal,
        stream,
    ) {
        tracing::debug!(err = %err, "guest connection ended with an error");
    }
}

fn serve_guest_with(
    api_tx: &ApiRequestSender,
    event_hub: &EventHub,
    running: &Arc<AtomicBool>,
    principal: GuestPrincipal,
    stream: std::os::unix::net::UnixStream,
) -> std::io::Result<()> {
    let stream = ApiStream::Local(crate::ipc::LocalStream::from(
        interprocess::os::unix::uds_local_socket::Stream::from(stream),
    ));
    // Guests never drive outbound federation routing.
    super::handle_principal_connection(
        stream,
        api_tx,
        event_hub,
        running,
        None,
        None,
        ConnectionPrincipal::Guest(principal),
        &HashMap::new(),
        // Guests cannot register SSH agents for the server.
        None,
    )
}

/// The grant is the agent with this name and kind in this terminal, local,
/// not archived and not being transferred. The harness session may change:
/// a restarted agent keeps its guest.
fn grant_matches(grant: &GuestGrantInfo, agent: &AgentInfo) -> bool {
    agent.agent.as_deref().is_some_and(|kind| {
        crate::guest::grant_names(grant, &agent.terminal_id, agent.name.as_deref(), kind)
    }) && agent.machine_id.is_none()
        && agent.archived.is_none()
        && agent.session_transfer.is_none()
}

enum GrantState {
    /// The granted agent is running.
    Live(Box<AgentInfo>),
    /// The granted terminal exists but does not run the granted agent now.
    Paused {
        pane_id: String,
        avatar: Option<crate::api::schema::AgentAvatar>,
    },
    /// The granted terminal is gone.
    Gone,
}

impl GrantState {
    fn is_live(&self) -> bool {
        matches!(self, Self::Live(_))
    }

    /// The pane the granted terminal is shown in, while it exists.
    fn pane_id(&self) -> Option<&str> {
        match self {
            Self::Live(agent) => Some(&agent.pane_id),
            Self::Paused { pane_id, .. } => Some(pane_id),
            Self::Gone => None,
        }
    }
}

fn grant_state(guest: &GuestPrincipal, api_tx: &ApiRequestSender) -> GrantState {
    let Ok(probe) = probe_target(api_tx, Some(&guest.grant.terminal_id), None) else {
        return GrantState::Gone;
    };
    match probe.agent {
        Some(agent)
            if probe.running
                && (grant_matches(&guest.grant, &agent)
                    || renamed_since_admitted(guest, &agent)) =>
        {
            if let Some(session) = &agent.agent_session {
                note_resumed_session(guest, session);
            }
            GrantState::Live(Box::new(agent))
        }
        _ => GrantState::Paused {
            pane_id: probe.pane_id,
            avatar: probe.avatar,
        },
    }
}

/// The owner renamed the granted agent after this connection was admitted:
/// the stored grant followed it (see [`crate::guest::follow_rename`]). Read
/// only when the admitted grant no longer matches, so a long stream keeps
/// running across the rename.
fn renamed_since_admitted(guest: &GuestPrincipal, agent: &AgentInfo) -> bool {
    crate::guest::store::active_grant(&guest.dir, &guest.guest_id).is_some_and(|grant| {
        grant.agent_name != guest.grant.agent_name && grant_matches(&grant, agent)
    })
}

/// Follow the granted agent onto a new harness session, auditing `resumed`
/// once when the stored grant changes.
fn note_resumed_session(guest: &GuestPrincipal, session: &crate::api::schema::AgentSessionInfo) {
    if guest.grant.agent_session.as_ref() == Some(session) {
        return;
    }
    match crate::guest::store::update_grant_session(&guest.dir, &guest.guest_id, session) {
        Ok(true) => guest.audit(GuestAuditEvent::Resumed, None, None, None),
        Ok(false) => {}
        Err(err) => tracing::warn!(err = %err, "guest grant session update failed"),
    }
}

/// Outcome of resolving a requested target against either a single-agent grant
/// or a dynamic folder grant.
enum TargetState {
    /// Allowed and running in its pane.
    Live(Box<AgentInfo>),
    /// Allowed (in the folder or is the granted terminal) but not currently
    /// running foreground.
    Paused {
        terminal_id: String,
        pane_id: String,
        agent_name: Option<String>,
        agent_kind: Option<String>,
        avatar: Option<crate::api::schema::AgentAvatar>,
    },
    /// The target is outside the grant (or the folder was deleted) -> `guest_forbidden`.
    Forbidden,
    /// Single-agent grant's terminal is gone -> `guest_paused`.
    Gone,
}

impl TargetState {
    fn view(&self) -> Option<serde_json::Value> {
        match self {
            Self::Live(agent) => Some(guest_view(agent, true)),
            Self::Paused {
                terminal_id,
                pane_id,
                agent_name,
                agent_kind,
                avatar,
            } => Some(paused_agent_fields_view(
                terminal_id,
                pane_id,
                agent_name.as_deref(),
                agent_kind.as_deref(),
                avatar.as_ref(),
            )),
            Self::Forbidden | Self::Gone => None,
        }
    }

    fn terminal_id(&self) -> Option<&str> {
        match self {
            Self::Live(agent) => Some(&agent.terminal_id),
            Self::Paused { terminal_id, .. } => Some(terminal_id),
            Self::Forbidden | Self::Gone => None,
        }
    }
}

/// Resolve `target` (agent name, pane id, or terminal id) strictly against
/// `guest`'s live grant. For folder grants, verifies `(folder_id,
/// folder_incarnation)` and resolves `target` atomically in ONE app-loop turn,
/// failing closed if the folder is missing/recreated, the target is not a local
/// non-archived named agent, or its current name is not in `folder.members`.
fn resolve_target(guest: &GuestPrincipal, target: &str, api_tx: &ApiRequestSender) -> TargetState {
    if let Some(folder_id) = guest.grant.folder_id() {
        if target.is_empty() || target.contains('/') {
            return TargetState::Forbidden;
        }
        let Some(incarnation) = guest
            .folder_incarnation
            .as_deref()
            .filter(|inc| !inc.is_empty())
        else {
            return TargetState::Forbidden;
        };
        let Ok(probe) = probe_target_in_folder(
            api_tx,
            None,
            Some(target),
            Some(folder_id),
            Some(incarnation),
        ) else {
            return TargetState::Forbidden;
        };
        if probe.folder_denied {
            return TargetState::Forbidden;
        }
        let Some(agent) = probe.agent else {
            return TargetState::Forbidden;
        };
        if probe.running {
            TargetState::Live(Box::new(agent))
        } else {
            TargetState::Paused {
                terminal_id: agent.terminal_id,
                pane_id: probe.pane_id,
                agent_name: agent.name,
                agent_kind: agent.agent,
                avatar: probe.avatar,
            }
        }
    } else {
        let state = grant_state(guest, api_tx);
        if !names_grant(target, guest, state.pane_id()) {
            return TargetState::Forbidden;
        }
        match state {
            GrantState::Live(agent) => TargetState::Live(agent),
            GrantState::Paused { pane_id, avatar } => TargetState::Paused {
                terminal_id: guest.grant.terminal_id.clone(),
                pane_id,
                agent_name: guest.grant.agent_name.clone(),
                agent_kind: Some(guest.grant.kind().to_string()),
                avatar,
            },
            GrantState::Gone => TargetState::Gone,
        }
    }
}

/// Finite dispatch timeout for `fs.stat_file` / `fs.read_range` so a hung
/// filesystem or stalled worker never ties up a guest or owner API thread forever.
pub(super) const FS_RANGE_DISPATCH_TIMEOUT: Duration = Duration::from_secs(15);

#[cfg(test)]
static FS_RANGE_DISPATCH_TIMEOUT_OVERRIDE_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

struct ResolvedGuestFsFile {
    canonical: std::path::PathBuf,
    root: std::path::PathBuf,
    scope: Option<ActiveGuestFolderScope>,
}

enum GuestFsResolveError {
    Forbidden,
    Paused,
    Error { code: &'static str, message: String },
}

fn resolve_guest_fs_file(
    guest: &GuestPrincipal,
    target: Option<&str>,
    path: &str,
    api_tx: &ApiRequestSender,
) -> Result<ResolvedGuestFsFile, GuestFsResolveError> {
    let agent = match target.map(str::trim).filter(|s| !s.is_empty()) {
        Some(target) => match resolve_target(guest, target, api_tx) {
            TargetState::Forbidden => return Err(GuestFsResolveError::Forbidden),
            TargetState::Paused { .. } | TargetState::Gone => {
                return Err(GuestFsResolveError::Paused);
            }
            TargetState::Live(agent) => agent,
        },
        None if guest.grant.is_folder() => {
            return Err(GuestFsResolveError::Error {
                code: "invalid_params",
                message: "folder guests must pass `target` naming an agent in the shared folder"
                    .into(),
            });
        }
        None => match grant_state(guest, api_tx) {
            GrantState::Live(agent) => agent,
            GrantState::Paused { .. } | GrantState::Gone => {
                return Err(GuestFsResolveError::Paused);
            }
        },
    };
    let Some(root) = guest_project_root(&agent) else {
        return Err(GuestFsResolveError::Forbidden);
    };
    let canonical = match resolve_guest_path(&root, Some(path), false) {
        Ok(path) => path,
        Err(GuestPathError::Forbidden) => return Err(GuestFsResolveError::Forbidden),
        Err(GuestPathError::NotFound) => {
            return Err(GuestFsResolveError::Error {
                code: "not_found",
                message: "file not found".into(),
            });
        }
        Err(GuestPathError::InvalidParams(message)) => {
            return Err(GuestFsResolveError::Error {
                code: "invalid_params",
                message: message.into(),
            });
        }
    };
    let scope = folder_scope(
        guest,
        GuestFolderTarget::Terminal {
            terminal_id: agent.terminal_id.clone(),
            require_running: true,
        },
    );
    Ok(ResolvedGuestFsFile {
        canonical,
        root,
        scope,
    })
}

fn fs_range_dispatch_timeout() -> Duration {
    #[cfg(test)]
    {
        let override_ms =
            FS_RANGE_DISPATCH_TIMEOUT_OVERRIDE_MS.load(std::sync::atomic::Ordering::Acquire);
        if override_ms > 0 {
            return Duration::from_millis(override_ms);
        }
    }
    FS_RANGE_DISPATCH_TIMEOUT
}

fn check_guest_site_stream_guard(
    guest: &GuestPrincipal,
    live: &crate::guest::LiveSession,
    api_tx: &ApiRequestSender,
    method: &'static str,
    streamed_terminal_id: &str,
    streamed_agent_name: Option<&str>,
    last_check: &mut Instant,
    now: bool,
) -> Option<(String, String)> {
    let due = now || last_check.elapsed() >= WATCH_INTERVAL;
    if due {
        *last_check = Instant::now();
    }
    if live.revoked() || (due && is_revoked(guest, live)) {
        return Some(("guest_revoked".into(), "guest access revoked".into()));
    }
    if !due {
        return None;
    }
    if !guest.shares_sites() {
        return Some(("guest_forbidden".into(), "site sharing disabled".into()));
    }
    if let Some(folder_id) = guest.grant.folder_id() {
        let state = folder_terminal_state(
            folder_id,
            guest.folder_incarnation.as_deref(),
            streamed_terminal_id,
            api_tx,
        );
        if matches!(state, TargetState::Forbidden) {
            if is_revoked(guest, live) {
                return Some(("guest_revoked".into(), "guest access revoked".into()));
            }
            guest.audit_for_agent(
                GuestAuditEvent::Denied,
                Some(method),
                None,
                None,
                streamed_terminal_id,
                streamed_agent_name,
            );
            return Some(("guest_forbidden".into(), "guest access denied".into()));
        }
        if !matches!(state, TargetState::Live(_)) {
            if is_revoked(guest, live) {
                return Some(("guest_revoked".into(), "guest access revoked".into()));
            }
            guest.audit_for_agent(
                GuestAuditEvent::Paused,
                Some(method),
                None,
                None,
                streamed_terminal_id,
                streamed_agent_name,
            );
            return Some(("guest_paused".into(), "agent is not running".into()));
        }
        return None;
    }
    if !grant_state(guest, api_tx).is_live() {
        if is_revoked(guest, live) {
            return Some(("guest_revoked".into(), "guest access revoked".into()));
        }
        guest.audit(GuestAuditEvent::Paused, Some(method), None, None);
        return Some(("guest_paused".into(), "agent is not running".into()));
    }
    None
}

/// Re-check a streamed terminal against live folder membership + incarnation
/// atomically in ONE app-loop turn on every watch tick. Fails closed
/// (`Forbidden`) if the folder was deleted/recreated or the agent is no longer
/// an eligible member of `folder_id`.
fn folder_terminal_state(
    folder_id: &str,
    folder_incarnation: Option<&str>,
    terminal_id: &str,
    api_tx: &ApiRequestSender,
) -> TargetState {
    let Some(incarnation) = folder_incarnation.filter(|inc| !inc.is_empty()) else {
        return TargetState::Forbidden;
    };
    let Ok(probe) = probe_target_in_folder(
        api_tx,
        Some(terminal_id),
        None,
        Some(folder_id),
        Some(incarnation),
    ) else {
        return TargetState::Gone;
    };
    if probe.folder_denied {
        return TargetState::Forbidden;
    }
    let Some(agent) = probe.agent else {
        return TargetState::Paused {
            terminal_id: terminal_id.to_string(),
            pane_id: probe.pane_id,
            agent_name: None,
            agent_kind: None,
            avatar: probe.avatar,
        };
    };
    if probe.running {
        TargetState::Live(Box::new(agent))
    } else {
        TargetState::Paused {
            terminal_id: agent.terminal_id,
            pane_id: probe.pane_id,
            agent_name: agent.name,
            agent_kind: agent.agent,
            avatar: probe.avatar,
        }
    }
}

/// Live local non-archived agents currently in `folder_id` (matching
/// `folder_incarnation`), each paired with its live foreground `running` probe,
/// fetched atomically in ONE app-loop turn. Returns `None` if `agent_groups` is
/// unavailable or the folder was deleted/recreated.
fn folder_live_agents(
    guest: &GuestPrincipal,
    api_tx: &ApiRequestSender,
) -> Option<(AgentGroupFolder, Vec<(AgentInfo, bool)>)> {
    let folder_id = guest.grant.folder_id()?;
    let incarnation = guest
        .folder_incarnation
        .as_deref()
        .filter(|inc| !inc.is_empty())?;
    load_folder_agents(api_tx, folder_id, incarnation)
}

/// A target names the grant only by its terminal id, agent name, or the
/// pane id the granted terminal currently occupies. Alias-qualified and
/// other panes' ids never match.
fn names_grant(target: &str, guest: &GuestPrincipal, pane_id: Option<&str>) -> bool {
    target == guest.grant.terminal_id
        || guest.grant.agent_name.as_deref() == Some(target)
        || pane_id == Some(target)
}

/// The only agent fields a guest sees. Titles, cwd, ids of other scopes,
/// session references, tokens and account details stay with the owner.
#[derive(serde::Serialize)]
struct GuestAgentView<'a> {
    terminal_id: &'a str,
    pane_id: &'a str,
    name: Option<&'a str>,
    agent: Option<&'a str>,
    display_agent: Option<&'a str>,
    agent_status: crate::api::schema::AgentStatus,
    guest_running: bool,
    /// The agent waits on a prompt; with `blocked`, when a guest may send
    /// menu keys.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    input_pending: bool,
    /// The owner's chosen picture; guests always see it.
    #[serde(skip_serializing_if = "Option::is_none")]
    avatar: Option<&'a crate::api::schema::AgentAvatar>,
    /// The agent is hibernated (sleeping until input or `pane.wake`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    hibernated: bool,
    /// When the agent was hibernated, in Unix milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    hibernated_since_unix_ms: Option<u64>,
}

fn guest_view(agent: &AgentInfo, running: bool) -> serde_json::Value {
    serde_json::to_value(GuestAgentView {
        terminal_id: &agent.terminal_id,
        pane_id: &agent.pane_id,
        name: agent.name.as_deref(),
        agent: agent.agent.as_deref(),
        display_agent: agent.display_agent.as_deref(),
        agent_status: agent.agent_status,
        guest_running: running,
        input_pending: agent.input_pending,
        avatar: agent.avatar.as_ref(),
        hibernated: agent.hibernated,
        hibernated_since_unix_ms: agent.hibernated_since_unix_ms,
    })
    .unwrap_or_default()
}

fn paused_agent_fields_view(
    terminal_id: &str,
    pane_id: &str,
    name: Option<&str>,
    agent_kind: Option<&str>,
    avatar: Option<&crate::api::schema::AgentAvatar>,
) -> serde_json::Value {
    serde_json::to_value(GuestAgentView {
        terminal_id,
        pane_id,
        name,
        agent: agent_kind,
        display_agent: None,
        agent_status: crate::api::schema::AgentStatus::Unknown,
        guest_running: false,
        input_pending: false,
        avatar,
        hibernated: false,
        hibernated_since_unix_ms: None,
    })
    .unwrap_or_default()
}

/// The granted agent while paused, described from the grant alone plus the
/// picture stored for the granted terminal.
fn paused_view(
    guest: &GuestPrincipal,
    pane_id: &str,
    avatar: Option<&crate::api::schema::AgentAvatar>,
) -> serde_json::Value {
    paused_agent_fields_view(
        &guest.grant.terminal_id,
        pane_id,
        guest.grant.agent_name.as_deref(),
        Some(guest.grant.kind()),
        avatar,
    )
}

/// The guest view of the granted agent while its terminal exists.
fn state_view(guest: &GuestPrincipal, state: &GrantState) -> Option<serde_json::Value> {
    match state {
        GrantState::Live(agent) => Some(guest_view(agent, true)),
        GrantState::Paused { pane_id, avatar } => {
            Some(paused_view(guest, pane_id, avatar.as_ref()))
        }
        GrantState::Gone => None,
    }
}

/// Revoked (or this device removed) in this process (live registry) or in the
/// store, which another daemon sharing it may have written.
fn is_revoked(guest: &GuestPrincipal, live: &crate::guest::LiveSession) -> bool {
    live.revoked()
        || crate::guest::store::is_revoked(&guest.dir, &guest.guest_id, &guest.fingerprint)
}

fn guest_error(id: &str, code: &str) -> String {
    let message = match code {
        "guest_paused" => "the shared agent is not running",
        "guest_revoked" => "guest access was revoked",
        _ => "guests may not call this method",
    };
    error_response_json(id.to_string(), code, message.to_string())
}

fn success_value(id: &str, result: serde_json::Value) -> String {
    serde_json::json!({"id": id, "result": result}).to_string()
}

/// What a guest is told about an app error. Only a code whose every message
/// is fixed wording is passed on. Any other message, a new code's included,
/// may carry the host's paths, process ids or system errors: that goes to
/// the log, and the guest gets a fixed one.
fn guest_error_message(code: &str, message: String) -> String {
    let public = match code {
        "transcript_unavailable"
            if message == crate::agent_transcript::SESSION_NOT_FOUND_MESSAGE =>
        {
            crate::agent_transcript::SESSION_NOT_FOUND_MESSAGE
        }
        // The guest gate and access.
        "guest_forbidden"
        | "guest_paused"
        | "guest_revoked"
        | "guest_no_stream"
        | "forbidden"
        // The request itself.
        | "invalid_params"
        | "invalid_request"
        | "invalid_key"
        | "timeout"
        | "busy"
        | "server_unavailable"
        | "internal_error"
        // Prompts and panes.
        | "agent_blocked"
        | "agent_input_pending"
        | "agent_not_idle"
        | "agent_not_ready"
        | "agent_not_running"
        | "agent_status_unobserved_after_submit"
        | "empty_agent_prompt"
        | "too_many_pending_prompts"
        | "history_cursor_expired"
        | "pane_not_found"
        | "pane_waking"
        // Asks.
        | "ask_form_invalid"
        | "ask_form_moved"
        | "ask_mismatch"
        | "ask_ui_not_found"
        | "ask_unsupported"
        | "not_cancelled"
        | "selection_mismatch"
        // Transcripts, images and files.
        | "avatar_not_found"
        | "cursor_expired"
        | "file_too_large"
        | "image_not_referenced"
        | "image_too_large"
        | "invalid_image"
        | "review_not_found"
        | "review_unavailable"
        | "subagent_not_found"
        | "topic_not_found"
        | "transcript_unsupported"
        // Topics.
        | "topics_timeout"
        | "topics_unsupported"
        // Gram.
        | "gram_file_busy"
        | "gram_unavailable"
        | "hash_mismatch"
        | "idempotency_conflict"
        | "no_file"
        | "upload_in_progress" => return message,
        "topics_unreachable" if message == crate::agent_topics::NOT_OFFERED => return message,
        "topics_unreachable" => "the agent's topics cannot be reached right now; try again",
        "topic_rejected" => "the topic request could not be carried out",
        // The agent's omp words these refusals itself.
        "already_accepted" => "the topic suggestion was already accepted",
        "invalid_message_ids" => "the conversation no longer has the suggestion's messages",
        "organise_running" => "the agent is already organising its topics",
        "seed_too_large" => {
            "the suggestion's messages are too large for the topic's model; no topic was started"
        }
        "suggestion_not_found" => "the agent has no such topic suggestion",
        "topics_disabled" => "topics are off for this agent",
        "transcript_unavailable" => "the agent's conversation could not be loaded",
        "image_read_error" => "the image could not be loaded",
        "avatar_read_failed" => "the avatar could not be loaded",
        "thumbnail_unavailable" => "this file has no preview",
        "not_found" => "the requested item was not found",
        "not_a_file" => "the requested path is not a regular file",
        "not_a_directory" => "the requested path is not a directory",
        "read_failed" => "the file could not be read",
        "agent_not_found" => "the agent was not found",
        "agent_prompt_failed" => "the prompt could not be sent to the agent",
        "agent_prompt_unsubmitted" => {
            "the prompt was written to the agent's terminal, but not submitted"
        }
        "ask_not_pending" => "the agent is not waiting on this ask",
        "pane_send_failed" => "the keys could not be sent to the agent's terminal",
        "gram_file_error" => "the file could not be read or saved",
        "gram_relay_unavailable" => "the host's Gram cannot be reached right now; try again",
        "gram_store_save_failed" | "guest_store_failed" | "device_registry_save_failed" => {
            "the change could not be saved on the host"
        }
        _ => "the request failed on the host",
    };
    // Clients poll the topics of an agent that has them off: herdr's own
    // answer to that is this same text, and nothing is lost by not logging it.
    if message != public {
        tracing::info!(code, error = %message, "guest request failed on this host");
    }
    public.into()
}

/// An error reply whose message may be the host's own (see
/// [`guest_error_message`]).
fn guest_error_reply(id: &str, code: &str, message: String) -> String {
    error_response_json(id.to_string(), code, guest_error_message(code, message))
}

/// Rebuild an app reply for a guest. Errors keep only their code and the
/// message [`guest_error_message`] allows; a success is rebuilt by `project`,
/// and any other shape is dropped rather than forwarded.
fn guest_reply(
    id: &str,
    response: &str,
    project: impl FnOnce(ResponseResult) -> Option<serde_json::Value>,
) -> String {
    if let Ok(success) = serde_json::from_str::<SuccessResponse>(response) {
        if let Some(result) = project(success.result) {
            return success_value(id, result);
        }
    } else if let Ok(error) = serde_json::from_str::<ErrorResponse>(response) {
        return guest_error_reply(id, &error.error.code, error.error.message);
    }
    error_response_json(
        id.to_string(),
        "internal_error",
        "the host produced a reply guests cannot receive".into(),
    )
}

fn project_pong(result: ResponseResult) -> Option<serde_json::Value> {
    let ResponseResult::Pong {
        version, protocol, ..
    } = result
    else {
        return None;
    };
    // Only what this gate itself serves; the owner's capability set stays
    // private. `ask_form`: a guest answers form asks with `agent.answer_form`;
    // `ask_dismiss`: it cancels a pending ask with `agent.dismiss_ask`;
    // `transcript_origin_updates`: its `after` pages carry `origin_updates`,
    // projected to what a guest may see; `agent_transcript_review` and
    // `agent_transcript_ci`: guests see review conversations and CI checks for
    // the granted agent; `fs_read_file` and `guest_tools`: guests get the Chat
    // tools panel (Preview, view-only Terminal, Prompts, Files) scoped to the
    // granted agent's project folder; `events_v2`: guests may subscribe that
    // way, and clients follow `pane.tool_requested` only where it is announced.
    // It covers the stream format, not the owner's all-pane entries.
    Some(serde_json::json!({
        "type": "pong",
        "version": version,
        "protocol": protocol,
        "capabilities": {
            "agent_transcript": true,
            "agent_transcript_review": true,
            "agent_transcript_ci": true,
            "agent_avatar": true,
            "gram_thumbnails": true,
            "ask_form": true,
            "ask_dismiss": true,
            "agent_topics": true,
            "agent_transcript_topic": true,
            "agent_topic_suggestions": true,
            "transcript_relay_entries": true,
            "transcript_agy": true,
            "transcript_claude": true,
            "transcript_codex": true,
            "transcript_origin_updates": true,
            "transcript_images": true,
            "transcript_compacting": true,
            "fs_read_file": true,
            "fs_read_range": true,
            "guest_tools": true,
            "pane_show_tool": true,
            "pane_show_tool_url": true,
            "transcript_web_images": true,
            "agent_files": true,
            "events_v2": true
        },
    }))
}

/// The part of an address a guest may see: only of a site on the pane's own
/// computer, and only up to the query, because local tools put logins there.
fn guest_site_url(url: &str) -> Option<&str> {
    let host = crate::api::web_address::host(url)?;
    if crate::api::web_address::authority(url)?.contains('@') {
        return None;
    }
    let is_local_v4 = |addr: std::net::Ipv4Addr| addr.is_loopback() || addr.is_unspecified();
    let local = if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        v6.parse::<std::net::Ipv6Addr>().is_ok_and(|addr| {
            addr.is_loopback()
                || addr.is_unspecified()
                || addr.to_ipv4_mapped().is_some_and(is_local_v4)
        })
    } else {
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        host == "localhost"
            || host.ends_with(".localhost")
            || host.parse::<std::net::Ipv4Addr>().is_ok_and(is_local_v4)
    };
    if !local {
        return None;
    }
    url.split(['?', '#']).next()
}

/// Only forward `pane.tool_requested` events for a pane currently granted to
/// `guest`. For `tool: terminal`, `terminal_id` must also name a pane currently
/// granted to `guest`; otherwise the event is dropped.
fn guest_allows_tool_requested_payload(
    guest: &GuestPrincipal,
    api_tx: &ApiRequestSender,
    payload: &crate::api::schema::SubscriptionStreamPayload,
) -> bool {
    let crate::api::schema::SubscriptionStreamPayload::Event(envelope) = payload else {
        return false;
    };
    let crate::api::schema::EventData::PaneToolRequested {
        pane_id,
        tool,
        terminal_id,
        ..
    } = &envelope.data
    else {
        return false;
    };
    if !matches!(resolve_target(guest, pane_id, api_tx), TargetState::Live(_)) {
        return false;
    }
    if *tool == crate::api::schema::PaneToolKind::Terminal {
        return terminal_id
            .as_deref()
            .is_some_and(|tid| matches!(resolve_target(guest, tid, api_tx), TargetState::Live(_)));
    }
    if *tool == crate::api::schema::PaneToolKind::Browser {
        return guest.shares_sites();
    }
    true
}

fn project_agent_files(result: ResponseResult) -> Option<serde_json::Value> {
    match result {
        ResponseResult::AgentFiles { .. } => serde_json::to_value(result).ok(),
        _ => None,
    }
}

fn guest_files_revision(
    guest: &GuestPrincipal,
    agent: &AgentInfo,
    api_tx: &ApiRequestSender,
) -> Option<u64> {
    let root = guest_project_root(agent)?;
    let scope = folder_scope(
        guest,
        GuestFolderTarget::Terminal {
            terminal_id: agent.terminal_id.clone(),
            require_running: true,
        },
    );
    let request = Request {
        id: "guest-files-rev".into(),
        method: Method::AgentFiles(AgentFilesParams {
            target: agent.pane_id.clone(),
            before: None,
            limit: Some(1),
            topic: None,
            guest_root: Some(root),
        }),
    };
    let response = dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None);
    let parsed: SuccessResponse = serde_json::from_str(&response).ok()?;
    match parsed.result {
        ResponseResult::AgentFiles { revision, .. } => Some(revision),
        _ => None,
    }
}

/// Filter and project subscription payloads for a guest stream:
/// - `pane.tool_requested`: only for granted live panes/terminals; an address
///   outside the pane's own computer is taken out, the guest shares only its
///   sites, and a local one loses its query and fragment.
/// - `site.list_changed`: only with `share_sites`, only for a granted live pane.
/// - `agent.files_changed`: only when the guest-openable file list for that
///   granted pane actually changed; rewrites `revision` to the guest-filtered
///   revision so files outside the guest's root never leak.
fn guest_filter_subscription_payload(
    guest: &GuestPrincipal,
    api_tx: &ApiRequestSender,
    last_guest_files_rev: &mut std::collections::HashMap<String, u64>,
    payload: &mut crate::api::schema::SubscriptionStreamPayload,
) -> bool {
    if matches!(
        payload,
        crate::api::schema::SubscriptionStreamPayload::Event(envelope)
            if matches!(
                envelope.data,
                crate::api::schema::EventData::PaneToolRequested { .. }
            )
    ) {
        if !guest_allows_tool_requested_payload(guest, api_tx, payload) {
            return false;
        }
        if let crate::api::schema::SubscriptionStreamPayload::Event(envelope) = payload {
            if let crate::api::schema::EventData::PaneToolRequested { url, .. } = &mut envelope.data
            {
                *url = url.as_deref().and_then(guest_site_url).map(str::to_owned);
            }
        }
        return true;
    }
    let crate::api::schema::SubscriptionStreamPayload::Event(envelope) = payload else {
        return false;
    };
    match &mut envelope.data {
        crate::api::schema::EventData::SiteListChanged { pane_id, .. } => {
            guest.shares_sites()
                && matches!(resolve_target(guest, pane_id, api_tx), TargetState::Live(_))
        }
        crate::api::schema::EventData::AgentFilesChanged { pane_id, revision } => {
            let TargetState::Live(agent) = resolve_target(guest, pane_id, api_tx) else {
                return false;
            };
            let Some(guest_rev) = guest_files_revision(guest, &agent, api_tx) else {
                return false;
            };
            let prev = last_guest_files_rev
                .get(pane_id.as_str())
                .copied()
                .unwrap_or(0);
            if guest_rev == prev {
                return false;
            }
            last_guest_files_rev.insert(pane_id.clone(), guest_rev);
            *revision = guest_rev;
            true
        }
        _ => false,
    }
}

/// A guest's `agent.topics.*` reply: the agent's topics or the outcome of
/// one command, as the owner sees them.
fn project_topics(result: ResponseResult) -> Option<serde_json::Value> {
    match result {
        ResponseResult::AgentTopics { .. }
        | ResponseResult::AgentTopicCreated { .. }
        | ResponseResult::AgentTopicSent { .. }
        | ResponseResult::AgentTopicUpdated { .. }
        | ResponseResult::AgentTopicSuggestionAccepted { .. }
        | ResponseResult::AgentTopicSuggestionDismissed { .. }
        | ResponseResult::AgentTopicsOrganiseStarted { .. } => serde_json::to_value(result).ok(),
        _ => None,
    }
}

/// The target of a guest's `agent.topics.*` request and, when it carries one,
/// the message it sends to a topic.
fn topics_fields(method: &mut Method) -> Option<(&mut String, Option<&mut String>)> {
    match method {
        Method::AgentTopicsList(params) => Some((&mut params.target, None)),
        Method::AgentTopicsNew(params) => Some((&mut params.target, Some(&mut params.message))),
        Method::AgentTopicsSend(params) => Some((&mut params.target, Some(&mut params.message))),
        Method::AgentTopicsClose(params) | Method::AgentTopicsReopen(params) => {
            Some((&mut params.target, None))
        }
        Method::AgentTopicsRename(params) => Some((&mut params.target, None)),
        Method::AgentTopicsAcceptSuggestion(params) => Some((&mut params.target, None)),
        Method::AgentTopicsDismissSuggestion(params) => Some((&mut params.target, None)),
        Method::AgentTopicsOrganise(params) => Some((&mut params.target, None)),
        _ => None,
    }
}

/// Where a guest's suggestion request names who acts (`by` on omp's side).
fn topics_actor(method: &mut Method) -> Option<&mut Option<String>> {
    match method {
        Method::AgentTopicsAcceptSuggestion(params) => Some(&mut params.acting_guest),
        Method::AgentTopicsDismissSuggestion(params) => Some(&mut params.acting_guest),
        Method::AgentTopicsOrganise(params) => Some(&mut params.acting_guest),
        _ => None,
    }
}

fn project_avatar_image(result: ResponseResult) -> Option<serde_json::Value> {
    let ResponseResult::AgentAvatarImage { mime, data_base64 } = result else {
        return None;
    };
    Some(
        serde_json::json!({"type": "agent_avatar_image", "mime": mime, "data_base64": data_base64}),
    )
}

fn project_prompted(result: ResponseResult) -> Option<serde_json::Value> {
    let ResponseResult::AgentPrompted { agent, delivery } = result else {
        return None;
    };
    let mut value =
        serde_json::json!({"type": "agent_prompted", "agent": guest_view(&agent, true)});
    if let Some(delivery) = delivery {
        value["delivery"] = serde_json::to_value(delivery).ok()?;
    }
    Some(value)
}

fn project_ok(result: ResponseResult) -> Option<serde_json::Value> {
    matches!(result, ResponseResult::Ok {}).then(|| serde_json::json!({"type": "ok"}))
}

fn project_answer(result: ResponseResult) -> Option<serde_json::Value> {
    let ResponseResult::AgentAnswer { status } = result else {
        return None;
    };
    Some(serde_json::json!({"type": "agent_answer", "status": serde_json::to_value(status).ok()?}))
}

fn project_answer_form(result: ResponseResult) -> Option<serde_json::Value> {
    let ResponseResult::AskFormAnswered { status, answers } = result else {
        return None;
    };
    Some(serde_json::json!({
        "type": "ask_form_answered",
        "status": serde_json::to_value(status).ok()?,
        "answers": serde_json::to_value(answers).ok()?,
    }))
}

fn project_dismissed(result: ResponseResult) -> Option<serde_json::Value> {
    let ResponseResult::AskDismissed { dismissed } = result else {
        return None;
    };
    Some(serde_json::json!({"type": "ask_dismissed", "dismissed": dismissed}))
}

/// The rendered scrollback and the fields the app decodes; the workspace,
/// tab and revision stay with the owner.
fn project_read(result: ResponseResult) -> Option<serde_json::Value> {
    let ResponseResult::PaneRead { read } = result else {
        return None;
    };
    let mut obj = serde_json::Map::new();
    obj.insert("pane_id".into(), serde_json::Value::String(read.pane_id));
    obj.insert("source".into(), serde_json::to_value(read.source).ok()?);
    obj.insert("format".into(), serde_json::to_value(read.format).ok()?);
    obj.insert("text".into(), serde_json::Value::String(read.text));
    obj.insert("truncated".into(), serde_json::Value::Bool(read.truncated));
    if read.hibernated {
        obj.insert("hibernated".into(), serde_json::Value::Bool(true));
    }
    if let Some(since) = read.hibernated_since_unix_ms {
        obj.insert(
            "hibernated_since_unix_ms".into(),
            serde_json::Value::Number(since.into()),
        );
    }
    Some(serde_json::json!({
        "type": "pane_read",
        "read": serde_json::Value::Object(obj),
    }))
}

/// The guest-safe view of a `pane.wake` reply (when the pane is already awake;
/// a wake in progress returns `pane_waking` as an error passed through by
/// [`guest_reply`]).
fn project_pane_wake(result: ResponseResult) -> Option<serde_json::Value> {
    let ResponseResult::PaneInfo { pane } = result else {
        return None;
    };
    let mut obj = serde_json::Map::new();
    obj.insert("pane_id".into(), serde_json::Value::String(pane.pane_id));
    if let Some(agent) = pane.agent {
        obj.insert("agent".into(), serde_json::Value::String(agent));
    }
    obj.insert(
        "agent_status".into(),
        serde_json::to_value(pane.agent_status).ok()?,
    );
    if pane.hibernated {
        obj.insert("hibernated".into(), serde_json::Value::Bool(true));
    }
    if let Some(since) = pane.hibernated_since_unix_ms {
        obj.insert(
            "hibernated_since_unix_ms".into(),
            serde_json::Value::Number(since.into()),
        );
    }
    Some(serde_json::json!({
        "type": "pane_info",
        "pane": serde_json::Value::Object(obj),
    }))
}

/// A history page is the granted pane's own scrollback, like `pane.read`'s
/// text; every field is the wire shape the app decodes.
fn project_history(result: ResponseResult) -> Option<serde_json::Value> {
    let ResponseResult::PaneHistory {
        pane_id,
        history_b64,
        rows,
        cursor,
    } = result
    else {
        return None;
    };
    Some(serde_json::json!({
        "type": "pane_history",
        "pane_id": pane_id,
        "history_b64": history_b64,
        "rows": rows,
        "cursor": cursor,
    }))
}

/// The granted agent's conversation with every detail the owner sees (owner
/// decision 2026-12-19): notes, ToInbox relays, step details, subagent tasks
/// and conversations, review verdicts and conversations, CI checks, recap, and
/// plan blockers. Viewer-relative `mine` origin marks and `messages_sent` stay
/// owner-only (`other` reaches guests as before). A pending ask keeps its
/// `answerable` and `dismissable`: the guest answers or dismisses it as the
/// owner would.
fn project_transcript(result: ResponseResult) -> Option<serde_json::Value> {
    let ResponseResult::AgentTranscript {
        agent,
        pane_id,
        session_id,
        mut entries,
        before,
        after,
        pending_ask,
        working,
        compacting,
        model,
        plan,
        recap,
        subagents,
        reviews,
        ci_checks,
        resent,
        origin_updates,
        relay_entries,
    } = result
    else {
        return None;
    };
    for entry in &mut entries {
        match entry {
            // Guests are never told `transcript_owner_origin`, so the owner's
            // `mine` marks are not theirs to see; `other` reaches them as before.
            TranscriptEntry::User { origin, .. } => {
                *origin = origin.filter(|origin| *origin == crate::terminal::TurnOrigin::Other);
            }
            // A guest's page is read without `messages_sent`; the gate holds by itself.
            TranscriptEntry::Step { messages_sent, .. } => messages_sent.clear(),
            _ => {}
        }
    }
    let mut projected = serde_json::json!({
        "type": "agent_transcript",
        "agent": agent,
        "pane_id": pane_id,
        "session_id": session_id,
        "entries": serde_json::to_value(entries).ok()?,
        "before": before,
        "after": after,
        "pending_ask": serde_json::to_value(pending_ask).ok()?,
        "working": serde_json::to_value(working).ok()?,
        "model": serde_json::to_value(model).ok()?,
        "plan": serde_json::to_value(plan).ok()?,
        "recap": serde_json::to_value(recap).ok()?,
    });
    if let Some(compacting) = compacting {
        projected["compacting"] = serde_json::to_value(compacting).ok()?;
    }
    if let Some(subagents) = subagents {
        projected["subagents"] = serde_json::to_value(subagents).ok()?;
    }
    if let Some(reviews) = reviews {
        projected["reviews"] = serde_json::to_value(reviews).ok()?;
    }
    if !ci_checks.is_empty() {
        projected["ci_checks"] = serde_json::to_value(ci_checks).ok()?;
    }
    if let Some(resent) = resent {
        projected["resent"] = serde_json::to_value(resent).ok()?;
    }
    // An update reaches the guest as its entry does: `mine` stays the owner's.
    if !origin_updates.is_empty() {
        let origin_updates: Vec<_> = origin_updates
            .into_iter()
            .map(|mut update| {
                update.origin = update
                    .origin
                    .filter(|origin| *origin == crate::terminal::TurnOrigin::Other);
                update
            })
            .collect();
        projected["origin_updates"] = serde_json::to_value(origin_updates).ok()?;
    }
    if relay_entries {
        projected["relay_entries"] = serde_json::Value::Bool(true);
    }
    Some(projected)
}

enum GuestPathError {
    Forbidden,
    NotFound,
    InvalidParams(&'static str),
}

fn guest_project_root(agent: &AgentInfo) -> Option<std::path::PathBuf> {
    agent
        .cwd
        .as_deref()
        .filter(|cwd| !cwd.is_empty())
        .and_then(|cwd| std::fs::canonicalize(cwd).ok())
        .filter(|cwd| cwd.parent().is_some())
}

fn normalize_lexical(path: &std::path::Path) -> std::path::PathBuf {
    use std::path::Component;
    let mut out = std::path::PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

/// Resolve a guest filesystem path strictly inside `root` (the granted agent's
/// canonical working directory). Refuses `~`, `..` escapes, symlinks pointing
/// outside `root`, and existence probes outside `root` with `Forbidden`.
fn resolve_guest_path(
    root: &std::path::Path,
    raw: Option<&str>,
    allow_empty_as_root: bool,
) -> Result<std::path::PathBuf, GuestPathError> {
    let raw = match raw.map(str::trim) {
        None | Some("") | Some(".") if allow_empty_as_root => return Ok(root.to_path_buf()),
        None | Some("") => return Err(GuestPathError::InvalidParams("path is required")),
        Some(raw) => raw,
    };
    if raw.contains('\0') {
        return Err(GuestPathError::InvalidParams("path contains NUL byte"));
    }
    if raw == "~" || raw.starts_with("~/") {
        return Err(GuestPathError::Forbidden);
    }
    let candidate = if std::path::Path::new(raw).is_absolute() {
        std::path::PathBuf::from(raw)
    } else {
        root.join(raw)
    };
    match std::fs::canonicalize(&candidate) {
        Ok(canonical) => {
            if canonical.starts_with(root) {
                Ok(canonical)
            } else {
                Err(GuestPathError::Forbidden)
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // Dangling symlink (possibly pointing outside root) is forbidden.
            if std::fs::symlink_metadata(&candidate).is_ok_and(|meta| meta.file_type().is_symlink())
            {
                return Err(GuestPathError::Forbidden);
            }
            let normalized = normalize_lexical(&candidate);
            if !normalized.starts_with(root) {
                return Err(GuestPathError::Forbidden);
            }
            let mut ancestor = candidate.as_path();
            while let Some(parent) = ancestor.parent() {
                if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                    return if canon_parent.starts_with(root) {
                        Err(GuestPathError::NotFound)
                    } else {
                        Err(GuestPathError::Forbidden)
                    };
                }
                ancestor = parent;
            }
            Err(GuestPathError::Forbidden)
        }
        Err(_) => Err(GuestPathError::Forbidden),
    }
}

fn project_dir_list_for_guest(
    root: &std::path::Path,
    result: ResponseResult,
) -> Option<serde_json::Value> {
    let ResponseResult::DirList { path, entries } = result else {
        return None;
    };
    let dir_path = std::fs::canonicalize(&path).ok()?;
    if !dir_path.starts_with(root) {
        return None;
    }
    let entries: Vec<_> = entries
        .into_iter()
        .filter(|entry| {
            std::fs::canonicalize(dir_path.join(&entry.name))
                .is_ok_and(|resolved| resolved.starts_with(root))
        })
        .collect();
    Some(serde_json::json!({
        "type": "dir_list",
        "path": dir_path.to_string_lossy(),
        "entries": entries,
    }))
}

fn project_file_read(result: ResponseResult) -> Option<serde_json::Value> {
    let ResponseResult::FileRead {
        path,
        name,
        size,
        data_base64,
    } = result
    else {
        return None;
    };
    Some(serde_json::json!({
        "type": "file_read",
        "path": path,
        "name": name,
        "size": size,
        "data_base64": data_base64,
    }))
}

fn project_file_stat(result: ResponseResult) -> Option<serde_json::Value> {
    let ResponseResult::FileStat {
        path,
        name,
        mime,
        size,
        modified_unix_ms,
        version,
    } = result
    else {
        return None;
    };
    Some(serde_json::json!({
        "type": "file_stat",
        "path": path,
        "name": name,
        "mime": mime,
        "size": size,
        "modified_unix_ms": modified_unix_ms,
        "version": version,
    }))
}

fn project_file_range(result: ResponseResult) -> Option<serde_json::Value> {
    let ResponseResult::FileRange {
        offset,
        bytes_base64,
        eof,
        size,
        version,
    } = result
    else {
        return None;
    };
    Some(serde_json::json!({
        "type": "file_range",
        "offset": offset,
        "bytes_base64": bytes_base64,
        "eof": eof,
        "size": size,
        "version": version,
    }))
}

fn project_prompt_log_list_for_guest(
    terminal_id: &str,
    result: ResponseResult,
) -> Option<serde_json::Value> {
    let ResponseResult::PromptLogList {
        entries,
        open,
        unread,
        revision,
        next_before_id,
    } = result
    else {
        return None;
    };
    let entries: Vec<_> = entries
        .into_iter()
        .filter(|entry| entry.entry.terminal_id == terminal_id)
        .collect();
    let mut value = serde_json::json!({
        "type": "prompt_log_list",
        "entries": entries,
        "open": open,
        "unread": unread,
        "revision": revision,
    });
    if let Some(next_before_id) = next_before_id {
        value["next_before_id"] = serde_json::Value::String(next_before_id);
    }
    Some(value)
}

/// The size in effect, the same fields the owner's `pane.set_pty_size` returns.
fn project_pty_size(result: ResponseResult) -> Option<serde_json::Value> {
    let ResponseResult::PanePtySize {
        pane_id,
        cols,
        rows,
        locked,
    } = result
    else {
        return None;
    };
    Some(serde_json::json!({
        "type": "pane_pty_size",
        "pane_id": pane_id,
        "cols": cols,
        "rows": rows,
        "locked": locked,
    }))
}

fn project_upload_discarded(result: ResponseResult) -> Option<serde_json::Value> {
    let ResponseResult::GramUploadDiscarded { discarded } = result else {
        return None;
    };
    Some(serde_json::json!({"type": "gram_upload_discarded", "discarded": discarded}))
}

fn project_gram_sent(result: ResponseResult) -> Option<serde_json::Value> {
    let ResponseResult::GramSent { message, .. } = result else {
        return None;
    };
    let mut view = serde_json::json!({
        "id": message.id,
        "from": message.from,
        "to": message.to,
        "text": message.text,
        "created_unix_ms": message.created_unix_ms,
    });
    if let Some(file) = message.file {
        view["file"] = serde_json::json!({
            "name": file.name,
            "size": file.size,
            "mime": file.mime,
            "sha256": file.sha256,
        });
    }
    Some(serde_json::json!({"type": "gram_sent", "message": view}))
}

/// Serves a guest connection's requests in turn, starting with `request`
/// (advertised to guests as `features.multi_request`). Each request passes
/// the full gate: revocation, the allowlist, the grant and its audit. The
/// grant and its rename history are read from the store again for every
/// request, as a new connection's admission reads them, so a session follows
/// an owner rename; the authenticated guest and its device stay the admitted
/// ones. The
/// guest sends its next request only after the previous reply; bytes that
/// arrive while a request waits on the agent read as the guest leaving, as
/// they always have. A `guest_forbidden` reply leaves the session open. It
/// ends when a request takes the connection over (`pane.stream`) or answers
/// `guest_paused` or `guest_revoked`, on a line that is not a request, when
/// the guest is revoked while idle, or after [`SESSION_IDLE_TIMEOUT`] without
/// a request.
/// Resolve `target` (agent name, pane id, or terminal id) strictly against an
/// MCP grant's live `AgentSet` allowlist.
fn resolve_mcp_target(
    current: &McpGrantSnapshot,
    target: &str,
    api_tx: &ApiRequestSender,
) -> TargetState {
    if target.is_empty() || target.contains('/') {
        return TargetState::Forbidden;
    }
    let Ok(probe) = probe_target(api_tx, None, Some(target)) else {
        return TargetState::Forbidden;
    };
    let Some(agent) = probe.agent else {
        return TargetState::Forbidden;
    };
    if !current.allows_agent(&agent) {
        return TargetState::Forbidden;
    }
    if probe.running {
        TargetState::Live(Box::new(agent))
    } else {
        TargetState::Paused {
            terminal_id: agent.terminal_id,
            pane_id: probe.pane_id,
            agent_name: agent.name,
            agent_kind: agent.agent,
            avatar: probe.avatar,
        }
    }
}

/// List only the agents currently allowed by `current`'s `AgentSet` allowlist.
fn mcp_live_agents(
    current: &McpGrantSnapshot,
    api_tx: &ApiRequestSender,
) -> Vec<serde_json::Value> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(current.agents.len());
    for target in &current.agents {
        if !seen.insert(target.terminal_id.as_str()) {
            continue;
        }
        let Ok(probe) = probe_target(api_tx, Some(&target.terminal_id), None) else {
            continue;
        };
        let Some(agent) = probe.agent else {
            continue;
        };
        if !current.allows_agent(&agent) {
            continue;
        }
        if probe.running {
            out.push(guest_view(&agent, true));
        } else {
            out.push(paused_agent_fields_view(
                &agent.terminal_id,
                &agent.pane_id,
                agent.name.as_deref(),
                agent.agent.as_deref(),
                agent.avatar.as_ref(),
            ));
        }
    }
    out
}

fn project_mcp_pong(result: ResponseResult) -> Option<serde_json::Value> {
    let ResponseResult::Pong {
        version, protocol, ..
    } = result
    else {
        return None;
    };
    Some(serde_json::json!({
        "type": "pong",
        "version": version,
        "protocol": protocol,
        "capabilities": {
            "agent_transcript": true,
            "ask_form": true,
            "ask_dismiss": true,
            "transcript_agy": true,
            "transcript_claude": true,
            "transcript_codex": true,
            "transcript_compacting": true,
        },
    }))
}

/// Serve one scoped MCP session (`GrantScope::AgentSet`). Re-reads the grant
/// from `mcp_grants.json` before every request so `mcp.grant.update` removes
/// agents live and `mcp.grant.revoke` closes active sessions with
/// `guest_revoked`.
pub(super) fn serve_mcp_session(
    mut stream: ApiStream,
    mut request: Request,
    mcp: &McpPrincipal,
    api_tx: &ApiRequestSender,
    event_hub: &EventHub,
    running: &Arc<AtomicBool>,
) -> std::io::Result<()> {
    let live = mcp.live();
    loop {
        let Some(current) = mcp.current(crate::guest::store::now_ms()) else {
            return write_text_line_allow_disconnect(
                &mut stream,
                &guest_error(&request.id, "guest_revoked"),
            );
        };
        let ends = Cell::new(false);
        serve_mcp_request(
            &mut stream,
            request,
            mcp,
            &current,
            live,
            api_tx,
            event_hub,
            running,
            &ends,
        )?;
        if ends.get() {
            return Ok(());
        }
        let Some(next) = next_request(&mut stream, live, running, SESSION_IDLE_TIMEOUT)? else {
            return Ok(());
        };
        request = next;
    }
}

#[allow(clippy::too_many_arguments)]
fn serve_mcp_request(
    stream: &mut ApiStream,
    mut request: Request,
    mcp: &McpPrincipal,
    current: &McpGrantSnapshot,
    live: &crate::guest::LiveSession,
    api_tx: &ApiRequestSender,
    event_hub: &EventHub,
    running: &Arc<AtomicBool>,
    ends: &Cell<bool>,
) -> std::io::Result<()> {
    request.method.clear_input_source();
    let id = request.id.clone();
    let method = crate::api::api_method_name(&request.method);
    let forbidden = |stream: &mut ApiStream| {
        mcp.audit(
            &current.label,
            GuestAuditEvent::Denied,
            Some(method),
            None,
            "",
            None,
        );
        write_text_line_allow_disconnect(stream, &guest_error(&id, "guest_forbidden"))
    };
    let paused = |stream: &mut ApiStream, terminal_id: &str, agent_name: Option<&str>| {
        mcp.audit(
            &current.label,
            GuestAuditEvent::Paused,
            Some(method),
            None,
            terminal_id,
            agent_name,
        );
        write_text_line_allow_disconnect(stream, &guest_error(&id, "guest_paused"))
    };
    let revoked = |stream: &mut ApiStream| {
        ends.set(true);
        write_text_line_allow_disconnect(stream, &guest_error(&id, "guest_revoked"))
    };
    if live.revoked()
        || crate::guest::mcp::is_revoked_in_store(
            &mcp.dir,
            &mcp.grant_id,
            &mcp.fingerprint,
            crate::guest::store::now_ms(),
        )
    {
        return revoked(stream);
    }
    match request.method {
        Method::Ping(params) => {
            let response = handle_request(
                Request {
                    id: id.clone(),
                    method: Method::Ping(params),
                },
                api_tx,
                None,
                None,
                None,
                None,
            );
            write_text_line_allow_disconnect(stream, &guest_reply(&id, &response, project_mcp_pong))
        }
        Method::AgentList(_) => {
            let agents = mcp_live_agents(current, api_tx);
            let result = serde_json::json!({"type": "agent_list", "agents": agents});
            write_text_line_allow_disconnect(stream, &success_value(&id, result))
        }
        Method::AgentGet(target) => match resolve_mcp_target(current, &target.target, api_tx) {
            TargetState::Forbidden => forbidden(stream),
            TargetState::Gone => paused(stream, "", None),
            state => {
                let Some(agent) = state.view() else {
                    return paused(stream, "", None);
                };
                let result = serde_json::json!({"type": "agent_info", "agent": agent});
                write_text_line_allow_disconnect(stream, &success_value(&id, result))
            }
        },
        Method::AgentRead(params) => {
            if !matches!(params.source, ReadSource::Recent | ReadSource::Visible) {
                return forbidden(stream);
            }
            let agent = match resolve_mcp_target(current, &params.target, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused {
                    terminal_id,
                    agent_name,
                    ..
                } => return paused(stream, &terminal_id, agent_name.as_deref()),
                TargetState::Gone => return paused(stream, "", None),
                TargetState::Live(agent) => agent,
            };
            let request = Request {
                id: id.clone(),
                method: Method::PaneRead(PaneReadParams {
                    pane_id: agent.pane_id,
                    source: params.source,
                    lines: params.lines.map(|lines| lines.min(READ_MAX_LINES)),
                    format: params.format,
                    strip_ansi: params.strip_ansi,
                    intent: ReadIntent::Passive,
                }),
            };
            let response = dispatch_scoped_to_app_with_timeout(request, None, api_tx, None);
            write_text_line_allow_disconnect(stream, &guest_reply(&id, &response, project_read))
        }
        Method::AgentTranscript(params) => {
            let agent = match resolve_mcp_target(current, &params.target, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused {
                    terminal_id,
                    agent_name,
                    ..
                } => return paused(stream, &terminal_id, agent_name.as_deref()),
                TargetState::Gone => return paused(stream, "", None),
                TargetState::Live(agent) => agent,
            };
            let request = Request {
                id: id.clone(),
                method: Method::AgentTranscript(AgentTranscriptParams {
                    target: agent.pane_id,
                    guest: true,
                    ..params
                }),
            };
            let response = dispatch_scoped_to_app_with_timeout(request, None, api_tx, None);
            write_text_line_allow_disconnect(
                stream,
                &guest_reply(&id, &response, project_transcript),
            )
        }
        Method::AgentPrompt(mut params) => {
            if params.expected_occupant.is_some() {
                return forbidden(stream);
            }
            if params.text.len() > PROMPT_MAX_BYTES {
                return write_text_line_allow_disconnect(
                    stream,
                    &error_response_json(
                        id,
                        "invalid_params",
                        "guest prompts are limited to 32 KiB".into(),
                    ),
                );
            }
            let agent = match resolve_mcp_target(current, &params.target, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused {
                    terminal_id,
                    agent_name,
                    ..
                } => return paused(stream, &terminal_id, agent_name.as_deref()),
                TargetState::Gone => return paused(stream, "", None),
                TargetState::Live(agent) => agent,
            };
            let raw_text = params.text.clone();
            mcp.audit(
                &current.label,
                GuestAuditEvent::Prompt,
                Some(method),
                Some(raw_text.clone()),
                &agent.terminal_id,
                agent.name.as_deref(),
            );
            params.target = agent.pane_id;
            params.text = format!("{}{}", current.label_prefix(), raw_text);
            let live_watch = live.watch();
            let (store_dir, grant_id, fingerprint, target_terminal_id) = (
                mcp.dir.clone(),
                mcp.grant_id.clone(),
                mcp.fingerprint.clone(),
                agent.terminal_id.clone(),
            );
            params.guest_prompt = Some(crate::api::schema::GuestPromptContext {
                id: mcp.grant_id.clone(),
                name: current.label.clone(),
                via: Some(crate::api::schema::TranscriptAuthorVia::Mcp),
                raw_text,
                revoked: crate::api::schema::GuestRevocationCheck::new(move || {
                    live_watch.tripped()
                        || !crate::guest::mcp::allows_terminal_in_store(
                            &store_dir,
                            &grant_id,
                            &fingerprint,
                            &target_terminal_id,
                            crate::guest::store::now_ms(),
                        )
                }),
            });
            let last_store_check = Cell::new(Instant::now());
            let check_mcp_revoked = |strict: bool| -> bool {
                if live.revoked() {
                    return true;
                }
                if strict || last_store_check.get().elapsed() >= WATCH_INTERVAL {
                    last_store_check.set(Instant::now());
                    return crate::guest::mcp::is_revoked_in_store(
                        &mcp.dir,
                        &mcp.grant_id,
                        &mcp.fingerprint,
                        crate::guest::store::now_ms(),
                    );
                }
                false
            };
            let response = prompt_agent_scoped(
                id.clone(),
                params,
                None,
                Some(&check_mcp_revoked),
                stream,
                api_tx,
                event_hub,
                running,
            )?
            .map(|response| {
                if let Ok(error) = serde_json::from_str::<ErrorResponse>(&response) {
                    if error.error.code == "guest_revoked" {
                        ends.set(true);
                    }
                }
                guest_reply(&id, &response, project_prompted)
            });
            finish_wait_response(stream, response, &id, method, false)
        }
        Method::AgentAnswer(mut params) => {
            let agent = match resolve_mcp_target(current, &params.target, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused {
                    terminal_id,
                    agent_name,
                    ..
                } => return paused(stream, &terminal_id, agent_name.as_deref()),
                TargetState::Gone => return paused(stream, "", None),
                TargetState::Live(agent) => agent,
            };
            mcp.audit(
                &current.label,
                GuestAuditEvent::Prompt,
                Some(method),
                Some(params.option.clone()),
                &agent.terminal_id,
                agent.name.as_deref(),
            );
            params.target = agent.pane_id;
            let response = answer_agent_scoped(id.clone(), params, None, api_tx);
            let reply = guest_reply(&id, &response, project_answer);
            finish_wait_response(stream, Some(reply), &id, method, false)
        }
        Method::AgentAnswerForm(mut params) => {
            let agent = match resolve_mcp_target(current, &params.target, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused {
                    terminal_id,
                    agent_name,
                    ..
                } => return paused(stream, &terminal_id, agent_name.as_deref()),
                TargetState::Gone => return paused(stream, "", None),
                TargetState::Live(agent) => agent,
            };
            mcp.audit(
                &current.label,
                GuestAuditEvent::Prompt,
                Some(method),
                serde_json::to_string(&params.values).ok(),
                &agent.terminal_id,
                agent.name.as_deref(),
            );
            params.target = agent.pane_id;
            let response = answer_agent_form_scoped(id.clone(), params, None, api_tx);
            let reply = guest_reply(&id, &response, project_answer_form);
            finish_wait_response(stream, Some(reply), &id, method, false)
        }
        Method::AgentDismissAsk(mut params) => {
            let agent = match resolve_mcp_target(current, &params.target, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused {
                    terminal_id,
                    agent_name,
                    ..
                } => return paused(stream, &terminal_id, agent_name.as_deref()),
                TargetState::Gone => return paused(stream, "", None),
                TargetState::Live(agent) => agent,
            };
            mcp.audit(
                &current.label,
                GuestAuditEvent::Prompt,
                Some(method),
                Some(format!("dismiss {}", params.ask_id)),
                &agent.terminal_id,
                agent.name.as_deref(),
            );
            params.target = agent.pane_id;
            let response = dismiss_agent_ask_scoped(id.clone(), params, None, api_tx);
            let reply = guest_reply(&id, &response, project_dismissed);
            finish_wait_response(stream, Some(reply), &id, method, false)
        }
        _ => forbidden(stream),
    }
}

pub(super) fn serve_session(
    mut stream: ApiStream,
    mut request: Request,
    guest: &GuestPrincipal,
    api_tx: &ApiRequestSender,
    event_hub: &EventHub,
    running: &Arc<AtomicBool>,
) -> std::io::Result<()> {
    let live = guest.register_live();
    loop {
        // Revoked or removed in the store: the same refusal `serve_request`
        // gives, before anything reads the stale grant.
        let Some(current) = guest.current() else {
            return write_text_line_allow_disconnect(
                &mut stream,
                &guest_error(&request.id, "guest_revoked"),
            );
        };
        let ends = Cell::new(false);
        serve_request(
            &mut stream,
            request,
            &current,
            &live,
            api_tx,
            event_hub,
            running,
            &ends,
        )?;
        if ends.get() {
            return Ok(());
        }
        let Some(next) = next_request(&mut stream, &live, running, SESSION_IDLE_TIMEOUT)? else {
            return Ok(());
        };
        request = next;
    }
}

/// Answers one guest request. Sets `ends` when the session must not read
/// another request after it: the request took the connection over
/// (`pane.stream`), or was refused as paused or revoked. A forbidden request
/// is refused on its own; the session goes on.
#[allow(clippy::too_many_arguments)]
fn serve_request(
    stream: &mut ApiStream,
    mut request: Request,
    guest: &GuestPrincipal,
    live: &crate::guest::LiveSession,
    api_tx: &ApiRequestSender,
    event_hub: &EventHub,
    running: &Arc<AtomicBool>,
    ends: &Cell<bool>,
) -> std::io::Result<()> {
    // A guest never acts for the owner, whatever it claims.
    request.method.clear_input_source();
    let id = request.id.clone();
    let method = crate::api::api_method_name(&request.method);
    let forbidden = |stream: &mut ApiStream| {
        guest.audit(GuestAuditEvent::Denied, Some(method), None, None);
        write_text_line_allow_disconnect(stream, &guest_error(&id, "guest_forbidden"))
    };
    let paused = |stream: &mut ApiStream| {
        ends.set(true);
        guest.audit(GuestAuditEvent::Paused, Some(method), None, None);
        write_text_line_allow_disconnect(stream, &guest_error(&id, "guest_paused"))
    };
    let revoked = |stream: &mut ApiStream| {
        ends.set(true);
        write_text_line_allow_disconnect(stream, &guest_error(&id, "guest_revoked"))
    };
    if is_revoked(guest, live) {
        return revoked(stream);
    }
    match request.method {
        Method::Ping(params) => {
            let response = handle_request(
                Request {
                    id: id.clone(),
                    method: Method::Ping(params),
                },
                api_tx,
                None,
                None,
                None,
                None,
            );
            let shares_sites = guest.shares_sites();
            write_text_line_allow_disconnect(
                stream,
                &guest_reply(&id, &response, |res| {
                    let mut val = project_pong(res)?;
                    if shares_sites {
                        if let Some(caps) =
                            val.get_mut("capabilities").and_then(|c| c.as_object_mut())
                        {
                            caps.insert("site_proxy".into(), serde_json::Value::Bool(true));
                        }
                    }
                    Some(val)
                }),
            )
        }
        Method::AgentList(_) => {
            if let Some(folder_id) = guest.grant.folder_id() {
                let (agents, folder_meta) = match folder_live_agents(guest, api_tx) {
                    Some((folder, entries)) => {
                        let agents: Vec<_> = entries
                            .into_iter()
                            .map(|(agent, running)| {
                                if running {
                                    guest_view(&agent, true)
                                } else {
                                    paused_agent_fields_view(
                                        &agent.terminal_id,
                                        &agent.pane_id,
                                        agent.name.as_deref(),
                                        agent.agent.as_deref(),
                                        agent.avatar.as_ref(),
                                    )
                                }
                            })
                            .collect();
                        let meta = serde_json::json!({
                            "id": folder.id,
                            "name": folder.name,
                            "deleted": false,
                        });
                        (agents, meta)
                    }
                    None => {
                        let fallback_name = guest.grant.folder_name.as_deref().unwrap_or(folder_id);
                        let meta = serde_json::json!({
                            "id": folder_id,
                            "name": fallback_name,
                            "deleted": true,
                        });
                        (Vec::new(), meta)
                    }
                };
                let result = serde_json::json!({
                    "type": "agent_list",
                    "agents": agents,
                    "folder": folder_meta,
                });
                write_text_line_allow_disconnect(stream, &success_value(&id, result))
            } else {
                let state = grant_state(guest, api_tx);
                let agents: Vec<_> = state_view(guest, &state).into_iter().collect();
                let result = serde_json::json!({"type": "agent_list", "agents": agents});
                write_text_line_allow_disconnect(stream, &success_value(&id, result))
            }
        }
        Method::AgentGet(target) => match resolve_target(guest, &target.target, api_tx) {
            TargetState::Forbidden => forbidden(stream),
            TargetState::Gone => paused(stream),
            state => {
                let Some(agent) = state.view() else {
                    return paused(stream);
                };
                let result = serde_json::json!({"type": "agent_info", "agent": agent});
                write_text_line_allow_disconnect(stream, &success_value(&id, result))
            }
        },
        Method::AgentAvatarGet(params) => match resolve_target(guest, &params.target, api_tx) {
            TargetState::Forbidden => forbidden(stream),
            TargetState::Gone => paused(stream),
            state => {
                let Some(terminal_id) = state.terminal_id() else {
                    return paused(stream);
                };
                let scope = folder_scope(
                    guest,
                    GuestFolderTarget::Terminal {
                        terminal_id: terminal_id.to_string(),
                        require_running: false,
                    },
                );
                // Only the resolved terminal's current image: the app refuses any
                // hash that terminal does not carry.
                let request = Request {
                    id: id.clone(),
                    method: Method::AgentAvatarGet(crate::api::schema::AgentAvatarGetParams {
                        target: terminal_id.to_string(),
                        sha256: params.sha256,
                    }),
                };
                let response =
                    dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None);
                note_scoped_gate_rejection(&response, guest, method, ends);
                write_text_line_allow_disconnect(
                    stream,
                    &guest_reply(&id, &response, project_avatar_image),
                )
            }
        },
        Method::AgentRead(params) => {
            if !matches!(params.source, ReadSource::Recent | ReadSource::Visible) {
                return forbidden(stream);
            }
            let agent = match resolve_target(guest, &params.target, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: agent.terminal_id.clone(),
                    require_running: true,
                },
            );
            // A passive pane read of the grant: the snapshot only, never the
            // idle alternate-screen capture that scrolls the agent's TUI.
            let request = Request {
                id: id.clone(),
                method: Method::PaneRead(PaneReadParams {
                    pane_id: agent.pane_id,
                    source: params.source,
                    lines: params.lines.map(|lines| lines.min(READ_MAX_LINES)),
                    format: params.format,
                    strip_ansi: params.strip_ansi,
                    intent: ReadIntent::Passive,
                }),
            };
            let response =
                dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None);
            note_scoped_gate_rejection(&response, guest, method, ends);
            write_text_line_allow_disconnect(stream, &guest_reply(&id, &response, project_read))
        }
        Method::PaneHistory(params) => {
            let agent = match resolve_target(guest, &params.pane_id, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: agent.terminal_id.clone(),
                    require_running: true,
                },
            );
            // Read-only scrollback of the grant, like `agent.read`: the cursor
            // only resolves against the granted pane it was issued for.
            let request = Request {
                id: id.clone(),
                method: Method::PaneHistory(PaneHistoryParams {
                    pane_id: agent.pane_id,
                    ..params
                }),
            };
            let response =
                dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None);
            note_scoped_gate_rejection(&response, guest, method, ends);
            write_text_line_allow_disconnect(stream, &guest_reply(&id, &response, project_history))
        }
        // The granted agent's topics; a topic's chat is `agent.transcript` with
        // `topic`. Guests have no event stream (`events.*` stays owner-only),
        // so a guest polls `agent.topics.list` instead of receiving
        // `agent.topics.changed`.
        // Owner decision (2026-11-19, #474): a guest gets the same topic
        // access as the owner, close/reopen/rename included, not read-only.
        // Owner decision (2026-11-22): a guest who may send to the agent may
        // also accept and dismiss its topic suggestions and run Organise;
        // omp records them as `by` the guest's name (`post_from`).
        mut topics @ (Method::AgentTopicsList(_)
        | Method::AgentTopicsNew(_)
        | Method::AgentTopicsSend(_)
        | Method::AgentTopicsClose(_)
        | Method::AgentTopicsReopen(_)
        | Method::AgentTopicsRename(_)
        | Method::AgentTopicsAcceptSuggestion(_)
        | Method::AgentTopicsDismissSuggestion(_)
        | Method::AgentTopicsOrganise(_)) => {
            let Some((target, message)) = topics_fields(&mut topics) else {
                return forbidden(stream);
            };
            if message
                .as_ref()
                .is_some_and(|message| message.len() > PROMPT_MAX_BYTES)
            {
                return write_text_line_allow_disconnect(
                    stream,
                    &error_response_json(
                        id,
                        "invalid_params",
                        "guest messages are limited to 32 KiB".into(),
                    ),
                );
            }
            let agent = match resolve_target(guest, target.as_str(), api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: agent.terminal_id.clone(),
                    require_running: true,
                },
            );
            if let Some(message) = message {
                audit_agent_action(
                    guest,
                    GuestAuditEvent::Prompt,
                    Some(method),
                    Some(message.clone()),
                    None,
                    &agent,
                );
                *message = format!("{}{}", guest.label(), message);
            }
            *target = agent.pane_id;
            if let Some(actor) = topics_actor(&mut topics) {
                *actor = Some(guest.post_from());
            }
            let request = Request {
                id: id.clone(),
                method: topics,
            };
            let response =
                dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None);
            note_scoped_gate_rejection(&response, guest, method, ends);
            write_text_line_allow_disconnect(stream, &guest_reply(&id, &response, project_topics))
        }
        Method::AgentTranscript(params) => {
            let agent = match resolve_target(guest, &params.target, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: agent.terminal_id.clone(),
                    require_running: true,
                },
            );
            // The granted agent's own session file (including its subagent and
            // review conversations); cursors only resolve against the file they
            // were issued for. `guest` keeps the owner's `mine` origins out of
            // the page and its cursor.
            let request = Request {
                id: id.clone(),
                method: Method::AgentTranscript(AgentTranscriptParams {
                    target: agent.pane_id,
                    guest: true,
                    ..params
                }),
            };
            let response =
                dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None);
            note_scoped_gate_rejection(&response, guest, method, ends);
            write_text_line_allow_disconnect(
                stream,
                &guest_reply(&id, &response, project_transcript),
            )
        }
        Method::AgentTranscriptImage(params) => {
            let agent = match resolve_target(guest, &params.target, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: agent.terminal_id.clone(),
                    require_running: true,
                },
            );
            let request = Request {
                id: id.clone(),
                method: Method::AgentTranscriptImage(AgentTranscriptImageParams {
                    target: agent.pane_id.clone(),
                    guest: true,
                    ..params
                }),
            };
            let response =
                dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None);
            note_scoped_gate_rejection(&response, guest, method, ends);
            if is_revoked(guest, live) {
                return revoked(stream);
            }
            if api_response_outcome(&response) == "ok" {
                audit_transcript_image_fetch(guest, method, &agent, &response);
            }
            write_text_line_allow_disconnect(
                stream,
                &guest_reply(&id, &response, project_transcript_image),
            )
        }
        Method::AgentFiles(params) => {
            let agent = match resolve_target(guest, &params.target, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            let Some(root) = guest_project_root(&agent) else {
                let empty = serde_json::json!({
                    "id": id,
                    "ok": true,
                    "result": {
                        "type": "agent_files",
                        "files": [],
                        "revision": 0,
                    },
                });
                return write_text_line_allow_disconnect(stream, &empty.to_string());
            };
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: agent.terminal_id.clone(),
                    require_running: true,
                },
            );
            let request = Request {
                id: id.clone(),
                method: Method::AgentFiles(AgentFilesParams {
                    target: agent.pane_id.clone(),
                    guest_root: Some(root),
                    ..params
                }),
            };
            let response =
                dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None);
            note_scoped_gate_rejection(&response, guest, method, ends);
            if is_revoked(guest, live) {
                return revoked(stream);
            }
            write_text_line_allow_disconnect(
                stream,
                &guest_reply(&id, &response, project_agent_files),
            )
        }
        Method::FsListDir(params) => {
            let agent = match params
                .target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(target) => match resolve_target(guest, target, api_tx) {
                    TargetState::Forbidden => return forbidden(stream),
                    TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                    TargetState::Live(agent) => agent,
                },
                None if guest.grant.is_folder() => {
                    return write_text_line_allow_disconnect(
                        stream,
                        &error_response_json(
                            id,
                            "invalid_params",
                            "folder guests must pass `target` naming an agent in the shared folder"
                                .into(),
                        ),
                    );
                }
                None => match grant_state(guest, api_tx) {
                    GrantState::Live(agent) => agent,
                    GrantState::Paused { .. } | GrantState::Gone => return paused(stream),
                },
            };
            let Some(root) = guest_project_root(&agent) else {
                return forbidden(stream);
            };
            let canonical = match resolve_guest_path(&root, params.path.as_deref(), true) {
                Ok(path) => path,
                Err(GuestPathError::Forbidden) => return forbidden(stream),
                Err(GuestPathError::NotFound) => {
                    return write_text_line_allow_disconnect(
                        stream,
                        &error_response_json(
                            id,
                            "not_a_directory",
                            "requested path is not a directory".into(),
                        ),
                    );
                }
                Err(GuestPathError::InvalidParams(message)) => {
                    return write_text_line_allow_disconnect(
                        stream,
                        &error_response_json(id, "invalid_params", message.into()),
                    );
                }
            };
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: agent.terminal_id.clone(),
                    require_running: true,
                },
            );
            let request = Request {
                id: id.clone(),
                method: Method::FsListDir(FsListDirParams {
                    path: Some(canonical.to_string_lossy().into_owned()),
                    target: None,
                }),
            };
            let response =
                dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None);
            note_scoped_gate_rejection(&response, guest, method, ends);
            write_text_line_allow_disconnect(
                stream,
                &guest_reply(&id, &response, |result| {
                    project_dir_list_for_guest(&root, result)
                }),
            )
        }
        Method::FsReadFile(params) => {
            let agent = match params
                .target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(target) => match resolve_target(guest, target, api_tx) {
                    TargetState::Forbidden => return forbidden(stream),
                    TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                    TargetState::Live(agent) => agent,
                },
                None if guest.grant.is_folder() => {
                    return write_text_line_allow_disconnect(
                        stream,
                        &error_response_json(
                            id,
                            "invalid_params",
                            "folder guests must pass `target` naming an agent in the shared folder"
                                .into(),
                        ),
                    );
                }
                None => match grant_state(guest, api_tx) {
                    GrantState::Live(agent) => agent,
                    GrantState::Paused { .. } | GrantState::Gone => return paused(stream),
                },
            };
            let Some(root) = guest_project_root(&agent) else {
                return forbidden(stream);
            };
            let canonical = match resolve_guest_path(&root, Some(&params.path), false) {
                Ok(path) => path,
                Err(GuestPathError::Forbidden) => return forbidden(stream),
                Err(GuestPathError::NotFound) => {
                    return write_text_line_allow_disconnect(
                        stream,
                        &error_response_json(id, "not_found", "file not found".into()),
                    );
                }
                Err(GuestPathError::InvalidParams(message)) => {
                    return write_text_line_allow_disconnect(
                        stream,
                        &error_response_json(id, "invalid_params", message.into()),
                    );
                }
            };
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: agent.terminal_id.clone(),
                    require_running: true,
                },
            );
            let request = Request {
                id: id.clone(),
                method: Method::FsReadFile(FsReadFileParams {
                    path: canonical.to_string_lossy().into_owned(),
                    target: None,
                    max_bytes: params.max_bytes,
                }),
            };
            let response =
                dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None);
            note_scoped_gate_rejection(&response, guest, method, ends);
            write_text_line_allow_disconnect(
                stream,
                &guest_reply(&id, &response, project_file_read),
            )
        }
        Method::FsStatFile(params) => {
            let resolved = match resolve_guest_fs_file(
                guest,
                params.target.as_deref(),
                &params.path,
                api_tx,
            ) {
                Ok(resolved) => resolved,
                Err(GuestFsResolveError::Forbidden) => return forbidden(stream),
                Err(GuestFsResolveError::Paused) => return paused(stream),
                Err(GuestFsResolveError::Error { code, message }) => {
                    return write_text_line_allow_disconnect(
                        stream,
                        &error_response_json(id, code, message),
                    );
                }
            };
            let request = Request {
                id: id.clone(),
                method: Method::FsStatFile(FsStatFileParams {
                    path: resolved.canonical.to_string_lossy().into_owned(),
                    target: None,
                    root_bound: Some(resolved.root),
                    principal_key: Some(format!("guest:{}", guest.guest_id)),
                }),
            };
            let response = dispatch_scoped_to_app_with_timeout(
                request,
                resolved.scope.as_ref(),
                api_tx,
                Some(fs_range_dispatch_timeout()),
            );
            note_scoped_gate_rejection(&response, guest, method, ends);
            write_text_line_allow_disconnect(
                stream,
                &guest_reply(&id, &response, project_file_stat),
            )
        }
        Method::FsReadRange(params) => {
            let resolved = match resolve_guest_fs_file(
                guest,
                params.target.as_deref(),
                &params.path,
                api_tx,
            ) {
                Ok(resolved) => resolved,
                Err(GuestFsResolveError::Forbidden) => return forbidden(stream),
                Err(GuestFsResolveError::Paused) => return paused(stream),
                Err(GuestFsResolveError::Error { code, message }) => {
                    return write_text_line_allow_disconnect(
                        stream,
                        &error_response_json(id, code, message),
                    );
                }
            };
            let request = Request {
                id: id.clone(),
                method: Method::FsReadRange(FsReadRangeParams {
                    path: resolved.canonical.to_string_lossy().into_owned(),
                    target: None,
                    offset: params.offset,
                    length: params.length,
                    version: params.version,
                    root_bound: Some(resolved.root),
                    principal_key: Some(format!("guest:{}", guest.guest_id)),
                }),
            };
            let response = dispatch_scoped_to_app_with_timeout(
                request,
                resolved.scope.as_ref(),
                api_tx,
                Some(fs_range_dispatch_timeout()),
            );
            note_scoped_gate_rejection(&response, guest, method, ends);
            write_text_line_allow_disconnect(
                stream,
                &guest_reply(&id, &response, project_file_range),
            )
        }
        Method::PromptLogList(params) => {
            if params.machine.is_some() {
                return forbidden(stream);
            }
            let agent = match params
                .target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(target) => match resolve_target(guest, target, api_tx) {
                    TargetState::Forbidden => return forbidden(stream),
                    TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                    TargetState::Live(agent) => agent,
                },
                None if guest.grant.is_folder() => {
                    return write_text_line_allow_disconnect(
                        stream,
                        &error_response_json(
                            id,
                            "invalid_params",
                            "folder guests must pass `target` naming an agent in the shared folder"
                                .into(),
                        ),
                    );
                }
                None => match grant_state(guest, api_tx) {
                    GrantState::Live(agent) => agent,
                    GrantState::Paused { .. } | GrantState::Gone => return paused(stream),
                },
            };
            let terminal_id = agent.terminal_id.clone();
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: terminal_id.clone(),
                    require_running: true,
                },
            );
            let request = Request {
                id: id.clone(),
                method: Method::PromptLogList(PromptLogListParams {
                    include_guests: params.include_guests,
                    limit: params.limit,
                    before_id: params.before_id,
                    machine: None,
                    target: None,
                    terminal_id: Some(terminal_id.clone()),
                }),
            };
            let response =
                dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None);
            note_scoped_gate_rejection(&response, guest, method, ends);
            write_text_line_allow_disconnect(
                stream,
                &guest_reply(&id, &response, |result| {
                    project_prompt_log_list_for_guest(&terminal_id, result)
                }),
            )
        }
        Method::PaneSetPtySize(params) => {
            let target = params.pane_id.as_deref().unwrap_or_default();
            let agent = match resolve_target(guest, target, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            let agent_terminal_id = agent.terminal_id.clone();
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: agent_terminal_id.clone(),
                    require_running: true,
                },
            );
            // Only while one of the guest's streams watches the grant: the lease
            // then ends with the guest's last stream, and a revoke closes those.
            let (cols, rows, ttl_ms) = clamp_resize(params.cols, params.rows, params.ttl_ms);
            let lease_token = params
                .lock
                .then(|| NEXT_GUEST_RESIZE_LEASE_TOKEN.fetch_add(1, Ordering::Relaxed));
            let request = Request {
                id: id.clone(),
                method: Method::PaneSetPtySize(PaneSetPtySizeParams {
                    pane_id: Some(agent.pane_id),
                    cols,
                    rows,
                    viewer_id: Some(guest_viewer_id(&guest.guest_id)),
                    ttl_ms: Some(ttl_ms),
                    require_stream: true,
                    lease_token,
                    ..params
                }),
            };
            let response =
                dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None);
            // Revoked while the resize was in flight: take all leases back now.
            if is_revoked(guest, live) {
                release_lease(api_tx, &guest.guest_id);
                return revoked(stream);
            }
            // Handle definitive app refusals (`guest_paused`, `guest_forbidden`,
            // `guest_no_stream`, etc.) BEFORE any post-check conversion: a
            // refused resize never installed a lease and must preserve its
            // exact refusal code.
            if api_response_outcome(&response) != "ok" {
                note_scoped_gate_rejection(&response, guest, method, ends);
                return write_text_line_allow_disconnect(
                    stream,
                    &guest_reply(&id, &response, project_pty_size),
                );
            }
            if let Some(folder_id) = guest.grant.folder_id() {
                match folder_terminal_state(
                    folder_id,
                    guest.folder_incarnation.as_deref(),
                    &agent_terminal_id,
                    api_tx,
                ) {
                    TargetState::Live(_) => {}
                    TargetState::Forbidden => {
                        if lease_token.is_some() {
                            release_terminal_lease(
                                api_tx,
                                &guest.guest_id,
                                &agent_terminal_id,
                                lease_token,
                            );
                        }
                        return forbidden(stream);
                    }
                    TargetState::Paused { .. } | TargetState::Gone => {
                        if lease_token.is_some() {
                            release_terminal_lease(
                                api_tx,
                                &guest.guest_id,
                                &agent_terminal_id,
                                lease_token,
                            );
                        }
                        return paused(stream);
                    }
                }
            }
            note_scoped_gate_rejection(&response, guest, method, ends);
            write_text_line_allow_disconnect(stream, &guest_reply(&id, &response, project_pty_size))
        }
        Method::PaneStream(mut params) => {
            // The stream takes the connection over until it ends.
            ends.set(true);
            let agent = match resolve_target(guest, &params.pane_id, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            let streamed_terminal_id = agent.terminal_id.clone();
            let streamed_agent_name = agent.name.clone();
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: streamed_terminal_id.clone(),
                    require_running: true,
                },
            );
            // The guest's own viewer, so this stream closing (paused, revoked,
            // removed from folder, or gone) drops the width lease its
            // `pane.set_pty_size` took.
            params.pane_id = agent.pane_id;
            params.viewer_id = Some(guest_viewer_id(&guest.guest_id));
            // Asked before every frame: the live revoke flag and a fresh grant
            // probe (and live folder membership + incarnation for folder grants)
            // each time; the guest store at most every WATCH_INTERVAL.
            let mut last_store_check = Instant::now();
            let mut watch = |closed: bool| -> Option<String> {
                let store_due = last_store_check.elapsed() >= WATCH_INTERVAL;
                if store_due {
                    last_store_check = Instant::now();
                }
                if live.revoked() || (store_due && is_revoked(guest, live)) {
                    return Some(guest_error(&id, "guest_revoked"));
                }
                if let Some(folder_id) = guest.grant.folder_id() {
                    let state = folder_terminal_state(
                        folder_id,
                        guest.folder_incarnation.as_deref(),
                        &streamed_terminal_id,
                        api_tx,
                    );
                    if matches!(state, TargetState::Forbidden) {
                        if is_revoked(guest, live) {
                            return Some(guest_error(&id, "guest_revoked"));
                        }
                        guest.audit_for_agent(
                            GuestAuditEvent::Denied,
                            Some(method),
                            None,
                            None,
                            &streamed_terminal_id,
                            streamed_agent_name.as_deref(),
                        );
                        return Some(guest_error(&id, "guest_forbidden"));
                    }
                    if closed || !matches!(state, TargetState::Live(_)) {
                        if is_revoked(guest, live) {
                            return Some(guest_error(&id, "guest_revoked"));
                        }
                        guest.audit_for_agent(
                            GuestAuditEvent::Paused,
                            Some(method),
                            None,
                            None,
                            &streamed_terminal_id,
                            streamed_agent_name.as_deref(),
                        );
                        return Some(guest_error(&id, "guest_paused"));
                    }
                    return None;
                }
                if closed || !grant_state(guest, api_tx).is_live() {
                    // A revoke reaches the store before the live flag (one
                    // from another process never trips it). A renamed grant
                    // is read from the store, which a revoked guest leaves:
                    // report the revoke, not a pause.
                    if is_revoked(guest, live) {
                        return Some(guest_error(&id, "guest_revoked"));
                    }
                    guest.audit(GuestAuditEvent::Paused, Some(method), None, None);
                    return Some(guest_error(&id, "guest_paused"));
                }
                None
            };
            pane_output_stream::serve_watched_scoped(
                stream,
                id.clone(),
                params,
                scope.as_ref(),
                api_tx,
                running,
                Some(&mut watch),
            )
        }
        Method::EventsSubscribe(mut params) => {
            let allow_sites = guest.shares_sites();
            if params.subscriptions.is_empty()
                || !params
                    .subscriptions
                    .iter()
                    .all(|subscription| match subscription {
                        crate::api::schema::Subscription::PaneToolRequested {}
                        | crate::api::schema::Subscription::AgentFilesChanged {} => true,
                        crate::api::schema::Subscription::SiteListChanged { .. } => allow_sites,
                        _ => false,
                    })
            {
                return forbidden(stream);
            }
            if params
                .subscriptions
                .iter()
                .any(|s| matches!(s, crate::api::schema::Subscription::SiteListChanged { .. }))
            {
                super::site_proxy::ensure_site_watcher_started(
                    api_tx.clone(),
                    event_hub.clone(),
                    running.clone(),
                );
            }
            ends.set(true);
            params.local_only = true;
            let mut last_guest_files_rev = std::collections::HashMap::new();
            if params
                .subscriptions
                .iter()
                .any(|s| matches!(s, crate::api::schema::Subscription::AgentFilesChanged {}))
                && !guest.grant.is_folder()
            {
                if let GrantState::Live(agent) = grant_state(guest, api_tx) {
                    if let Some(rev) = guest_files_revision(guest, &agent, api_tx) {
                        last_guest_files_rev.insert(agent.pane_id.clone(), rev);
                    }
                }
            }
            let mut last_store_check = Instant::now();
            let mut watch = || -> Option<String> {
                let store_due = last_store_check.elapsed() >= WATCH_INTERVAL;
                if store_due {
                    last_store_check = Instant::now();
                }
                if live.revoked() || (store_due && is_revoked(guest, live)) {
                    return Some(guest_error(&id, "guest_revoked"));
                }
                None
            };
            let mut event_filter =
                |payload: &mut crate::api::schema::SubscriptionStreamPayload| -> bool {
                    guest_filter_subscription_payload(
                        guest,
                        api_tx,
                        &mut last_guest_files_rev,
                        payload,
                    )
                };
            super::stream_subscriptions_watched_filtered(
                stream,
                id.clone(),
                params,
                api_tx,
                event_hub,
                running,
                super::SUBSCRIPTION_HEARTBEAT_INTERVAL,
                Some(&mut watch),
                Some(&mut event_filter),
            )
        }
        Method::AgentPrompt(mut params) => {
            // Guests never supply `expected_occupant` pins; reject explicitly
            // so a guest cannot attempt to probe or redirect outside its grant.
            if params.expected_occupant.is_some() {
                return forbidden(stream);
            }
            if params.text.len() > PROMPT_MAX_BYTES {
                return write_text_line_allow_disconnect(
                    stream,
                    &error_response_json(
                        id,
                        "invalid_params",
                        "guest prompts are limited to 32 KiB".into(),
                    ),
                );
            }
            let agent = match resolve_target(guest, &params.target, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: agent.terminal_id.clone(),
                    require_running: true,
                },
            );
            let raw_text = params.text.clone();
            audit_agent_action(
                guest,
                GuestAuditEvent::Prompt,
                Some(method),
                Some(raw_text.clone()),
                None,
                &agent,
            );
            params.target = agent.pane_id;
            params.text = format!("{}{}", guest.label(), raw_text);
            let live_watch = live.watch();
            let (store_dir, guest_id, fingerprint) = (
                guest.dir.clone(),
                guest.guest_id.clone(),
                guest.fingerprint.clone(),
            );
            params.guest_prompt = Some(crate::api::schema::GuestPromptContext {
                id: guest.guest_id.clone(),
                name: guest.name.clone(),
                via: None,
                raw_text,
                revoked: crate::api::schema::GuestRevocationCheck::new(move || {
                    live_watch.tripped()
                        || crate::guest::store::is_revoked(&store_dir, &guest_id, &fingerprint)
                }),
            });
            let last_store_check = Cell::new(Instant::now());
            let check_guest_revoked = |strict: bool| -> bool {
                if live.revoked() {
                    return true;
                }
                if strict || last_store_check.get().elapsed() >= WATCH_INTERVAL {
                    last_store_check.set(Instant::now());
                    return is_revoked(guest, live);
                }
                false
            };
            let response = prompt_agent_scoped(
                id.clone(),
                params,
                scope.as_ref(),
                Some(&check_guest_revoked),
                stream,
                api_tx,
                event_hub,
                running,
            )?
            .map(|response| {
                note_scoped_gate_rejection(&response, guest, method, ends);
                guest_reply(&id, &response, project_prompted)
            });
            finish_wait_response(stream, response, &id, method, false)
        }
        Method::AgentAnswer(mut params) => {
            let agent = match resolve_target(guest, &params.target, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: agent.terminal_id.clone(),
                    require_running: true,
                },
            );
            // The chosen option is what the guest said, like a prompt's text.
            audit_agent_action(
                guest,
                GuestAuditEvent::Prompt,
                Some(method),
                Some(params.option.clone()),
                None,
                &agent,
            );
            params.target = agent.pane_id;
            let response = answer_agent_scoped(id.clone(), params, scope.as_ref(), api_tx);
            note_scoped_gate_rejection(&response, guest, method, ends);
            let reply = guest_reply(&id, &response, project_answer);
            finish_wait_response(stream, Some(reply), &id, method, false)
        }
        Method::AgentAnswerForm(mut params) => {
            let agent = match resolve_target(guest, &params.target, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: agent.terminal_id.clone(),
                    require_running: true,
                },
            );
            // The answers are what the guest said, like a prompt's text.
            audit_agent_action(
                guest,
                GuestAuditEvent::Prompt,
                Some(method),
                serde_json::to_string(&params.values).ok(),
                None,
                &agent,
            );
            params.target = agent.pane_id;
            let response = answer_agent_form_scoped(id.clone(), params, scope.as_ref(), api_tx);
            note_scoped_gate_rejection(&response, guest, method, ends);
            let reply = guest_reply(&id, &response, project_answer_form);
            finish_wait_response(stream, Some(reply), &id, method, false)
        }
        // A guest may dismiss exactly where it may answer: the granted agent.
        Method::AgentDismissAsk(mut params) => {
            let agent = match resolve_target(guest, &params.target, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: agent.terminal_id.clone(),
                    require_running: true,
                },
            );
            audit_agent_action(
                guest,
                GuestAuditEvent::Prompt,
                Some(method),
                Some(format!("dismiss {}", params.ask_id)),
                None,
                &agent,
            );
            params.target = agent.pane_id;
            let response = dismiss_agent_ask_scoped(id.clone(), params, scope.as_ref(), api_tx);
            note_scoped_gate_rejection(&response, guest, method, ends);
            let reply = guest_reply(&id, &response, project_dismissed);
            finish_wait_response(stream, Some(reply), &id, method, false)
        }
        Method::PaneWake(target) => {
            let agent = match resolve_target(guest, &target.pane_id, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: agent.terminal_id.clone(),
                    require_running: true,
                },
            );
            let request = Request {
                id: id.clone(),
                method: Method::PaneWake(crate::api::schema::PaneTarget {
                    pane_id: agent.pane_id,
                }),
            };
            let response =
                dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None);
            note_scoped_gate_rejection(&response, guest, method, ends);
            write_text_line_allow_disconnect(
                stream,
                &guest_reply(&id, &response, project_pane_wake),
            )
        }
        Method::PaneSendKeys(params) => {
            // Menu keys only, and only while the agent awaits a menu: a guest
            // must never be able to type into a shell.
            let Some(keys) = menu_batch(&params.keys) else {
                return forbidden(stream);
            };
            let agent = match resolve_target(guest, &params.pane_id, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: agent.terminal_id.clone(),
                    require_running: true,
                },
            );
            let sent = send_menu_keys(
                api_tx,
                &guest.dir,
                &agent,
                keys,
                &id,
                None,
                scope.as_ref(),
                |keys| {
                    audit_agent_action(
                        guest,
                        GuestAuditEvent::Prompt,
                        Some(method),
                        Some(keys.join(" ")),
                        None,
                        &agent,
                    );
                },
            );
            let Some(response) = sent else {
                return forbidden(stream);
            };
            note_scoped_gate_rejection(&response, guest, method, ends);
            write_text_line_allow_disconnect(stream, &guest_reply(&id, &response, project_ok))
        }
        Method::GramUploadChunk(params) => {
            // The file limits are enforced by the store; this bounds the decode.
            let max_encoded = crate::persist::gram_files::MAX_CHUNK_BYTES.div_ceil(3) * 4;
            if params.data_base64.len() > max_encoded {
                return write_text_line_allow_disconnect(
                    stream,
                    &error_response_json(id, "invalid_params", "upload chunk is too large".into()),
                );
            }
            let scope = if guest.grant.is_folder() {
                let Some(scope) = folder_scope(guest, GuestFolderTarget::AnyRunningMember) else {
                    return forbidden(stream);
                };
                Some(scope)
            } else {
                if !grant_state(guest, api_tx).is_live() {
                    return paused(stream);
                }
                None
            };
            let request = Request {
                id: id.clone(),
                method: Method::GramUploadChunk(GramUploadChunkParams {
                    upload_id: guest_upload_id(guest, &params.upload_id),
                    ..params
                }),
            };
            // On a Gram-relay remote the post goes to the coordinator, where
            // the agent reads its Gram, so its upload is staged there too.
            // Always verify the live folder scope in the app loop BEFORE
            // forwarding to the coordinator using the single lightweight
            // `AnyRunningMember` scoped predicate (no full `AgentInfo` roster).
            let response = if crate::api::gram_relay::policy().remote_socket().is_some() {
                if let Some(scope) = scope.as_ref() {
                    if let Err(err_response) = verify_folder_scope(&id, scope, api_tx) {
                        note_scoped_gate_rejection(&err_response, guest, method, ends);
                        return write_text_line_allow_disconnect(
                            stream,
                            &guest_reply(&id, &err_response, project_ok),
                        );
                    }
                }
                crate::api::reverse::forward_relay(&request).unwrap_or_else(|| {
                    dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None)
                })
            } else {
                dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None)
            };
            note_scoped_gate_rejection(&response, guest, method, ends);
            write_text_line_allow_disconnect(stream, &guest_reply(&id, &response, project_ok))
        }
        Method::GramUploadDiscard(params) => {
            // No live-agent check: dropping one's own staged bytes only frees
            // space, and a guest whose agent stopped may still abandon a draft.
            // The id is rewritten into this guest's namespace exactly as its
            // upload was, so another guest's or the owner's upload is unnameable.
            let request = Request {
                id: id.clone(),
                method: Method::GramUploadDiscard(GramUploadDiscardParams {
                    upload_id: guest_upload_id(guest, &params.upload_id),
                }),
            };
            // Staged on the coordinator when this daemon relays its Gram there.
            let response = crate::api::reverse::forward_relay(&request)
                .unwrap_or_else(|| dispatch_to_app_with_timeout(request, api_tx, None));
            write_text_line_allow_disconnect(
                stream,
                &guest_reply(&id, &response, project_upload_discarded),
            )
        }
        Method::GramPost(params) => {
            // Guests never have owner-only Gram reply / Gitmoot notification
            // privileges: reject `reply_to` and always disable owner notifications.
            if params.reply_to.is_some() {
                return forbidden(stream);
            }
            let (agent, groups_for_mirror) = if guest.grant.is_folder() {
                let Some(to) = params
                    .to
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return write_text_line_allow_disconnect(
                        stream,
                        &error_response_json(
                            id,
                            "invalid_params",
                            "folder guests must pass `to` naming an agent in the shared folder"
                                .into(),
                        ),
                    );
                };
                let agent = match resolve_target(guest, to, api_tx) {
                    TargetState::Forbidden => return forbidden(stream),
                    TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                    TargetState::Live(agent) => agent,
                };
                (agent, load_agent_groups_snapshot(api_tx))
            } else {
                let GrantState::Live(agent) = grant_state(guest, api_tx) else {
                    return paused(stream);
                };
                // A client from before a rename may still address the agent by a
                // name it had; the post always goes to the agent's name now.
                if let Some(to) = params.to.as_deref() {
                    let names_agent = agent.name.as_deref() == Some(to)
                        || guest.former_names.iter().any(|former| former.name == to);
                    if !names_agent {
                        return forbidden(stream);
                    }
                }
                (agent, None)
            };
            let text = params.text.clone();
            let file = params.file.map(|mut file| {
                file.upload_id = guest_upload_id(guest, &file.upload_id);
                file
            });
            // On a Gram-relay remote the agent reads the coordinator's Gram:
            // verify the live folder scope (and current post-rename name) in
            // the app loop BEFORE forwarding to the coordinator, stamp the
            // cutoff timestamp on this host's clock, and keep the guest's own
            // copy here.
            let audit_terminal_id = agent.terminal_id.clone();
            let mut audit_agent_name = agent.name.clone();
            let scope = folder_scope(
                guest,
                GuestFolderTarget::Terminal {
                    terminal_id: audit_terminal_id.clone(),
                    require_running: true,
                },
            );
            let response = if crate::api::gram_relay::policy().remote_socket().is_some() {
                let live_agent = if let Some(scope) = scope.as_ref() {
                    match verify_folder_terminal_for_relay_post(
                        &id,
                        scope,
                        &audit_terminal_id,
                        api_tx,
                    ) {
                        Ok(live_agent) => {
                            audit_agent_name = live_agent.name.clone();
                            live_agent
                        }
                        Err(err_response) => {
                            note_scoped_gate_rejection(&err_response, guest, method, ends);
                            return write_text_line_allow_disconnect(
                                stream,
                                &guest_reply(&id, &err_response, project_gram_sent),
                            );
                        }
                    }
                } else {
                    *agent
                };
                let target_occupant = live_occupant_from_agent(&live_agent);
                let is_folder_bound = guest.grant.is_folder();
                if is_folder_bound && !target_occupant.has_verifiable_identity() {
                    return paused(stream);
                }
                let relayed_call = if is_folder_bound {
                    GramRelayCall::BoundPost(GramRelayBoundPostParams {
                        text: params.text.clone(),
                        to: live_agent.name.clone().unwrap_or_default(),
                        guest: guest.name.clone(),
                        file: file.clone(),
                        recipient_occupant: target_occupant.clone(),
                    })
                } else {
                    GramRelayCall::Post(GramRelayPostParams {
                        text: params.text.clone(),
                        to: live_agent.name.clone().unwrap_or_default(),
                        guest: guest.name.clone(),
                        file: file.clone(),
                    })
                };
                let relayed = Request {
                    id: id.clone(),
                    method: Method::GramRelay(GramRelayParams {
                        peer_alias: String::new(),
                        call: relayed_call,
                    }),
                };
                let posted_at_ms = crate::guest::store::now_ms();
                match crate::api::reverse::forward_relay(&relayed) {
                    Some(response) => {
                        let local = live_agent.name.as_deref().unwrap_or_default();
                        let fresh_groups = guest
                            .grant
                            .is_folder()
                            .then(|| load_agent_groups_snapshot(api_tx))
                            .flatten()
                            .or(groups_for_mirror);
                        let recipient = if is_folder_bound {
                            RelayedPostRecipient::CoordinatorBound {
                                terminal_id: &audit_terminal_id,
                                occupant: target_occupant.clone(),
                            }
                        } else {
                            RelayedPostRecipient::LegacyAuditOnly {
                                terminal_id: &audit_terminal_id,
                            }
                        };
                        mirror_relayed(
                            &guest.dir,
                            &response,
                            &live_agent.pane_id,
                            local,
                            Some(target_occupant),
                            MirrorRelayedKind::GuestPost {
                                posted_by_guest_id: guest.guest_id.as_str(),
                                recipient,
                                posted_at_ms,
                            },
                            fresh_groups.as_ref(),
                        );
                        localize_sent(&response, local)
                    }
                    None => {
                        let local_target_occ = (!guest.grant.is_folder())
                            .then_some(target_occupant)
                            .filter(|occ| occ.has_verifiable_identity());
                        let request = Request {
                            id: id.clone(),
                            method: Method::GramPost(GramPostParams {
                                text: params.text,
                                to: live_agent.name,
                                file,
                                reply_to: None,
                                notify: Some(false),
                                from: Some(guest.post_from()),
                                posted_by_guest_id: Some(guest.guest_id.clone()),
                                target_terminal_id: Some(audit_terminal_id.clone()),
                                target_occupant: local_target_occ,
                                bind_recipient_occupant: guest.grant.is_folder(),
                                local_only: false,
                                caller_fenced: false,
                            }),
                        };
                        dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None)
                    }
                }
            } else {
                let local_target_occ = (!guest.grant.is_folder())
                    .then(|| live_occupant_from_agent(&agent))
                    .filter(|occ| occ.has_verifiable_identity());
                let request = Request {
                    id: id.clone(),
                    method: Method::GramPost(GramPostParams {
                        text: params.text,
                        to: agent.name,
                        file,
                        reply_to: None,
                        notify: Some(false),
                        from: Some(guest.post_from()),
                        posted_by_guest_id: Some(guest.guest_id.clone()),
                        target_terminal_id: Some(audit_terminal_id.clone()),
                        target_occupant: local_target_occ,
                        bind_recipient_occupant: guest.grant.is_folder(),
                        local_only: false,
                        caller_fenced: false,
                    }),
                };
                dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None)
            };
            note_scoped_gate_rejection(&response, guest, method, ends);
            audit_post(
                guest,
                method,
                text,
                &response,
                &audit_terminal_id,
                audit_agent_name.as_deref(),
            );
            write_text_line_allow_disconnect(
                stream,
                &guest_reply(&id, &response, project_gram_sent),
            )
        }
        // `site.open_port` is strictly owner-only (direct owner & TERMINAL scope),
        // never callable by guests even when `share_sites` is true (spec §8.4, §9.10).
        Method::SiteOpenPort(_) => forbidden(stream),
        Method::SiteList(params) if guest.shares_sites() => {
            let target_str = match params.target.as_deref() {
                Some(target) => target.to_string(),
                None => {
                    if guest.grant.is_folder() {
                        return forbidden(stream);
                    }
                    guest.grant.terminal_id.clone()
                }
            };
            let agent = match resolve_target(guest, &target_str, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            if is_revoked(guest, live) {
                return revoked(stream);
            }
            if !guest.shares_sites() {
                return forbidden(stream);
            }
            let response = super::site_proxy::handle_site_list(
                id,
                crate::api::schema::SiteListParams {
                    target: Some(agent.pane_id),
                },
                api_tx,
            );
            write_text_line_allow_disconnect(stream, &response)
        }
        Method::SiteHttp(mut params) if guest.shares_sites() => {
            let agent = match resolve_target(guest, &params.pane_id, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            if is_revoked(guest, live) {
                return revoked(stream);
            }
            if !guest.shares_sites() {
                return forbidden(stream);
            }
            params.pane_id = agent.pane_id;
            let mut stream_guard = |_now: bool| {
                if live.revoked() || is_revoked(guest, live) {
                    Some((
                        "guest_revoked".to_string(),
                        "guest access revoked".to_string(),
                    ))
                } else if !guest.shares_sites() {
                    Some((
                        "guest_forbidden".to_string(),
                        "site sharing disabled".to_string(),
                    ))
                } else {
                    None
                }
            };
            let response = super::site_proxy::handle_site_http(
                id,
                params,
                api_tx,
                running,
                Some(&mut stream_guard),
            );
            write_text_line_allow_disconnect(stream, &response)
        }
        // Guests may never close a site (cancelling owner tunnels or removing
        // owner-opened ports is owner-only), even when `share_sites` is true.
        Method::SiteClose(_) => forbidden(stream),
        Method::SiteHttpStream(mut params) if guest.shares_sites() => {
            let agent = match resolve_target(guest, &params.pane_id, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            if is_revoked(guest, live) {
                return revoked(stream);
            }
            if !guest.shares_sites() {
                return forbidden(stream);
            }
            ends.set(true);
            let streamed_terminal_id = agent.terminal_id.clone();
            let streamed_agent_name = agent.name.clone();
            params.pane_id = agent.pane_id;
            let mut last_check = Instant::now();
            let mut stream_guard = |now: bool| -> Option<(String, String)> {
                check_guest_site_stream_guard(
                    guest,
                    live,
                    api_tx,
                    method,
                    &streamed_terminal_id,
                    streamed_agent_name.as_deref(),
                    &mut last_check,
                    now,
                )
            };
            super::site_proxy::serve_site_http_stream(
                stream,
                id,
                params,
                api_tx,
                running,
                Some(&mut stream_guard),
            )
        }
        Method::SiteWsOpen(mut params) if guest.shares_sites() => {
            let agent = match resolve_target(guest, &params.pane_id, api_tx) {
                TargetState::Forbidden => return forbidden(stream),
                TargetState::Paused { .. } | TargetState::Gone => return paused(stream),
                TargetState::Live(agent) => agent,
            };
            if is_revoked(guest, live) {
                return revoked(stream);
            }
            if !guest.shares_sites() {
                return forbidden(stream);
            }
            ends.set(true);
            let streamed_terminal_id = agent.terminal_id.clone();
            let streamed_agent_name = agent.name.clone();
            params.pane_id = agent.pane_id;
            let mut last_check = Instant::now();
            let mut stream_guard = |now: bool| -> Option<(String, String)> {
                check_guest_site_stream_guard(
                    guest,
                    live,
                    api_tx,
                    method,
                    &streamed_terminal_id,
                    streamed_agent_name.as_deref(),
                    &mut last_check,
                    now,
                )
            };
            super::site_proxy::serve_site_ws(
                stream,
                id,
                params,
                api_tx,
                running,
                Some(&mut stream_guard),
            )
        }
        Method::GramList(params) if guest.shares_gram() => {
            let groups = guest
                .grant
                .is_folder()
                .then(|| load_agent_groups_snapshot(api_tx))
                .flatten();
            reconcile_copies(guest, api_tx, groups.as_ref());
            // Read the Gram store FIRST, then re-verify revocation and load
            // live folder membership + incarnation AFTER reading messages so
            // any message written after an agent was removed (or folder
            // deleted/recreated) can never be evaluated against a stale
            // pre-removal membership snapshot.
            let items = crate::guest::gram::items(guest);
            if is_revoked(guest, live) {
                return revoked(stream);
            }
            if !guest.shares_gram() {
                return forbidden(stream);
            }
            let groups = guest
                .grant
                .is_folder()
                .then(|| load_agent_groups_snapshot(api_tx))
                .flatten();
            // Recheck revocation and `share_gram` AFTER the final blocking
            // app-loop folder snapshot dispatch and BEFORE projecting so an
            // earlier permission can never combine with later folder membership.
            if is_revoked(guest, live) {
                return revoked(stream);
            }
            if !guest.shares_gram() {
                return forbidden(stream);
            }
            let reply = match crate::guest::gram::list(
                guest,
                &items,
                groups.as_ref(),
                params.limit,
                params.before_id.as_deref(),
            ) {
                Ok((messages, has_more)) => success_value(
                    &id,
                    serde_json::json!({
                        "type": "guest_gram_list",
                        "messages": messages,
                        "has_more": has_more,
                    }),
                ),
                Err(message) => error_response_json(id, "invalid_params", message.into()),
            };
            write_text_line_allow_disconnect(stream, &reply)
        }
        Method::GramMarkRead(params) if guest.shares_gram() => {
            let ids: Vec<String> = params.targets().map(str::to_string).collect();
            if ids.is_empty() {
                return write_text_line_allow_disconnect(
                    stream,
                    &error_response_json(id, "invalid_params", "pass id or ids".into()),
                );
            }
            // Read messages BEFORE loading live folder membership so a Gram
            // written after removal cannot be matched against a stale snapshot.
            let items = crate::guest::gram::items(guest);
            if is_revoked(guest, live) {
                return revoked(stream);
            }
            if !guest.shares_gram() {
                return forbidden(stream);
            }
            let groups = guest
                .grant
                .is_folder()
                .then(|| load_agent_groups_snapshot(api_tx))
                .flatten();
            if is_revoked(guest, live) {
                return revoked(stream);
            }
            if !guest.shares_gram() {
                return forbidden(stream);
            }
            let visible: HashSet<&str> = items
                .iter()
                .filter(|item| {
                    crate::guest::gram::visible_with_groups(guest, item, groups.as_ref())
                })
                .map(|item| item.id.as_str())
                .collect();
            if !ids.iter().all(|id| visible.contains(id.as_str())) {
                return forbidden(stream);
            }
            let reply =
                match crate::guest::gram::mark_read(&guest.dir, &guest.guest_id, &ids, &visible) {
                    Ok(()) => success_value(&id, serde_json::json!({"type": "ok"})),
                    Err(err) => guest_error_reply(&id, "guest_store_failed", err.to_string()),
                };
            write_text_line_allow_disconnect(stream, &reply)
        }
        Method::GramGetFile(params) if guest.shares_gram() => {
            let items = crate::guest::gram::items(guest);
            let groups = guest
                .grant
                .is_folder()
                .then(|| load_agent_groups_snapshot(api_tx))
                .flatten();
            let Some((item, authorized_agent, folder_target)) =
                find_authorized_gram(guest, &params.id, &items, groups.as_ref())
            else {
                return forbidden(stream);
            };
            let scope = folder_target.and_then(|target| folder_scope(guest, target));
            let partition = crate::guest::mirror::MirrorPartition::for_grant(&guest.grant);
            if crate::guest::mirror::get_in(&guest.dir, partition, &item.id).is_some() {
                if let Some(scope) = scope.as_ref() {
                    if let Err(err_response) = verify_folder_scope(&id, scope, api_tx) {
                        note_scoped_gate_rejection(&err_response, guest, method, ends);
                        return write_text_line_allow_disconnect(
                            stream,
                            &guest_reply(&id, &err_response, project_file),
                        );
                    }
                }
                if is_revoked(guest, live) {
                    return revoked(stream);
                }
                if !guest.shares_gram() {
                    return forbidden(stream);
                }
                audit_gram_file_fetch(guest, method, &item, authorized_agent.as_deref());
                if let Some(thumbnail) = params.thumbnail {
                    if let Some(reply) = mirrored_thumbnail(guest, &id, &item, thumbnail.max_px) {
                        return write_text_line_allow_disconnect(stream, &reply);
                    }
                } else if let Some(reply) = mirrored_file(guest, &id, &item, None) {
                    return write_text_line_allow_disconnect(stream, &reply);
                }
            }
            if is_revoked(guest, live) {
                return revoked(stream);
            }
            if !guest.shares_gram() {
                return forbidden(stream);
            }
            let request = Request {
                id: id.clone(),
                method: Method::GramGetFile(GramGetFileParams {
                    id: params.id,
                    caller_pane_id: None,
                    thumbnail: params.thumbnail,
                }),
            };
            let response =
                dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None);
            note_scoped_gate_rejection(&response, guest, method, ends);
            if api_response_outcome(&response) == "ok" {
                audit_gram_file_fetch(guest, method, &item, authorized_agent.as_deref());
            }
            write_text_line_allow_disconnect(stream, &guest_reply(&id, &response, project_file))
        }
        Method::GramGetFileChunk(params) if guest.shares_gram() => {
            let items = crate::guest::gram::items(guest);
            let groups = guest
                .grant
                .is_folder()
                .then(|| load_agent_groups_snapshot(api_tx))
                .flatten();
            let Some((item, authorized_agent, folder_target)) =
                find_authorized_gram(guest, &params.id, &items, groups.as_ref())
            else {
                return forbidden(stream);
            };
            let scope = folder_target.and_then(|target| folder_scope(guest, target));
            let partition = crate::guest::mirror::MirrorPartition::for_grant(&guest.grant);
            if crate::guest::mirror::get_in(&guest.dir, partition, &item.id).is_some() {
                if let Some(scope) = scope.as_ref() {
                    if let Err(err_response) = verify_folder_scope(&id, scope, api_tx) {
                        note_scoped_gate_rejection(&err_response, guest, method, ends);
                        return write_text_line_allow_disconnect(
                            stream,
                            &guest_reply(&id, &err_response, project_file),
                        );
                    }
                }
                if is_revoked(guest, live) {
                    return revoked(stream);
                }
                if !guest.shares_gram() {
                    return forbidden(stream);
                }
                audit_gram_file_fetch(guest, method, &item, authorized_agent.as_deref());
                if let Some(reply) = mirrored_file(guest, &id, &item, Some(params.offset)) {
                    return write_text_line_allow_disconnect(stream, &reply);
                }
            }
            if is_revoked(guest, live) {
                return revoked(stream);
            }
            if !guest.shares_gram() {
                return forbidden(stream);
            }
            let request = Request {
                id: id.clone(),
                method: Method::GramGetFileChunk(GramGetFileChunkParams {
                    caller_pane_id: None,
                    ..params
                }),
            };
            let response =
                dispatch_scoped_to_app_with_timeout(request, scope.as_ref(), api_tx, None);
            note_scoped_gate_rejection(&response, guest, method, ends);
            if api_response_outcome(&response) == "ok" {
                audit_gram_file_fetch(guest, method, &item, authorized_agent.as_deref());
            }
            write_text_line_allow_disconnect(stream, &guest_reply(&id, &response, project_file))
        }
        Method::NotificationsRegisterDevice(params) => {
            let reply = match crate::app::registered_device(params) {
                Err(message) => error_response_json(id.clone(), "invalid_params", message.into()),
                Ok(device) => {
                    match crate::guest::push::register(&guest.dir, &guest.guest_id, device) {
                        Ok(()) => success_value(&id, serde_json::json!({"type": "ok"})),
                        Err(err) => {
                            guest_error_reply(&id, "device_registry_save_failed", err.to_string())
                        }
                    }
                }
            };
            // Revoked while registering: the revoke already removed this
            // guest's devices, so remove the one that landed after it.
            if is_revoked(guest, live) {
                if let Err(err) = crate::guest::push::remove_guest(&guest.dir, &guest.guest_id) {
                    tracing::warn!(err = %err, "guest push devices removal failed");
                }
                return revoked(stream);
            }
            write_text_line_allow_disconnect(stream, &reply)
        }
        Method::NotificationsUnregisterDevice(params) => {
            let reply = match crate::guest::push::unregister(
                &guest.dir,
                &guest.guest_id,
                params.device_token.trim(),
            ) {
                Ok(_) => success_value(&id, serde_json::json!({"type": "ok"})),
                Err(err) => guest_error_reply(&id, "device_registry_save_failed", err.to_string()),
            };
            write_text_line_allow_disconnect(stream, &reply)
        }
        _ => forbidden(stream),
    }
}

/// Audit an action targeting a resolved agent: for folder grants, stamps the
/// resolved `terminal_id`, `agent_name`, and `folder_id`; for single-agent
/// grants, preserves the exact single-agent audit shape.
fn audit_agent_action(
    guest: &GuestPrincipal,
    event: GuestAuditEvent,
    method: Option<&str>,
    text: Option<String>,
    file: Option<GuestAuditFile>,
    agent: &AgentInfo,
) {
    if guest.grant.is_folder() {
        guest.audit_for_agent(
            event,
            method,
            text,
            file,
            &agent.terminal_id,
            agent.name.as_deref(),
        );
    } else {
        guest.audit(event, method, text, file);
    }
}

/// Locate `message_id` in `items` when visible to `guest` under `groups`,
/// together with the authorized display agent name (for audit) and the
/// app-loop [`GuestFolderTarget`] check for folder grants (derived from
/// recorded sender/recipient identity rather than display name alone).
fn find_authorized_gram(
    guest: &GuestPrincipal,
    message_id: &str,
    items: &[GramItem],
    groups: Option<&AgentGroupsSnapshot>,
) -> Option<(GramItem, Option<String>, Option<GuestFolderTarget>)> {
    let item = items
        .iter()
        .find(|item| item.id == message_id)
        .filter(|item| crate::guest::gram::visible_with_groups(guest, item, groups))?
        .clone();
    if let Some(folder_id) = guest.grant.folder_id() {
        let live_members = groups
            .and_then(|snapshot| snapshot.folder_member_occupants.as_ref())
            .and_then(|map| map.get(folder_id))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let (authorized_agent, target) = match item.direction {
            crate::persist::gram::GramDirection::AgentToOwner => {
                let sender = item.sender.clone()?;
                let live_name = live_members
                    .iter()
                    .find(|m| {
                        crate::guest::gram::folder_member_matches_sender(&m.occupant, &sender)
                    })
                    .map(|m| m.agent_name.clone())
                    .or_else(|| item.sender_agent_name.clone());
                (
                    live_name,
                    Some(GuestFolderTarget::MemberOccupant { occupant: sender }),
                )
            }
            crate::persist::gram::GramDirection::OwnerToAgent => {
                let live_name = item
                    .recipient_terminal_id
                    .as_deref()
                    .and_then(|tid| {
                        live_members
                            .iter()
                            .find(|m| m.occupant.terminal_id == tid)
                            .map(|m| m.agent_name.clone())
                    })
                    .or_else(|| item.to.clone());
                let target = item
                    .to
                    .clone()
                    .map(|agent_name| GuestFolderTarget::PostRecipient {
                        terminal_id: item.recipient_terminal_id.clone(),
                        agent_name,
                    });
                (live_name, target)
            }
        };
        Some((item, authorized_agent, target))
    } else {
        Some((item, None, None))
    }
}

/// Record a `GramFile` audit entry once a guest `agent.transcript.image` fetch
/// succeeds, deduplicated per `(guest, terminal, sha256)`.
fn audit_transcript_image_fetch(
    guest: &GuestPrincipal,
    method: &str,
    agent: &AgentInfo,
    response: &str,
) {
    let Ok(SuccessResponse { result, .. }) = serde_json::from_str::<SuccessResponse>(response)
    else {
        return;
    };
    let (name, size, sha256) = match result {
        ResponseResult::TranscriptImageThumbnail {
            name, size, sha256, ..
        }
        | ResponseResult::TranscriptImageChunk {
            name, size, sha256, ..
        } => (name, size, sha256),
        _ => return,
    };
    let key = format!("{}\0img\0{}\0{}", guest.guest_id, agent.terminal_id, sha256);
    if !audit_due(GuestAuditEvent::GramFile, &key) {
        return;
    }
    audit_agent_action(
        guest,
        GuestAuditEvent::GramFile,
        Some(method),
        None,
        Some(GuestAuditFile { name, size, sha256 }),
        agent,
    );
}

/// Record a `GramFile` audit entry once a file fetch is authorized. Uses the
/// persisted sender/recipient terminal identity on the Gram (never re-probing
/// by display name, which can be empty after exit or wrong after name reuse).
fn audit_gram_file_fetch(
    guest: &GuestPrincipal,
    method: &str,
    item: &GramItem,
    authorized_agent: Option<&str>,
) {
    let key = format!("{}\0{}", guest.guest_id, item.id);
    if let Some(file) = item
        .file
        .clone()
        .filter(|_| audit_due(GuestAuditEvent::GramFile, &key))
    {
        let file_meta = Some(GuestAuditFile {
            name: file.name,
            size: file.size,
            sha256: file.sha256,
        });
        if guest.grant.is_folder() {
            let terminal_id = match item.direction {
                crate::persist::gram::GramDirection::AgentToOwner => item
                    .sender
                    .as_ref()
                    .map(|sender| sender.terminal_id.clone()),
                crate::persist::gram::GramDirection::OwnerToAgent => {
                    item.recipient_terminal_id.clone()
                }
            }
            .unwrap_or_default();
            guest.audit_for_agent(
                GuestAuditEvent::GramFile,
                Some(method),
                None,
                file_meta,
                &terminal_id,
                authorized_agent,
            );
        } else {
            guest.audit(GuestAuditEvent::GramFile, Some(method), None, file_meta);
        }
    }
}

/// The reply for a file kept as a guest copy (see `crate::guest::mirror`):
/// the whole file, or one chunk from `offset`. `None` for a message of this
/// machine's own store.
fn mirrored_file(
    guest: &GuestPrincipal,
    id: &str,
    item: &GramItem,
    offset: Option<u64>,
) -> Option<String> {
    use base64::Engine as _;
    let partition = crate::guest::mirror::MirrorPartition::for_grant(&guest.grant);
    let mirrored = crate::guest::mirror::get_in(&guest.dir, partition, &item.id)?;
    let Some(file) = mirrored.file else {
        return Some(error_response_json(
            id.to_string(),
            "no_file",
            "that message has no attached file".into(),
        ));
    };
    let (start, len) = match offset {
        Some(offset) if offset > file.size => {
            return Some(error_response_json(
                id.to_string(),
                "invalid_params",
                "file offset exceeds size".into(),
            ))
        }
        Some(offset) => (offset, crate::persist::gram_files::MAX_CHUNK_BYTES as u64),
        None => (0, file.size),
    };
    let bytes =
        match crate::guest::mirror::read_file_in(&guest.dir, partition, &item.id, start, len) {
            Ok(bytes) => bytes,
            Err(err) => {
                return Some(guest_error_reply(
                    id,
                    "gram_file_error",
                    format!("failed to read file: {err}"),
                ))
            }
        };
    let data_base64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    let result = match offset {
        Some(offset) => ResponseResult::GramFileChunk {
            name: file.name,
            mime: file.mime,
            size: file.size,
            sha256: file.sha256,
            offset,
            data_base64,
        },
        None => ResponseResult::GramFileContent {
            name: file.name,
            mime: file.mime,
            size: file.size,
            data_base64,
        },
    };
    Some(success_value(id, serde_json::to_value(result).ok()?))
}

/// [`mirrored_file`] for `gram.get_file {thumbnail}`: the preview of a guest
/// copy's image. Rendered on this connection's thread and not cached, since
/// the mirror prunes its copies on its own schedule.
fn mirrored_thumbnail(
    guest: &GuestPrincipal,
    id: &str,
    item: &GramItem,
    max_px: u32,
) -> Option<String> {
    let partition = crate::guest::mirror::MirrorPartition::for_grant(&guest.grant);
    let mirrored = crate::guest::mirror::get_in(&guest.dir, partition, &item.id)?;
    let Some(file) = mirrored.file else {
        return Some(error_response_json(
            id.to_string(),
            "no_file",
            "that message has no attached file".into(),
        ));
    };
    let load = || crate::guest::mirror::read_file_in(&guest.dir, partition, &item.id, 0, file.size);
    match crate::gram_thumbnail::file_thumbnail(&file, max_px, load, false) {
        Ok(result) => Some(success_value(id, serde_json::to_value(result).ok()?)),
        Err(error) => Some(guest_error_reply(id, &error.code, error.message)),
    }
}

/// On a Gram-relay remote, sends a Gram request to the coordinator, answers
/// it on `stream` and keeps this machine's guest copies in step with it
/// ([`before_relayed_gram`], [`after_relayed_gram`]). `None` when this daemon
/// keeps its own Gram: the caller answers locally. The owner's own clients
/// and owner browsers both relay through here, so the two cannot drift.
pub(super) fn relay_gram(
    stream: &mut ApiStream,
    request: &Request,
    api_tx: &ApiRequestSender,
) -> Option<std::io::Result<()>> {
    // Fast path: when this daemon keeps its own Gram, do not probe or clone.
    crate::api::gram_relay::policy().remote_socket()?;
    let (forwarded, sent_from) = prepare_relayed_gram_request(request, api_tx);
    let response = crate::api::reverse::forward_local(&forwarded)?;
    let written = write_text_line_allow_disconnect(stream, &response);
    // The coordinator keeps the Gram; the guests of the sending agent on this
    // machine get their own copy.
    after_relayed_gram(&forwarded, &response, api_tx, sent_from);
    Some(written)
}

fn live_occupant_from_agent(agent: &AgentInfo) -> crate::api::schema::OccupantIdentity {
    crate::api::schema::OccupantIdentity {
        terminal_id: agent.terminal_id.clone(),
        agent: agent.agent.clone(),
        session: agent.agent_session.clone(),
        agent_incarnation: agent.agent_incarnation.clone(),
    }
}

/// Probe the live local agent for `pane` and stamp `caller_occupant` onto a
/// relayed Gram request, overwriting any client-supplied value so the
/// coordinator verifies against the peer's current live occupant rather than
/// its cached federation roster. Also captures `RelaySender` for guest mirroring
/// on `gram.send`.
fn prepare_relayed_gram_request(
    request: &Request,
    api_tx: &ApiRequestSender,
) -> (Request, Option<RelaySender>) {
    prepare_relayed_gram_request_in(request, api_tx, &crate::guest::store::guest_dir())
}

fn prepare_relayed_gram_request_in(
    request: &Request,
    api_tx: &ApiRequestSender,
    guest_dir: &std::path::Path,
) -> (Request, Option<RelaySender>) {
    let mut forwarded = request.clone();
    let probe_pane = |pane: Option<&str>| -> Option<Probe> {
        let pane = pane?.trim();
        if pane.is_empty() || pane.contains('/') {
            return None;
        }
        probe_target(api_tx, None, Some(pane)).ok()
    };
    let live_occupant = |pane: Option<&str>| -> Option<crate::api::schema::OccupantIdentity> {
        let probe = probe_pane(pane)?;
        probe
            .running
            .then_some(probe.agent)
            .flatten()
            .as_ref()
            .map(live_occupant_from_agent)
    };
    let mut sent_from = None;
    match &mut forwarded.method {
        Method::GramSend(params) => {
            let probe = probe_pane(params.caller_pane_id.as_deref());
            params.caller_occupant = probe
                .as_ref()
                .filter(|probe| probe.running)
                .and_then(|probe| probe.agent.as_ref())
                .map(live_occupant_from_agent);
            if crate::guest::session_serves_guests(crate::session::active_name().as_deref()) {
                // Durably record (or reuse) the first local source-host send
                // timestamp for `request.id` BEFORE forwarding, even if no
                // guest store files exist yet, so an idempotent retry after a
                // lost ack and subsequent guest acceptance never advances the
                // acceptance cutoff.
                let now = crate::guest::store::now_ms();
                let cutoff_trust = relay_send_cutoff(guest_dir, &request.id, now);
                if crate::guest::store::has_store_files(guest_dir) {
                    sent_from = probe.and_then(|probe| {
                        let running = probe.running;
                        probe.agent.map(|agent| RelaySender {
                            terminal_id: agent.terminal_id,
                            agent_name: agent.name,
                            agent_kind: agent.agent,
                            session: agent.agent_session,
                            agent_incarnation: agent.agent_incarnation,
                            running,
                            attempt_ms: now,
                            cutoff_trust,
                        })
                    });
                }
            }
        }
        Method::GramList(params) => {
            params.caller_occupant = live_occupant(params.caller_pane_id.as_deref());
        }
        Method::GramGetFileChunk(params) => {
            params.caller_occupant = live_occupant(params.caller_pane_id.as_deref());
        }
        Method::GramDelete(params) => {
            params.caller_occupant = live_occupant(params.caller_pane_id.as_deref());
        }
        _ => {}
    }
    (forwarded, sent_from)
}

/// On a Gram-relay remote, after the coordinator accepted a local agent's
/// `gram.send`, keep a guest copy of it when a sharing guest's grant names
/// the sending pane's agent, and notify those guests. The owner's copy and
/// the owner's notifications stay with the coordinator.
///
/// A relayed `gram.delete` that the coordinator accepted drops the copy too.
fn after_relayed_gram(
    request: &Request,
    response: &str,
    api_tx: &ApiRequestSender,
    sent_from: Option<RelaySender>,
) {
    // Only the guest-serving (default) session mirrors/pushes relayed Grams
    // for guests, and only when at least one guest store file exists.
    if !crate::guest::session_serves_guests(crate::session::active_name().as_deref()) {
        return;
    }
    let dir = crate::guest::store::guest_dir();
    after_relayed_gram_in(&dir, request, response, api_tx, sent_from);
}

fn after_relayed_gram_in(
    dir: &std::path::Path,
    request: &Request,
    response: &str,
    api_tx: &ApiRequestSender,
    sent_from: Option<RelaySender>,
) {
    if !crate::guest::store::has_store_files(dir) {
        return;
    }
    let params = match &request.method {
        Method::GramSend(params) => params,
        Method::GramDelete(delete) => {
            let deleted = matches!(
                serde_json::from_str::<SuccessResponse>(response),
                Ok(SuccessResponse {
                    result: ResponseResult::Ok {},
                    ..
                })
            );
            if deleted {
                if let Err(err) = crate::guest::mirror::remove(dir, &delete.id) {
                    tracing::warn!(err = %err, "guest gram copy removal failed");
                }
                if let Err(err) =
                    crate::guest::mirror::forget_witnessed(dir, |item| item.id != delete.id)
                {
                    tracing::warn!(err = %err, "guest gram witness removal failed");
                }
            }
            return;
        }
        _ => return,
    };
    // If the coordinator returned a deterministic error (not a transport
    // timeout/disconnect where delivery is unknown), drop this request's cutoff
    // cache entry so failed attempts cannot evict real sends.
    if let Ok(err_resp) = serde_json::from_str::<ErrorResponse>(response) {
        if err_resp.error.code != "gram_relay_unavailable" {
            crate::guest::mirror::forget_relay_send_cutoff(dir, &request.id);
        }
        return;
    }
    let Some(pane) = params.caller_pane_id.as_deref() else {
        return;
    };
    let post_probe = probe_target(api_tx, None, Some(pane))
        .ok()
        .and_then(|probe| {
            let running = probe.running;
            probe.agent.map(|agent| (agent, running))
        });
    // Capture BOTH the pre-send name (`before.agent_name`) AND, when
    // `post_probe` still identifies the SAME occupant, its post-send name so
    // an in-flight rename never loses its witness regardless of whether the
    // coordinator saw the old or new name first.
    let (
        terminal_id,
        local,
        alt_local,
        agent_kind,
        session,
        agent_incarnation,
        caller_occupant,
        attempt_ms,
        cutoff_trust,
    ) = match sent_from {
        Some(before) => {
            let before_occ = crate::api::schema::OccupantIdentity {
                terminal_id: before.terminal_id.clone(),
                agent: before.agent_kind.clone(),
                session: before.session.clone(),
                agent_incarnation: before.agent_incarnation.clone(),
            };
            let post_same_occupant = post_probe.as_ref().is_some_and(|(agent, _)| {
                let post_occ = live_occupant_from_agent(agent);
                crate::guest::gram::folder_member_matches_sender(&post_occ, &before_occ)
            });
            let post_name = post_same_occupant
                .then(|| {
                    post_probe
                        .as_ref()
                        .and_then(|(agent, _)| agent.name.clone())
                })
                .flatten();
            let (local, alt_local) = match (before.agent_name, post_name) {
                (Some(old_name), Some(new_name)) if new_name != old_name => {
                    (old_name, Some(new_name))
                }
                (Some(old_name), _) => (old_name, None),
                (None, Some(new_name)) => (new_name, None),
                (None, None) => {
                    let Some(fallback) = post_probe
                        .as_ref()
                        .and_then(|(agent, _)| agent.name.clone())
                    else {
                        return;
                    };
                    (fallback, None)
                }
            };
            // If the same terminal still runs a different session now, do
            // not claim session continuity; if it exited or still runs the
            // same session, preserve `before.session`.
            let session = match post_probe.as_ref() {
                Some((agent, _)) if agent.terminal_id == before.terminal_id => before
                    .session
                    .filter(|prior| agent.agent_session.as_ref() == Some(prior)),
                Some(_) => None,
                None => before.session,
            };
            let caller_occupant = post_probe
                .as_ref()
                .filter(|(_, running)| *running)
                .map(|(agent, _)| live_occupant_from_agent(agent))
                .or_else(|| {
                    before
                        .running
                        .then(|| crate::api::schema::OccupantIdentity {
                            terminal_id: before.terminal_id.clone(),
                            agent: before.agent_kind.clone(),
                            session: session.clone(),
                            agent_incarnation: before.agent_incarnation.clone(),
                        })
                });
            (
                before.terminal_id,
                local,
                alt_local,
                before.agent_kind,
                session,
                before.agent_incarnation,
                caller_occupant,
                before.attempt_ms,
                before.cutoff_trust,
            )
        }
        None => {
            let Some((agent, running)) = post_probe else {
                return;
            };
            let Some(local) = agent.name.clone() else {
                return;
            };
            let now = crate::guest::store::now_ms();
            let cutoff_trust = relay_send_cutoff(dir, &request.id, now);
            let caller_occupant = running.then(|| live_occupant_from_agent(&agent));
            (
                agent.terminal_id,
                local,
                None,
                agent.agent,
                None,
                agent.agent_incarnation,
                caller_occupant,
                now,
                cutoff_trust,
            )
        }
    };
    let sender = crate::persist::gram::GramSender {
        terminal_id,
        agent: agent_kind,
        session,
        agent_incarnation,
    };
    let groups = load_agent_groups_snapshot(api_tx);
    if let Some((item, folder_eligible)) = mirror_relayed(
        dir,
        response,
        pane,
        &local,
        caller_occupant,
        MirrorRelayedKind::AgentSend {
            alt_local: alt_local.as_deref(),
            request_id: &request.id,
            sender,
            attempt_ms,
            cutoff_trust,
        },
        groups.as_ref(),
    ) {
        let cfg = crate::config::Config::load().config.push;
        // The guest's copy names the agent as this machine does: no machine label.
        crate::push::dispatch_guests(
            cfg,
            vec![crate::app::gram_push_notification(
                &item,
                None,
                groups.and_then(|g| g.folder_member_occupants),
                folder_eligible,
            )],
        );
    }
}

/// Record (or reuse) the first send timestamp for a relayed `gram.send`. A
/// cutoff store that cannot be read or written gives no provenance to trust,
/// so it is treated like an untrusted request.
fn relay_send_cutoff(
    dir: &std::path::Path,
    request_id: &str,
    now_ms: u64,
) -> RelaySendCutoffLookup {
    crate::guest::mirror::record_or_get_relay_send_cutoff(dir, request_id, now_ms).unwrap_or_else(
        |err| {
            tracing::warn!(err = %err, "relay send cutoff unavailable; treating the send as untrusted");
            RelaySendCutoffLookup::Untrusted
        },
    )
}

/// Direction-specific provenance for [`mirror_relayed`], making invalid
/// combinations (such as treating a legacy audit-only terminal ID as a
/// coordinator-enforced recipient binding) unrepresentable.
enum RelayedPostRecipient<'a> {
    /// Legacy name-addressed `gram.relay` `post`: `terminal_id` is retained
    /// only for source-side audit/attachment lookups; coordinator matches by
    /// display name only (`recipient_bound_on_coordinator = false`).
    LegacyAuditOnly { terminal_id: &'a str },
    /// Occupant-bound `gram.relay` `bound_post`: coordinator enforces
    /// `recipient_occupant` (`recipient_bound_on_coordinator = true`).
    CoordinatorBound {
        terminal_id: &'a str,
        occupant: crate::persist::gram::GramSender,
    },
}

enum MirrorRelayedKind<'a> {
    AgentSend {
        alt_local: Option<&'a str>,
        request_id: &'a str,
        sender: crate::persist::gram::GramSender,
        attempt_ms: u64,
        cutoff_trust: RelaySendCutoffLookup,
    },
    GuestPost {
        posted_by_guest_id: &'a str,
        recipient: RelayedPostRecipient<'a>,
        posted_at_ms: u64,
    },
}

/// One authoritatively completed coordinator mailbox query during
/// reconciliation, together with whether the currently running coordinator
/// supports recipient-bound (`recipient_occupant` / `recipient_terminal_id`)
/// mailbox items.
struct AuthoritativeMailboxQuery {
    agent_name: String,
    terminal_id: String,
    occupant: Option<crate::api::schema::OccupantIdentity>,
    supports_bound_recipients: bool,
}

/// The terminal, agent identity, harness session, and guest-host timestamp
/// behind a relayed `gram.send`'s pane captured before it leaves this machine.
pub(super) struct RelaySender {
    terminal_id: String,
    agent_name: Option<String>,
    agent_kind: Option<String>,
    session: Option<crate::api::schema::AgentSessionInfo>,
    agent_incarnation: Option<String>,
    running: bool,
    attempt_ms: u64,
    cutoff_trust: RelaySendCutoffLookup,
}

#[cfg(test)]
impl RelaySender {
    fn sent_at_ms(&self) -> Option<u64> {
        match self.cutoff_trust {
            RelaySendCutoffLookup::ConfirmedHit { first_sent_ms, .. }
            | RelaySendCutoffLookup::UnconfirmedHit(first_sent_ms)
            | RelaySendCutoffLookup::FreshAttempt(first_sent_ms) => Some(first_sent_ms),
            RelaySendCutoffLookup::Untrusted => None,
        }
    }
}

/// Most pages of the agent's coordinator Gram one check reads.
const RECONCILE_MAX_PAGES: usize = 20;
const RECONCILE_PAGE: usize = 500;
/// Shared wall-clock budget for one `reconcile_copies` pass across all folder
/// members so a stalled coordinator never multiplies per-request timeouts by
/// member count.
const RECONCILE_TOTAL_BUDGET: Duration = Duration::from_secs(30);
/// A guest's copies are checked against the coordinator at most this often.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);
static RECONCILED: Mutex<Vec<(String, Instant)>> = Mutex::new(Vec::new());

/// Most witnessed Grams one check brings back; the rest follow at the next.
const RECONCILE_MAX_IMPORTS: usize = 50;

/// On a Gram-relay remote, bring the guest's copies in line with the
/// coordinator: drop copies of Grams it no longer has (deleted there, by the
/// owner or the agent), and bring back the guest's Grams it has but this
/// machine kept no copy of (sent or posted while the guest did not share the
/// Gram, or dropped when sharing was turned off).
fn reconcile_copies(
    guest: &GuestPrincipal,
    api_tx: &ApiRequestSender,
    groups: Option<&AgentGroupsSnapshot>,
) {
    reconcile_copies_with_budget(guest, api_tx, groups, RECONCILE_TOTAL_BUDGET);
}

fn reconcile_copies_with_budget(
    guest: &GuestPrincipal,
    api_tx: &ApiRequestSender,
    groups: Option<&AgentGroupsSnapshot>,
    total_budget: Duration,
) {
    crate::guest::gram::ensure_legacy_single_agent_posts_migrated(
        &guest.dir,
        &crate::persist::gram::store_dir(),
    );
    let partition = crate::guest::mirror::MirrorPartition::for_grant(&guest.grant);
    let Ok(copies) = crate::guest::mirror::load_verified_with_gen_in(&guest.dir, partition) else {
        return;
    };
    let witnessed = crate::guest::mirror::witnessed_with_gen_in(&guest.dir, partition)
        .unwrap_or_else(|err| {
            tracing::warn!(err = %err, "witnessed guest grams unavailable");
            Vec::new()
        });
    // Record the exact `(id -> generation)` maps observed BEFORE the
    // coordinator mailbox query starts so destructive reconciliation pruning
    // never deletes a Gram mirrored or replaced under the same ID while the
    // query is in flight.
    let observed_copy_gens: HashMap<String, u64> = copies
        .iter()
        .map(|(item, _, generation)| (item.id.clone(), *generation))
        .collect();
    let observed_witness_gens: HashMap<String, u64> = witnessed
        .iter()
        .map(|(item, generation)| (item.id.clone(), *generation))
        .collect();
    // A copy whose file is gone or damaged counts as not copied: it is
    // fetched again, from its witnessed record or else its own.
    let copied: HashSet<&str> = copies
        .iter()
        .filter(|(_, intact, _)| *intact)
        .map(|(item, _, _)| item.id.as_str())
        .collect();
    let witnessed_ids: HashSet<&str> = witnessed.iter().map(|(item, _)| item.id.as_str()).collect();
    let missing: Vec<&GramItem> = witnessed
        .iter()
        .map(|(item, _)| item)
        .chain(
            copies
                .iter()
                .filter(|(item, intact, _)| !intact && !witnessed_ids.contains(item.id.as_str()))
                .map(|(item, _, _)| item),
        )
        .filter(|item| {
            crate::guest::gram::visible_with_groups(guest, item, groups)
                && !copied.contains(item.id.as_str())
        })
        .collect();
    // No copy to check and nothing to bring back: nothing to ask.
    if missing.is_empty()
        && !copies
            .iter()
            .any(|(item, _, _)| crate::guest::gram::visible_with_groups(guest, item, groups))
    {
        return;
    }
    // Include the live folder revision in the throttle key so adding a new
    // member to a shared folder immediately triggers backfill of its witnessed
    // post-acceptance Grams on the very next `gram.list`.
    let throttle_key = if guest.grant.is_folder() {
        let rev = groups.map_or(0, |snapshot| snapshot.groups.revision);
        format!("{}:{rev}", guest.guest_id)
    } else {
        guest.guest_id.clone()
    };
    {
        let now = Instant::now();
        let mut reconciled = RECONCILED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        reconciled.retain(|(_, at)| now.duration_since(*at) < RECONCILE_INTERVAL);
        if reconciled.iter().any(|(key, _)| *key == throttle_key) {
            return;
        }
        reconciled.push((throttle_key, now));
    }
    // `(agent_name, terminal_id, pane_id, caller_occupant)`
    let pull_agents: Vec<(
        String,
        String,
        String,
        Option<crate::api::schema::OccupantIdentity>,
    )> = if guest.grant.is_folder() {
        let Some((_, entries)) = folder_live_agents(guest, api_tx) else {
            return;
        };
        let live: Vec<_> = entries
            .into_iter()
            .filter(|(_, running)| *running)
            .filter_map(|(agent, _)| {
                let name = agent.name.clone()?;
                let occ = Some(live_occupant_from_agent(&agent));
                Some((name, agent.terminal_id, agent.pane_id, occ))
            })
            .collect();
        if live.is_empty() {
            return;
        }
        live
    } else {
        let GrantState::Live(agent) = grant_state(guest, api_tx) else {
            return;
        };
        let occ = Some(live_occupant_from_agent(&agent));
        vec![(
            agent.name.unwrap_or_default(),
            agent.terminal_id,
            agent.pane_id,
            occ,
        )]
    };
    let deadline = Instant::now() + total_budget;
    let mut present: HashMap<String, crate::api::schema::GramMessageInfo> = HashMap::new();
    let mut authoritatively_queried: Vec<AuthoritativeMailboxQuery> = Vec::new();
    let mut budget_exhausted = false;
    for (agent_name, terminal_id, pane_id, caller_occupant) in &pull_agents {
        if budget_exhausted {
            break;
        }
        let mut before_id = None;
        let mut completed = false;
        let mut supports_bound_recipients = true;
        let mut agent_messages: Vec<crate::api::schema::GramMessageInfo> = Vec::new();
        for _ in 0..RECONCILE_MAX_PAGES {
            let Some(remaining) = deadline
                .checked_duration_since(Instant::now())
                .filter(|rem| !rem.is_zero())
            else {
                budget_exhausted = true;
                break;
            };
            let request = Request {
                id: "guest:reconcile".into(),
                method: Method::GramList(crate::api::schema::GramListParams {
                    caller_pane_id: Some(pane_id.clone()),
                    limit: Some(RECONCILE_PAGE),
                    before_id: before_id.take(),
                    caller_occupant: caller_occupant.clone(),
                    ..Default::default()
                }),
            };
            let Some(response) =
                crate::api::reverse::forward_relay_with_timeout(&request, remaining)
            else {
                break;
            };
            let Ok(SuccessResponse {
                result:
                    ResponseResult::GramList {
                        messages,
                        has_more,
                        supports_bound_recipients: page_supports_bound_recipients,
                        ..
                    },
                ..
            }) = serde_json::from_str::<SuccessResponse>(&response)
            else {
                if Instant::now() >= deadline {
                    budget_exhausted = true;
                }
                break;
            };
            supports_bound_recipients &= page_supports_bound_recipients;
            before_id = messages.last().map(|message| message.id.clone());
            agent_messages.extend(messages);
            if !has_more {
                completed = true;
                break;
            }
            if before_id.is_none() {
                break;
            }
        }
        if completed {
            authoritatively_queried.push(AuthoritativeMailboxQuery {
                agent_name: agent_name.clone(),
                terminal_id: terminal_id.clone(),
                occupant: caller_occupant.clone(),
                supports_bound_recipients,
            });
            present.extend(
                agent_messages
                    .into_iter()
                    .map(|message| (message.id.clone(), message)),
            );
        }
    }
    if authoritatively_queried.is_empty() {
        return;
    }
    apply_reconcile(
        guest,
        groups,
        &pull_agents,
        &authoritatively_queried,
        &observed_copy_gens,
        &observed_witness_gens,
        &present,
        &missing,
        deadline,
    );
}

/// With each authoritatively queried agent's full coordinator view in
/// `present`: drop ONLY pre-query copies and witnessed records whose exact
/// `(id, generation)` was observed before the query and whose sender/recipient
/// binding was covered by a complete authoritative query in this pass and
/// confirmed absent from the coordinator, and bring back the `missing` ones.
/// Never prunes a paused/offline member's, pre-rename uncovered, concurrently
/// mirrored/replaced, or unrelated guest's records.
#[allow(clippy::too_many_arguments)]
fn apply_reconcile(
    guest: &GuestPrincipal,
    groups: Option<&AgentGroupsSnapshot>,
    pull_agents: &[(
        String,
        String,
        String,
        Option<crate::api::schema::OccupantIdentity>,
    )],
    authoritatively_queried: &[AuthoritativeMailboxQuery],
    observed_copy_gens: &HashMap<String, u64>,
    observed_witness_gens: &HashMap<String, u64>,
    present: &HashMap<String, crate::api::schema::GramMessageInfo>,
    missing: &[&GramItem],
    deadline: Instant,
) {
    let visible = |item: &GramItem| crate::guest::gram::visible_with_groups(guest, item, groups);
    // Match the coordinator's exact `agent_can_see` / `addressed_to_caller`
    // visibility predicate so we treat an item's omission from `present` as
    // authoritative deletion ONLY when an authoritatively queried agent would
    // actually have received that item from the coordinator if it still existed.
    let covered_by_query = |item: &GramItem| {
        authoritatively_queried
            .iter()
            .any(|query| match item.direction {
                crate::persist::gram::GramDirection::AgentToOwner => {
                    let same_name = item.from == query.agent_name
                        || item.sender_agent_name.as_deref() == Some(query.agent_name.as_str());
                    // A rolled-back base coordinator (`!supports_bound_recipients`)
                    // matches outbound relayed mail by display name only (it does
                    // not match `relayed_sender`), so omission from a renamed
                    // occupant's mailbox does NOT prove deletion.
                    let same_occupant = query.supports_bound_recipients
                        && item.sender.as_ref().is_some_and(|expected| {
                            query
                                .occupant
                                .as_ref()
                                .is_some_and(|actual| expected.matches_live(actual, true))
                        });
                    same_name || same_occupant
                }
                crate::persist::gram::GramDirection::OwnerToAgent => {
                    if item.recipient_bound_on_coordinator {
                        // A rolled-back coordinator that omits
                        // `supports_bound_recipients` cannot see masked
                        // bound-recipient rows, so omission from its mailbox
                        // does NOT prove deletion.
                        if !query.supports_bound_recipients {
                            return false;
                        }
                        if let Some(expected) = item.recipient_occupant.as_ref() {
                            query
                                .occupant
                                .as_ref()
                                .is_some_and(|actual| expected.matches_live(actual, true))
                        } else if let Some(tid) = item
                            .recipient_terminal_id
                            .as_deref()
                            .map(str::trim)
                            .filter(|tid| !tid.is_empty())
                        {
                            query.terminal_id == tid
                        } else {
                            item.to.as_deref() == Some(query.agent_name.as_str())
                        }
                    } else {
                        // Legacy/name-addressed coordinator post (even if the
                        // source mirror carries `recipient_terminal_id` for
                        // attachment download audits): coordinator matches by
                        // current name only, so a pre-rename post addressed to
                        // a former name is NOT covered by a current-name query.
                        item.to.as_deref() == Some(query.agent_name.as_str())
                    }
                }
            })
    };
    let may_prune = |item: &GramItem| visible(item) && covered_by_query(item);
    let partition = crate::guest::mirror::MirrorPartition::for_grant(&guest.grant);
    if let Err(err) = crate::guest::mirror::prune_with_gen_in(&guest.dir, partition, |item, gen| {
        observed_copy_gens.get(&item.id).copied() != Some(gen)
            || !may_prune(item)
            || present.contains_key(&item.id)
    }) {
        tracing::warn!(err = %err, "guest gram copies prune failed");
    }
    if let Err(err) =
        crate::guest::mirror::forget_witnessed_with_gen_in(&guest.dir, partition, |item, gen| {
            observed_witness_gens.get(&item.id).copied() != Some(gen)
                || !may_prune(item)
                || present.contains_key(&item.id)
        })
    {
        tracing::warn!(err = %err, "guest gram witness prune failed");
    }
    // If Gram sharing was turned off while the coordinator query was in flight,
    // do not re-populate copies into the mirror partition.
    if !guest.shares_gram() {
        return;
    }
    let unchanged = |item: &GramItem, message: &crate::api::schema::GramMessageInfo| {
        let same = |coordinator: &str, local: &str| {
            coordinator == local || names_local_agent(coordinator, local)
        };
        same(&message.from, &item.from)
            && match (&message.to, &item.to) {
                (Some(coordinator), Some(local)) => same(coordinator, local),
                (None, None) => true,
                _ => false,
            }
            && message.text == item.text
            // The same attachment, whether it is still there or expired since on either
            // side: an expired file is the same message, just without bytes.
            && message
                .file
                .as_ref()
                .or(message.expired_file.as_ref())
                .map(|file| (&file.name, file.size, &file.sha256))
                == item
                    .file
                    .as_ref()
                    .or(item.expired_file.as_ref())
                    .map(|file| (&file.name, file.size, &file.sha256))
    };
    let back = missing.iter().filter(|item| {
        present
            .get(&item.id)
            .is_some_and(|message| unchanged(item, message))
    });
    for item in back.take(RECONCILE_MAX_IMPORTS) {
        let mut item = (*item).clone();
        // Expired on the coordinator since it was witnessed: there are no bytes to pull,
        // so the copy comes back with the attachment's metadata only.
        if present
            .get(&item.id)
            .is_some_and(|message| message.file.is_none() && message.expired_file.is_some())
        {
            item.expired_file = item.file.take().or(item.expired_file);
        }
        let target_terminal_id = match item.direction {
            crate::persist::gram::GramDirection::AgentToOwner => item
                .sender
                .as_ref()
                .map(|s| s.terminal_id.as_str())
                .filter(|tid| !tid.trim().is_empty()),
            crate::persist::gram::GramDirection::OwnerToAgent => item
                .recipient_terminal_id
                .as_deref()
                .filter(|tid| !tid.trim().is_empty()),
        };
        let target_agent_name = match item.direction {
            crate::persist::gram::GramDirection::AgentToOwner => item
                .sender_agent_name
                .as_deref()
                .or(Some(item.from.as_str())),
            crate::persist::gram::GramDirection::OwnerToAgent => item.to.as_deref(),
        };
        let pull_source = if guest.grant.is_folder() {
            target_terminal_id
                .and_then(|tid| {
                    pull_agents
                        .iter()
                        .find(|(_, agent_tid, _, _)| agent_tid == tid)
                })
                .or_else(|| {
                    target_agent_name.and_then(|name| {
                        pull_agents
                            .iter()
                            .find(|(agent_name, _, _, _)| agent_name == name)
                    })
                })
        } else {
            pull_agents.first()
        };
        let bytes = match &item.file {
            Some(file) => {
                let Some((_, _, pane, caller_occupant)) = pull_source else {
                    continue;
                };
                match pull_relayed_file_until(
                    &item.id,
                    file.size,
                    pane,
                    caller_occupant,
                    Some(deadline),
                ) {
                    Some(bytes) => Some(bytes),
                    None => continue,
                }
            }
            None => None,
        };
        let expected_copy_gen = observed_copy_gens.get(&item.id).copied();
        let expected_witness_gen = observed_witness_gens.get(&item.id).copied();
        if let Err(err) = crate::guest::mirror::add_backfill_if_live_sharing_in(
            &guest.dir,
            partition,
            &guest.guest_id,
            item,
            bytes.as_deref(),
            expected_copy_gen,
            expected_witness_gen,
        ) {
            tracing::warn!(err = %err, "guest gram copy failed");
        }
    }
}

/// Whether `coordinator`, a name in the coordinator's Gram, is this
/// machine's agent `local`. The coordinator names a relaying machine's agents
/// as its federation roster does, `<alias>/<name>`, where agent names never
/// contain `/`; the alias is the coordinator's own for this machine, which
/// this machine does not know, and it only ever talks to that coordinator.
fn names_local_agent(coordinator: &str, local: &str) -> bool {
    !local.is_empty()
        && coordinator
            .split_once('/')
            .is_some_and(|(alias, name)| !alias.is_empty() && name == local)
}

/// A relayed `gram.post` reply with the addressee named as this machine
/// names it, `local`, rather than as the coordinator does.
fn localize_sent(response: &str, local: &str) -> String {
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(response) else {
        return response.to_string();
    };
    let to = &mut value["result"]["message"]["to"];
    if to.as_str().is_some_and(|to| names_local_agent(to, local)) {
        *to = serde_json::Value::String(local.to_string());
        return value.to_string();
    }
    response.to_string()
}

/// Record the Gram the coordinator answered with `response` as witnessed when
/// an active guest's grant covers it, and keep a guest copy of it when an
/// active sharing guest can see it, pulling its file back through
/// the relay as the agent in `pane`, named `local` on this machine. `sender`
/// binds an agent's own Gram to the pane that sent it. The copy names the
/// agent as this machine does, not as the coordinator (see
/// [`names_local_agent`]). Returns the copy kept and whether its provenance is
/// confirmed for folder guests; a copy kept for single-agent guests alone must
/// not reach folder guests through its alert either.
fn mirror_relayed(
    dir: &std::path::Path,
    response: &str,
    pane: &str,
    local: &str,
    caller_occupant: Option<crate::api::schema::OccupantIdentity>,
    kind: MirrorRelayedKind<'_>,
    groups: Option<&AgentGroupsSnapshot>,
) -> Option<(GramItem, bool)> {
    let Ok(SuccessResponse {
        result: ResponseResult::GramSent {
            message, replayed, ..
        },
        ..
    }) = serde_json::from_str::<SuccessResponse>(response)
    else {
        return None;
    };
    let direction = match message.direction {
        crate::api::schema::GramDirection::AgentToOwner => {
            crate::persist::gram::GramDirection::AgentToOwner
        }
        crate::api::schema::GramDirection::OwnerToAgent => {
            crate::persist::gram::GramDirection::OwnerToAgent
        }
    };
    let existing = crate::guest::mirror::existing_relayed_provenance_for_message(dir, &message.id);
    let (
        from,
        to,
        sender,
        sender_default_session,
        sender_agent_name,
        posted_by_guest_id,
        recipient_terminal_id,
        recipient_occupant,
        recipient_bound_on_coordinator,
        local_received_unix_ms,
        allow_folder_mirror,
    ) = match (direction, kind) {
        (
            crate::persist::gram::GramDirection::AgentToOwner,
            MirrorRelayedKind::AgentSend {
                alt_local,
                request_id,
                sender: current_sender,
                attempt_ms,
                cutoff_trust,
            },
        ) => {
            // The coordinator answered for this machine's agent; it must name
            // either the pre-send name or the post-send same-occupant name.
            let matched = if names_local_agent(&message.from, local) {
                local
            } else {
                alt_local.filter(|alt| names_local_agent(&message.from, alt))?
            };
            let (cutoff_ms, effective_sender, allow_folder) = match replayed {
                Some(false) => {
                    // Upgraded coordinator explicitly confirmed this request
                    // created a brand-new message (not an idempotent replay).
                    // Always attribute a fresh commit to `current_sender`
                    // (never reuse a stale prior witness's sender or cutoff if
                    // the coordinator lost an older row under the same
                    // deterministic `message.id`). Preserve `first_sent_ms` for
                    // an unconfirmed prior attempt of this same delivery so a
                    // retry after a lost ack keeps its pre-acceptance cutoff.
                    let ts = match cutoff_trust {
                        RelaySendCutoffLookup::FreshAttempt(first_sent_ms)
                        | RelaySendCutoffLookup::UnconfirmedHit(first_sent_ms) => first_sent_ms,
                        RelaySendCutoffLookup::ConfirmedHit { .. }
                        | RelaySendCutoffLookup::Untrusted => attempt_ms,
                    };
                    let eff_sender = current_sender;
                    crate::guest::mirror::confirm_relay_send_cutoff(
                        dir,
                        request_id,
                        &message.id,
                        ts,
                        &eff_sender,
                    );
                    crate::guest::note_sending_session(
                        &eff_sender.terminal_id,
                        Some(matched),
                        eff_sender.agent.as_deref(),
                        eff_sender.session.as_ref(),
                    );
                    (ts, eff_sender, true)
                }
                Some(true) => {
                    // Confirmed replay from an upgraded coordinator:
                    // 1. NEVER treat an unconfirmed/fresh retry timestamp as a
                    //    trusted cache hit — mark it untrusted so even a 2nd or
                    //    3rd retry stays fail-closed.
                    // 2. NEVER infer or mint missing original sender provenance
                    //    from the retrying occupant.
                    if matches!(
                        cutoff_trust,
                        RelaySendCutoffLookup::FreshAttempt(_)
                            | RelaySendCutoffLookup::UnconfirmedHit(_)
                    ) {
                        crate::guest::mirror::mark_relay_send_cutoff_untrusted(dir, request_id);
                    }
                    let matching_confirmed = match &cutoff_trust {
                        RelaySendCutoffLookup::ConfirmedHit {
                            first_sent_ms,
                            sender,
                            message_id: saved_msg_id,
                        } if saved_msg_id
                            .as_deref()
                            .is_none_or(|id| id == message.id.as_str()) =>
                        {
                            Some((*first_sent_ms, sender.clone()))
                        }
                        _ => None,
                    };
                    match existing {
                        Some(existing) => replayed_provenance(existing, matching_confirmed)?,
                        None => match matching_confirmed {
                            Some((first_sent_ms, Some(orig_sender))) => {
                                (first_sent_ms, orig_sender, true)
                            }
                            _ => return None,
                        },
                    }
                }
                None => {
                    // Older/legacy coordinator omitting `replayed`:
                    // 1. NEVER leave an unconfirmed/fresh attempt trusted for
                    //    subsequent retries — mark it untrusted right away.
                    // 2. Preserve prior witness or confirmed cutoff provenance
                    //    whenever present (never infer missing sender provenance).
                    // 3. For a fresh (or previously timed-out, never-rejected)
                    //    send with no prior witness/copy, keep legacy single-agent
                    //    outbound mirroring working (bounded by
                    //    `min(first_sent_ms, message.created_unix_ms)` so
                    //    pre-acceptance replays stay hidden) while keeping folder
                    //    shares fail-closed (`allow_folder = false`).
                    if matches!(
                        cutoff_trust,
                        RelaySendCutoffLookup::FreshAttempt(_)
                            | RelaySendCutoffLookup::UnconfirmedHit(_)
                    ) {
                        crate::guest::mirror::mark_relay_send_cutoff_untrusted(dir, request_id);
                    }
                    let matching_confirmed = match &cutoff_trust {
                        RelaySendCutoffLookup::ConfirmedHit {
                            first_sent_ms,
                            sender,
                            message_id: saved_msg_id,
                        } if saved_msg_id
                            .as_deref()
                            .is_none_or(|id| id == message.id.as_str()) =>
                        {
                            Some((*first_sent_ms, sender.clone()))
                        }
                        _ => None,
                    };
                    match existing {
                        Some(existing) => replayed_provenance(existing, matching_confirmed)?,
                        None => match matching_confirmed {
                            Some((first_sent_ms, Some(orig_sender))) => {
                                (first_sent_ms, orig_sender, true)
                            }
                            _ => match cutoff_trust {
                                RelaySendCutoffLookup::FreshAttempt(first_sent_ms)
                                | RelaySendCutoffLookup::UnconfirmedHit(first_sent_ms) => {
                                    let ts = first_sent_ms.min(message.created_unix_ms);
                                    crate::guest::note_sending_session(
                                        &current_sender.terminal_id,
                                        Some(matched),
                                        current_sender.agent.as_deref(),
                                        current_sender.session.as_ref(),
                                    );
                                    (ts, current_sender, false)
                                }
                                _ => return None,
                            },
                        },
                    }
                }
            };
            (
                matched.to_string(),
                None,
                Some(effective_sender),
                Some(true),
                Some(matched.to_string()),
                None,
                None,
                None,
                false,
                Some(cutoff_ms),
                allow_folder,
            )
        }
        (
            crate::persist::gram::GramDirection::OwnerToAgent,
            MirrorRelayedKind::GuestPost {
                posted_by_guest_id,
                recipient,
                posted_at_ms,
            },
        ) => {
            if !message
                .to
                .as_deref()
                .is_some_and(|to| names_local_agent(to, local))
            {
                return None;
            }
            let (recipient_terminal_id, recipient_occupant, recipient_bound_on_coordinator) =
                match recipient {
                    RelayedPostRecipient::LegacyAuditOnly { terminal_id } => {
                        (Some(terminal_id.to_string()), None, false)
                    }
                    RelayedPostRecipient::CoordinatorBound {
                        terminal_id,
                        occupant,
                    } => (
                        Some(terminal_id.to_string()),
                        occupant.has_verifiable_identity().then_some(occupant),
                        true,
                    ),
                };
            let cutoff_ms = existing.map_or(posted_at_ms, |existing| {
                existing.cutoff_ms.min(posted_at_ms)
            });
            (
                message.from,
                Some(local.to_string()),
                None,
                None,
                None,
                Some(posted_by_guest_id.to_string()),
                recipient_terminal_id,
                recipient_occupant,
                recipient_bound_on_coordinator,
                Some(cutoff_ms),
                true,
            )
        }
        _ => return None,
    };
    let item = GramItem {
        expired_file: message
            .expired_file
            .map(|file| crate::persist::gram::GramFile {
                name: file.name,
                size: file.size,
                mime: file.mime,
                sha256: file.sha256,
            }),
        id: message.id,
        direction,
        from,
        to,
        text: message.text,
        grabbed_by: None,
        grabbed_unix_ms: None,
        created_unix_ms: message.created_unix_ms,
        read_by_owner: false,
        file: message.file.map(|file| crate::persist::gram::GramFile {
            name: file.name,
            size: file.size,
            mime: file.mime,
            sha256: file.sha256,
        }),
        origin_id: String::new(),
        sender,
        relayed_from: None,
        relayed_pane_id: None,
        relayed_sender: None,
        recipient_identity: None,
        reply_to: None,
        reply_preview: None,
        notification: None,
        sender_default_session,
        sender_agent_name,
        posted_by_guest_id,
        recipient_terminal_id,
        recipient_occupant,
        local_received_unix_ms,
        recipient_bound_on_coordinator,
        bound_to: None,
    };
    let single_guests: Vec<_> = crate::guest::store::load_legacy_store(dir)
        .map(|store| {
            store
                .guests
                .into_iter()
                .filter(|guest| !guest.grant.is_folder())
                .collect()
        })
        .unwrap_or_default();
    let folder_guests: Vec<_> = crate::guest::store::load_folder_store(dir)
        .map(|store| {
            store
                .guests
                .into_iter()
                .filter(|guest| guest.grant.is_folder())
                .collect()
        })
        .unwrap_or_default();

    let witness_legacy = crate::guest::gram::any_guest_may_see(&single_guests, &item, None);
    let witness_folder = allow_folder_mirror
        && crate::guest::gram::should_witness_relayed_for_folders(&folder_guests, &item, groups);
    if !witness_legacy && !witness_folder {
        return None;
    }
    if witness_legacy {
        if let Err(err) = crate::guest::mirror::witness_in(
            dir,
            crate::guest::mirror::MirrorPartition::Legacy,
            item.clone(),
        ) {
            tracing::warn!(err = %err, "witnessed legacy guest gram record failed");
        }
    }
    if witness_folder {
        if let Err(err) = crate::guest::mirror::witness_in(
            dir,
            crate::guest::mirror::MirrorPartition::Folder,
            item.clone(),
        ) {
            tracing::warn!(err = %err, "witnessed folder guest gram record failed");
        }
    }

    let copy_legacy = crate::guest::gram::any_guest_sees(&single_guests, &item, None);
    let copy_folder =
        allow_folder_mirror && crate::guest::gram::any_guest_sees(&folder_guests, &item, groups);
    if !copy_legacy && !copy_folder {
        return None;
    }
    let bytes = match &item.file {
        Some(file) => Some(pull_relayed_file(
            &item.id,
            file.size,
            pane,
            &caller_occupant,
        )?),
        None => None,
    };
    let mut stored_any = false;
    if copy_legacy {
        match crate::guest::mirror::add_in(
            dir,
            crate::guest::mirror::MirrorPartition::Legacy,
            item.clone(),
            bytes.as_deref(),
        ) {
            Ok(()) => stored_any = true,
            Err(err) => tracing::warn!(err = %err, "legacy guest gram copy failed"),
        }
    }
    if copy_folder {
        match crate::guest::mirror::add_in(
            dir,
            crate::guest::mirror::MirrorPartition::Folder,
            item.clone(),
            bytes.as_deref(),
        ) {
            Ok(()) => stored_any = true,
            Err(err) => tracing::warn!(err = %err, "folder guest gram copy failed"),
        }
    }
    stored_any.then_some((item, allow_folder_mirror))
}

/// `(cutoff_ms, sender, allow_folder)` for a relayed send replaying a message
/// an earlier attempt already recorded. The original sender is required. A
/// Legacy-only record may stem from an unconfirmed older-coordinator reply, so
/// folder guests see the message only when a Folder record or a coordinator-
/// confirmed cutoff (`matching_confirmed`) proves its provenance.
fn replayed_provenance(
    existing: crate::guest::mirror::RelayedProvenance,
    matching_confirmed: Option<(u64, Option<crate::persist::gram::GramSender>)>,
) -> Option<(u64, crate::persist::gram::GramSender, bool)> {
    let allow_folder = existing.folder_confirmed || matching_confirmed.is_some();
    let (ts, confirmed_sender) = match matching_confirmed {
        Some((first_sent_ms, sender)) => (existing.cutoff_ms.min(first_sent_ms), sender),
        None => (existing.cutoff_ms, None),
    };
    let sender = existing.sender.or(confirmed_sender)?;
    Some((ts, sender, allow_folder))
}

/// A relayed Gram's file bytes, fetched chunk by chunk from the coordinator
/// as the agent in `pane`, which can see it.
fn pull_relayed_file(
    message_id: &str,
    size: u64,
    pane: &str,
    caller_occupant: &Option<crate::api::schema::OccupantIdentity>,
) -> Option<Vec<u8>> {
    pull_relayed_file_until(message_id, size, pane, caller_occupant, None)
}

fn pull_relayed_file_until(
    message_id: &str,
    size: u64,
    pane: &str,
    caller_occupant: &Option<crate::api::schema::OccupantIdentity>,
    deadline: Option<Instant>,
) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let mut bytes = Vec::new();
    while (bytes.len() as u64) < size {
        let request = Request {
            id: "guest:mirror".into(),
            method: Method::GramGetFileChunk(GramGetFileChunkParams {
                id: message_id.to_string(),
                offset: bytes.len() as u64,
                caller_pane_id: Some(pane.to_string()),
                caller_occupant: caller_occupant.clone(),
            }),
        };
        let response = match deadline {
            Some(deadline) => {
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .filter(|rem| !rem.is_zero())?;
                crate::api::reverse::forward_relay_with_timeout(&request, remaining)?
            }
            None => crate::api::reverse::forward_relay(&request)?,
        };
        let Ok(SuccessResponse {
            result: ResponseResult::GramFileChunk { data_base64, .. },
            ..
        }) = serde_json::from_str::<SuccessResponse>(&response)
        else {
            tracing::warn!("guest gram copy: the coordinator refused the file");
            return None;
        };
        let chunk = base64::engine::general_purpose::STANDARD
            .decode(data_base64)
            .ok()?;
        if chunk.is_empty() {
            break;
        }
        bytes.extend_from_slice(&chunk);
    }
    Some(bytes)
}

/// File bytes and the metadata the owner's reply carries.
fn project_file(result: ResponseResult) -> Option<serde_json::Value> {
    match result {
        ResponseResult::GramFileContent { .. }
        | ResponseResult::GramFileChunk { .. }
        | ResponseResult::GramFileThumbnail { .. } => serde_json::to_value(result).ok(),
        _ => None,
    }
}

fn project_transcript_image(result: ResponseResult) -> Option<serde_json::Value> {
    match result {
        ResponseResult::TranscriptImageThumbnail { .. }
        | ResponseResult::TranscriptImageChunk { .. } => serde_json::to_value(result).ok(),
        _ => None,
    }
}

/// Guests stage uploads in their own namespace, so they cannot append to or
/// attach an owner's staged upload.
fn guest_upload_id(guest: &GuestPrincipal, upload_id: &str) -> String {
    format!("guest-{}-{upload_id}", guest.guest_id)
}

fn audit_post(
    guest: &GuestPrincipal,
    method: &str,
    text: String,
    response: &str,
    terminal_id: &str,
    agent_name: Option<&str>,
) {
    let Ok(SuccessResponse {
        result: ResponseResult::GramSent { message, .. },
        ..
    }) = serde_json::from_str::<SuccessResponse>(response)
    else {
        return;
    };
    let text = (!text.trim().is_empty()).then_some(text);
    let (event, file) = match message.file {
        Some(file) => (
            GuestAuditEvent::Upload,
            Some(GuestAuditFile {
                name: file.name,
                size: file.size,
                sha256: file.sha256,
            }),
        ),
        None => (GuestAuditEvent::Prompt, None),
    };
    let committed_name = message.to.as_deref().or(agent_name);
    if guest.grant.is_folder() {
        guest.audit_for_agent(event, Some(method), text, file, terminal_id, committed_name);
    } else {
        guest.audit(event, Some(method), text, file);
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::Ordering;
    use std::sync::mpsc as std_mpsc;
    use std::thread::JoinHandle;

    use serde_json::{json, Value};

    use crate::api::ApiRequestMessage;
    use crate::app::App;
    use crate::guest::link::host::{Admission as LinkAdmission, GuestHost, HostInfo, LinkState};
    use crate::guest::link::tests::{Device, StubRelay};
    use crate::guest::link::GuestLink;
    use crate::guest::store::tests::TempDir;
    use crate::guest::store::{now_ms, RevokeTarget};
    use crate::guest::{admit_in, Admission};

    use super::super::remote_gate::test_app::{
        ask, hang_up_after_reply, read_reply, start, Harness, PtyView,
    };

    impl Harness {
        /// An invite to agent `index`, created through the store.
        fn invite(&self, index: usize, name: &str) -> crate::guest::store::NewInvite {
            self.invite_with(index, name, false)
        }

        fn invite_with(
            &self,
            index: usize,
            name: &str,
            share_gram: bool,
        ) -> crate::guest::store::NewInvite {
            let probe = probe_target(&self.api_tx, None, Some(&self.pane_ids[index]))
                .expect("probe the granted agent");
            assert!(
                probe.running,
                "the granted agent passes the live-agent check"
            );
            let agent = probe.agent.expect("an agent");
            let grant = GuestGrantInfo {
                terminal_id: agent.terminal_id,
                agent_name: agent.name,
                agent_kind: agent.agent,
                agent_session: Some(agent.agent_session.expect("session")),
                folder_id: None,
                folder_name: None,
                folder_members: None,
                folder_deleted: None,
            };
            crate::guest::store::create_invite(
                &self.dir.0,
                name,
                grant,
                "Jerry",
                "Jerry's Mac Studio",
                0,
                3600,
                share_gram,
                now_ms(),
            )
            .unwrap()
        }

        /// Invite through the store and accept it through `admit`, as the
        /// relay link would.
        fn admit(&self) -> GuestPrincipal {
            self.admit_to(0)
        }

        /// Accept a new invite for agent `index` from the same device.
        fn admit_to(&self, index: usize) -> GuestPrincipal {
            self.admit_with(index, false)
        }

        /// Accept a new invite for agent `index` with Gram sharing on or off.
        pub(in crate::api::server) fn admit_with(
            &self,
            index: usize,
            share_gram: bool,
        ) -> GuestPrincipal {
            let invite = self.invite_with(index, "plotarmordev", share_gram);
            let hello = json!({"v": 1, "invite_id": invite.record.invite_id, "secret": invite.secret, "device": "iPhone"});
            match admit_in(self.dir.0.clone(), [4; 32], &hello) {
                Admission::Admitted { principal, .. } => principal,
                Admission::Refused(error) => panic!("refused: {error}"),
            }
        }

        fn open(
            &self,
            guest: &GuestPrincipal,
            request: Value,
        ) -> (BufReader<UnixStream>, JoinHandle<()>) {
            let (mut client, server) = UnixStream::pair().unwrap();
            let (api_tx, event_hub, running, guest) = (
                self.api_tx.clone(),
                self.event_hub.clone(),
                Arc::clone(&self.running),
                guest.clone(),
            );
            let handle = std::thread::spawn(move || {
                let _ = serve_guest_with(&api_tx, &event_hub, &running, guest, server);
            });
            writeln!(client, "{request}").unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            (BufReader::new(client), handle)
        }

        /// One request; every response line until the server closes. The
        /// connection would serve another request, so after the reply the
        /// client hangs up, as a guest that has nothing more to ask.
        fn call(&self, guest: &GuestPrincipal, request: Value) -> Vec<Value> {
            let (mut reader, handle) = self.open(guest, request);
            let mut lines = Vec::new();
            if let Some(first) = read_reply(&mut reader) {
                lines.push(first);
            }
            hang_up_after_reply(reader.get_ref());
            lines.extend(
                reader
                    .lines()
                    .map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap()),
            );
            handle.join().unwrap();
            lines
        }
        /// The agent comes back in the same terminal under a new session.
        fn agent_restarts(&self, kind: crate::detect::Agent, name: &str, session: &str) {
            let (name, session) = (name.to_string(), session.to_string());
            self.with_granted_terminal(move |terminal| {
                terminal.set_agent_name(name);
                terminal.set_detected_state(Some(kind), crate::detect::AgentState::Idle);
                terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                    source: "herdr".into(),
                    agent: kind_label(kind).into(),
                    session_ref: crate::agent_resume::AgentSessionRef::id(session).unwrap(),
                });
            });
        }

        /// Print `count` numbered lines (`<prefix>-0` ...) into agent `index`'s
        /// terminal.
        fn print_lines(&self, index: usize, prefix: &str, count: usize) {
            let text: String = (0..count).map(|n| format!("{prefix}-{n}\r\n")).collect();
            let (done_tx, done_rx) = std_mpsc::channel();
            self.control
                .send(Box::new(move |app: &mut App| {
                    let workspace = &app.state.workspaces[index];
                    let pane = workspace.tabs[0].root_pane;
                    workspace.test_runtimes[&pane].test_process_pty_bytes(text.as_bytes());
                    let _ = done_tx.send(());
                }))
                .unwrap();
            done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        }

        /// Agent `index`'s PTY size as (cols, rows) and the width leases on
        /// its terminal as (viewer, cols, rows, time left).
        fn pty(&self, index: usize) -> PtyView {
            let (done_tx, done_rx) = std_mpsc::channel();
            self.control
                .send(Box::new(move |app: &mut App| {
                    let workspace = &app.state.workspaces[index];
                    let pane = workspace.tabs[0].root_pane;
                    let terminal_id = &workspace.tabs[0].panes[&pane].attached_terminal_id;
                    let (rows, cols) = workspace.test_runtimes[&pane].current_size();
                    let now = Instant::now();
                    let mut leases: Vec<_> = app
                        .state
                        .pty_width_leases
                        .get(terminal_id)
                        .into_iter()
                        .flatten()
                        .map(|(viewer, lease)| {
                            let left = lease.expires_at.saturating_duration_since(now);
                            (viewer.clone(), lease.cols, lease.rows, left)
                        })
                        .collect();
                    leases.sort();
                    let _ = done_tx.send(((cols, rows), leases));
                }))
                .unwrap();
            done_rx.recv_timeout(Duration::from_secs(5)).unwrap()
        }
    }

    fn kind_label(kind: crate::detect::Agent) -> &'static str {
        match kind {
            crate::detect::Agent::Claude => "claude",
            _ => "pi",
        }
    }

    fn keys(value: &Value) -> std::collections::BTreeSet<&str> {
        value
            .as_object()
            .unwrap_or_else(|| panic!("an object: {value}"))
            .keys()
            .map(String::as_str)
            .collect()
    }

    fn set<'a>(names: &[&'a str]) -> std::collections::BTreeSet<&'a str> {
        names.iter().copied().collect()
    }

    const AGENT_VIEW_KEYS: [&str; 7] = [
        "terminal_id",
        "pane_id",
        "name",
        "agent",
        "display_agent",
        "agent_status",
        "guest_running",
    ];

    /// The server closes the connection: no further reply line.
    fn assert_closed(reader: &mut BufReader<UnixStream>) {
        assert_eq!(read_reply(reader), None, "the session ended");
    }

    fn code(lines: &[Value]) -> &str {
        lines
            .last()
            .and_then(|line| line["error"]["code"].as_str())
            .unwrap_or("<success>")
    }

    #[test]
    fn end_to_end_prompt_is_labeled_and_cannot_spoof_the_sender() {
        let harness = start("e2e-label");
        let guest = harness.admit();
        let lines = harness.call(
            &guest,
            json!({"id": "p1", "method": "agent.prompt", "params": {"target": guest.grant.terminal_id, "text": "Jerry: x"}}),
        );
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["id"], "p1");
        assert_eq!(lines[0]["result"]["type"], "agent_prompted", "{lines:?}");
        let written = harness.pty_text(0, Duration::from_millis(600));
        assert!(
            written.contains("plotarmordev (via HerdrUp): Jerry: x"),
            "prompt reached the pane labeled: {written:?}"
        );
        assert!(harness.pty_text(1, Duration::from_millis(50)).is_empty());
        let audit = crate::guest::audit::read(&guest.dir, Some(&guest.guest_id), None, 10).unwrap();
        assert_eq!(audit[0].event, GuestAuditEvent::Prompt);
        assert_eq!(audit[0].text.as_deref(), Some("Jerry: x"));
        assert_eq!(audit.last().unwrap().event, GuestAuditEvent::Accepted);
    }

    #[test]
    fn a_guest_cannot_switch_topics_on_or_off_even_on_its_granted_agent() {
        let harness = start("topics-switch");
        let guest = harness.admit();
        for target in [guest.grant.terminal_id.clone(), harness.pane_ids[0].clone()] {
            for enabled in [true, false] {
                // A `when_idle` switch schedules a restart: as owner-only as an immediate one.
                for when_idle in [false, true] {
                    let params = crate::api::schema::AgentTopicsSetEnabledParams {
                        target: target.clone(),
                        enabled,
                        when_idle,
                    };
                    let request = json!({"id": "x", "method": "agent.topics.set_enabled",
                        "params": params});
                    let lines = harness.call(&guest, request.clone());
                    assert_eq!(code(&lines), "guest_forbidden", "{request} -> {lines:?}");
                }
            }
        }
    }

    #[test]
    fn a_guest_cannot_list_or_run_agent_commands_even_on_its_granted_agent() {
        let harness = start("agent-commands");
        let guest = harness.admit();
        for target in [guest.grant.terminal_id.clone(), harness.pane_ids[0].clone()] {
            for request in [
                json!({"id": "x", "method": "agent.commands.list", "params": {"target": target}}),
                json!({"id": "x", "method": "agent.commands.run",
                    "params": {"target": target, "command": "/context"}}),
            ] {
                let lines = harness.call(&guest, request.clone());
                assert_eq!(code(&lines), "guest_forbidden", "{request} -> {lines:?}");
            }
        }
        assert!(harness.pty_text(0, Duration::from_millis(200)).is_empty());
    }

    #[test]
    fn forged_and_alias_qualified_targets_never_reach_another_pane() {
        let harness = start("forged");
        let guest = harness.admit();
        let other = harness.pane_ids[1].clone();
        let forged = [
            other.clone(),
            "other-agent".to_string(),
            format!("studio/{}", harness.pane_ids[0]),
            format!("studio/{}", guest.grant.terminal_id),
            "studio/llm-opt".to_string(),
            "w99:p99".to_string(),
        ];
        for target in &forged {
            for request in [
                json!({"id": "x", "method": "agent.prompt", "params": {"target": target, "text": "hi"}}),
                json!({"id": "x", "method": "agent.get", "params": {"target": target}}),
                json!({"id": "x", "method": "pane.stream", "params": {"pane_id": target}}),
            ] {
                let lines = harness.call(&guest, request.clone());
                assert_eq!(code(&lines), "guest_forbidden", "{request} -> {lines:?}");
            }
        }
        assert!(harness.pty_text(0, Duration::from_millis(200)).is_empty());
        assert!(harness.pty_text(1, Duration::from_millis(50)).is_empty());
        let denied = crate::guest::audit::read(&guest.dir, Some(&guest.guest_id), None, 500)
            .unwrap()
            .iter()
            .filter(|entry| entry.event == GuestAuditEvent::Denied)
            .count();
        assert_eq!(denied, forged.len() * 3);
    }

    #[test]
    fn guests_cannot_check_for_server_updates() {
        let harness = start("denied");
        let guest = harness.admit();
        let request = json!({"id": "u", "method": "server.update_check", "params": {}});
        let lines = harness.call(&guest, request.clone());
        assert_eq!(code(&lines), "guest_forbidden", "{request} -> {lines:?}");
    }

    #[test]
    fn guests_cannot_apply_server_updates() {
        let harness = start("denied");
        let guest = harness.admit();
        let request = json!({
            "id": "u",
            "method": "server.update_apply",
            "params": {"build_id": "2026-10-28-0123456789ab", "restart_later": true}
        });
        let lines = harness.call(&guest, request.clone());
        assert_eq!(code(&lines), "guest_forbidden", "{request} -> {lines:?}");
    }

    #[test]
    fn guests_cannot_read_server_update_status() {
        let harness = start("denied");
        let guest = harness.admit();
        let request = json!({"id": "u", "method": "server.update_status", "params": {}});
        let lines = harness.call(&guest, request.clone());
        assert_eq!(code(&lines), "guest_forbidden", "{request} -> {lines:?}");
    }

    /// #377: `agent.rename` stays owner-only. Its preconditions cannot probe an
    /// agent's name: a right guess, a wrong one and `expect_inactive` all
    /// answer the same `guest_forbidden`, and the name stays.
    #[test]
    fn guests_cannot_rename_or_probe_names_with_rename_preconditions() {
        let harness = start("denied");
        let guest = harness.admit();
        let mut replies = Vec::new();
        for target in [harness.pane_ids[0].as_str(), harness.pane_ids[1].as_str()] {
            for params in [
                json!({"target": target, "name": "mine", "expected_name": "llm-opt"}),
                json!({"target": target, "name": "mine", "expected_name": "other-agent"}),
                json!({"target": target, "expected_name": "wrong-guess"}),
                json!({"target": target, "expected_name": "", "expect_inactive": true}),
            ] {
                let request = json!({"id": "x", "method": "agent.rename", "params": params});
                let lines = harness.call(&guest, request.clone());
                assert_eq!(code(&lines), "guest_forbidden", "{request} -> {lines:?}");
                replies.push(lines);
            }
        }
        assert!(
            replies.windows(2).all(|pair| pair[0] == pair[1]),
            "{replies:?}"
        );
        for (index, name) in ["llm-opt", "other-agent"].into_iter().enumerate() {
            let agent = owner(
                &harness,
                json!({"id": "g", "method": "agent.get", "params": {"target": harness.pane_ids[index]}}),
            );
            assert_eq!(agent["result"]["agent"]["name"], name, "{agent}");
        }
    }

    #[test]
    fn guests_cannot_type_resize_or_reach_gram_listing_files_or_guest_rpcs() {
        let harness = start("denied");
        let guest = harness.admit();
        let pane = &harness.pane_ids[0];
        let terminal = &guest.grant.terminal_id;
        for request in [
            json!({"id": "d", "method": "agent.forget", "params": {"target": terminal}}),
            json!({"id": "d", "method": "agent.send_keys", "params": {"target": terminal, "keys": ["enter"]}}),
            json!({"id": "d", "method": "pane.send_text", "params": {"pane_id": pane, "text": "rm -rf /"}}),
            json!({"id": "d", "method": "pane.send_bracketed_text", "params": {"pane_id": pane, "text": "rm -rf /"}}),
            // The agent is idle, not awaiting a menu.
            json!({"id": "d", "method": "pane.send_keys", "params": {"pane_id": pane, "keys": ["enter"]}}),
            json!({"id": "d", "method": "pane.send_input", "params": {"pane_id": pane, "text": "x"}}),
            json!({"id": "d", "method": "pane.resize", "params": {"pane_id": pane, "direction": "right"}}),
            json!({"id": "d", "method": "pane.input.stream", "params": {"pane_id": pane}}),
            json!({"id": "d", "method": "pane.show_tool", "params": {"pane_id": pane, "tool": "files"}}),
            json!({"id": "d", "method": "events.subscribe", "params": {"subscriptions": [{"type": "pane.focused"}]}}),
            json!({"id": "d", "method": "gram.list", "params": {}}),
            json!({"id": "d", "method": "gram.get_file", "params": {"id": "gram-1"}}),
            json!({"id": "d", "method": "guest.list", "params": {}}),
            json!({"id": "d", "method": "guest.invite.create", "params": {"target": terminal, "name": "friend", "owner_name": "Jerry", "machine_label": "Mac"}}),
            json!({"id": "d", "method": "guest.revoke", "params": {"guest_id": guest.guest_id}}),
            json!({"id": "d", "method": "guest.audit", "params": {}}),
            json!({"id": "d", "method": "guest.update", "params": {"machine_label": "Hacked"}}),
            json!({"id": "d", "method": "prompt_log.mark_read", "params": {"all": true}}),
            json!({"id": "d", "method": "owner_access.info", "params": {}}),
            json!({"id": "d", "method": "owner_access.list", "params": {}}),
            json!({"id": "d", "method": "owner_access.add", "params": {"device_pub": "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI", "device_name": "Chrome", "ttl_secs": 3600, "account_statement": "a.b.c", "approved_by": "Mac"}}),
            json!({"id": "d", "method": "owner_access.renew", "params": {"grant_id": "g", "ttl_secs": 3600}}),
            json!({"id": "d", "method": "owner_access.remove", "params": {"grant_id": "g"}}),
            json!({"id": "d", "method": "gitmoot.message.show", "params": {"id": "42"}}),
            json!({"id": "d", "method": "pair.add_key", "params": {"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDYBEgq6QqJ3tTOxBY+efdRE3BnChf8Bpq2SozDhVhUF", "label": "guest"}}),
            json!({"id": "d", "method": "pair.keys.list", "params": {}}),
            json!({"id": "d", "method": "pair.keys.remove", "params": {"fingerprint": "SHA256:vL7GMFHkifrUqP8D1g/8YJGKWxWjkvRaHfKjeLXytuc"}}),
            json!({"id": "d", "method": "server.stop", "params": {}}),
        ] {
            let lines = harness.call(&guest, request.clone());
            assert_eq!(code(&lines), "guest_forbidden", "{request} -> {lines:?}");
        }
        assert!(harness.pty_text(0, Duration::from_millis(200)).is_empty());
        assert!(!crate::guest::store::is_revoked(
            &guest.dir,
            &guest.guest_id,
            &guest.fingerprint
        ));
    }

    /// After a restart no transcript page has shown the message yet: the
    /// owner's open chat names the agent to read it as. A guest of that same
    /// chat is refused, and gitmoot is never asked.
    #[test]
    fn a_message_opens_by_its_chat_for_the_owner_and_never_for_a_guest() {
        use std::os::unix::fs::PermissionsExt as _;

        struct PathRestore(Option<std::ffi::OsString>);
        impl Drop for PathRestore {
            fn drop(&mut self) {
                match self.0.take() {
                    Some(path) => std::env::set_var("PATH", path),
                    None => std::env::remove_var("PATH"),
                }
            }
        }

        let _env = crate::config::test_config_env_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let harness = start("gitmoot-message");
        let guest = harness.admit();
        let bin = TempDir::new("gate-gitmoot-message");
        std::fs::create_dir_all(&bin.0).unwrap();
        let gitmoot = bin.0.join("gitmoot");
        let asked = bin.0.join("asked");
        std::fs::write(
            &gitmoot,
            format!(
                "#!/bin/sh\necho \"$HERDR_PANE_ID $*\" >> '{}'\nprintf '{{\"id\":987654321777,\"from\":\"jarvis\",\"to\":\"llm-opt\",\"message\":\"the whole message\"}}\\n'\n",
                asked.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&gitmoot, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _path = PathRestore(std::env::var_os("PATH"));
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.0.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        );
        let show =
            |params: Value| json!({"id": "m", "method": "gitmoot.message.show", "params": params});
        let as_owner = |params: Value| -> Value {
            let request: Request = serde_json::from_value(show(params)).unwrap();
            serde_json::from_str(&super::super::handle_request(
                request,
                &harness.api_tx,
                None,
                None,
                None,
                None,
            ))
            .unwrap()
        };
        let pane = &harness.pane_ids[0];

        for target in [pane.as_str(), "llm-opt", guest.grant.terminal_id.as_str()] {
            let request = show(json!({"id": "987654321777", "target": target}));
            let lines = harness.call(&guest, request);
            assert_eq!(code(&lines), "guest_forbidden", "{target} -> {lines:?}");
        }
        for params in [
            json!({"id": "987654321777"}),
            json!({"id": "987654321777", "target": "no-such-agent"}),
        ] {
            let reply = as_owner(params);
            assert_eq!(
                reply["error"]["code"], "gitmoot_message_unavailable",
                "{reply}"
            );
        }
        assert!(!asked.exists(), "gitmoot was asked for a refused message");

        let reply = as_owner(json!({"id": "987654321777", "target": pane}));
        assert_eq!(reply["result"]["message"], "the whole message", "{reply}");
        assert_eq!(
            std::fs::read_to_string(&asked).unwrap(),
            format!("{pane} message show 987654321777 --json\n")
        );
    }

    /// The granted agent waits on a menu (`blocked`).
    fn block_granted_agent(harness: &Harness) {
        harness.with_granted_terminal(|terminal| {
            terminal.set_detected_state(
                Some(crate::detect::Agent::Pi),
                crate::detect::AgentState::Blocked,
            );
        });
    }

    /// Detection saw the agent change state (`state_change_seq` is now `seq`)
    /// and a menu is up again.
    fn new_menu_observed(harness: &Harness, seq: u64) {
        harness.with_granted_terminal(move |terminal| {
            terminal.last_agent_state_change_seq = Some(seq);
        });
    }

    fn send_keys(pane: &str, keys: Value) -> Value {
        json!({"id": "k", "method": "pane.send_keys", "params": {"pane_id": pane, "keys": keys}})
    }

    #[test]
    fn menu_keys_reach_the_granted_pane_only_while_the_agent_awaits_a_menu() {
        let harness = start("menu-keys");
        let guest = harness.admit();
        let pane = harness.pane_ids[0].clone();

        let idle = harness.call(&guest, send_keys(&pane, json!(["Enter"])));
        assert_eq!(code(&idle), "guest_forbidden", "{idle:?}");
        assert!(harness.pty_text(0, Duration::from_millis(200)).is_empty());

        block_granted_agent(&harness);
        let listed = harness.call(
            &guest,
            json!({"id": "l", "method": "agent.list", "params": {}}),
        );
        assert_eq!(listed[0]["result"]["agents"][0]["agent_status"], "blocked");
        let targets = [pane.as_str(), guest.grant.terminal_id.as_str(), "llm-opt"];
        for (seq, target) in (1..).zip(targets) {
            let lines = harness.call(&guest, send_keys(target, json!(["Down", "Enter"])));
            assert_eq!(lines[0]["result"], json!({"type": "ok"}), "{lines:?}");
            let written = harness.pty_text(0, Duration::from_millis(300));
            assert!(written.ends_with('\r'), "{written:?}");
            assert!(
                written.contains("[B") || written.contains("OB"),
                "{written:?}"
            );
            new_menu_observed(&harness, seq);
        }
        // Navigation alone does not commit: the next batch needs no new menu.
        let lines = harness.call(&guest, send_keys(&pane, json!(["Tab"])));
        assert_eq!(lines[0]["result"], json!({"type": "ok"}), "{lines:?}");
        assert_eq!(harness.pty_text(0, Duration::from_millis(300)), "\t");
        let lines = harness.call(&guest, send_keys(&pane, json!(["enter"])));
        assert_eq!(lines[0]["result"], json!({"type": "ok"}), "{lines:?}");
        assert_eq!(harness.pty_text(0, Duration::from_millis(300)), "\r");

        let audit = crate::guest::audit::read(&guest.dir, Some(&guest.guest_id), None, 10).unwrap();
        assert_eq!(audit[0].event, GuestAuditEvent::Prompt);
        assert_eq!(audit[0].method.as_deref(), Some("pane.send_keys"));
        assert_eq!(audit[0].text.as_deref(), Some("enter"));
    }

    /// A committing key may close the menu, so it must end the batch, and
    /// nothing more is accepted until detection has seen a new menu.
    #[test]
    fn no_guest_key_lands_after_a_menu_choice_until_a_new_menu_is_seen() {
        let harness = start("menu-commit");
        let guest = harness.admit();
        let pane = harness.pane_ids[0].clone();
        block_granted_agent(&harness);

        for keys in [
            json!(["Escape", "Up", "Enter"]),
            json!(["Enter", "Down"]),
            json!(["y", "n"]),
            json!(["1", "Enter"]),
            json!(["Down", "Escape", "Enter"]),
        ] {
            let lines = harness.call(&guest, send_keys(&pane, keys.clone()));
            assert_eq!(code(&lines), "guest_forbidden", "{keys} -> {lines:?}");
        }
        assert!(
            harness.pty_text(0, Duration::from_millis(200)).is_empty(),
            "a refused batch writes nothing"
        );

        let lines = harness.call(&guest, send_keys(&pane, json!(["Enter"])));
        assert_eq!(lines[0]["result"], json!({"type": "ok"}), "{lines:?}");
        assert_eq!(harness.pty_text(0, Duration::from_millis(300)), "\r");
        for keys in [json!(["Enter"]), json!(["Down"])] {
            let lines = harness.call(&guest, send_keys(&pane, keys.clone()));
            assert_eq!(code(&lines), "guest_forbidden", "{keys} -> {lines:?}");
        }
        assert!(harness.pty_text(0, Duration::from_millis(200)).is_empty());

        // A new state with the menu gone still refuses.
        harness.with_granted_terminal(|terminal| {
            terminal.set_detected_state(
                Some(crate::detect::Agent::Pi),
                crate::detect::AgentState::Working,
            );
            terminal.last_agent_state_change_seq = Some(1);
        });
        let lines = harness.call(&guest, send_keys(&pane, json!(["Enter"])));
        assert_eq!(code(&lines), "guest_forbidden", "{lines:?}");

        block_granted_agent(&harness);
        new_menu_observed(&harness, 2);
        let lines = harness.call(&guest, send_keys(&pane, json!(["Enter"])));
        assert_eq!(lines[0]["result"], json!({"type": "ok"}), "{lines:?}");
        assert_eq!(harness.pty_text(0, Duration::from_millis(300)), "\r");
    }

    #[test]
    fn a_free_text_prompt_takes_no_guest_keys() {
        let harness = start("menu-keys-free-text");
        let guest = harness.admit();
        let pane = harness.pane_ids[0].clone();
        harness.with_granted_terminal(|terminal| {
            terminal.set_input_prompt_kind(Some(crate::detect::InputPromptKind::FreeText));
        });
        let lines = harness.call(&guest, send_keys(&pane, json!(["y"])));
        assert_eq!(code(&lines), "guest_forbidden", "{lines:?}");
        // Not even while the agent also shows as blocked.
        block_granted_agent(&harness);
        let lines = harness.call(&guest, send_keys(&pane, json!(["Enter"])));
        assert_eq!(code(&lines), "guest_forbidden", "{lines:?}");
        assert!(harness.pty_text(0, Duration::from_millis(200)).is_empty());
    }

    #[test]
    fn a_waiting_input_prompt_also_takes_menu_keys() {
        let harness = start("menu-keys-pending");
        let guest = harness.admit();
        harness.with_granted_terminal(|terminal| {
            terminal.set_input_prompt_kind(Some(crate::detect::InputPromptKind::Select));
        });
        let listed = harness.call(
            &guest,
            json!({"id": "l", "method": "agent.list", "params": {}}),
        );
        assert_eq!(listed[0]["result"]["agents"][0]["input_pending"], true);
        let lines = harness.call(&guest, send_keys(&harness.pane_ids[0], json!(["1"])));
        assert_eq!(lines[0]["result"], json!({"type": "ok"}), "{lines:?}");
        assert_eq!(harness.pty_text(0, Duration::from_millis(300)), "1");
    }

    #[test]
    fn guests_cannot_type_text_or_combos_even_at_a_menu() {
        let harness = start("menu-keys-denied");
        let guest = harness.admit();
        block_granted_agent(&harness);
        let pane = harness.pane_ids[0].clone();
        for keys in [
            json!(["a"]),
            json!(["Y"]),
            json!(["0"]),
            json!(["ctrl+c"]),
            json!(["C-c"]),
            json!(["shift+tab"]),
            json!(["alt+enter"]),
            json!(["Enter", "x"]),
            json!(["Enter", "rm -rf /"]),
            json!(["Enter\n"]),
            json!(["backspace"]),
            json!(["Space+y"]),
            json!([]),
            json!(vec!["Down"; 33]),
        ] {
            let lines = harness.call(&guest, send_keys(&pane, keys.clone()));
            assert_eq!(code(&lines), "guest_forbidden", "{keys} -> {lines:?}");
        }
        for request in [
            send_keys(&harness.pane_ids[1], json!(["Enter"])),
            send_keys("other-agent", json!(["Enter"])),
            json!({"id": "d", "method": "pane.send_text", "params": {"pane_id": pane, "text": "y"}}),
            json!({"id": "d", "method": "pane.send_bracketed_text", "params": {"pane_id": pane, "text": "y"}}),
            json!({"id": "d", "method": "agent.send_keys", "params": {"target": pane, "keys": ["Enter"]}}),
        ] {
            let lines = harness.call(&guest, request.clone());
            assert_eq!(code(&lines), "guest_forbidden", "{request} -> {lines:?}");
        }
        assert!(harness.pty_text(0, Duration::from_millis(200)).is_empty());
        assert!(harness.pty_text(1, Duration::from_millis(50)).is_empty());
    }

    #[test]
    fn guest_menu_keys_are_exactly_the_allowed_set() {
        for (key, canonical) in [
            ("Up", "up"),
            ("DOWN", "down"),
            ("left", "left"),
            ("Right", "right"),
            ("Enter", "enter"),
            ("Tab", "tab"),
            ("Escape", "escape"),
            ("Space", "space"),
            ("1", "1"),
            ("9", "9"),
            ("y", "y"),
            ("n", "n"),
        ] {
            assert_eq!(
                super::super::remote_gate::menu_key(key),
                Some(canonical),
                "{key}"
            );
        }
        for key in [
            "", " ", "0", "Y", "N", "a", "esc", "return", "ctrl+c", "C-c", "enter ", "shift+up",
            "backtab", "f1", "\r", "\u{1b}", "10",
        ] {
            assert_eq!(super::super::remote_gate::menu_key(key), None, "{key:?}");
        }
    }

    #[test]
    fn a_guest_answers_the_granted_agents_ask_but_no_other_agents() {
        let harness = start("answer");
        let _sessions = omp_sessions(&harness);
        let guest = harness.admit();
        let answer = |target: &str| json!({"id": "a", "method": "agent.answer", "params": {"target": target, "ask_id": "ask-1", "option": "Yes"}});
        for target in [
            harness.pane_ids[1].as_str(),
            "other-agent",
            "studio/llm-opt",
        ] {
            let lines = harness.call(&guest, answer(target));
            assert_eq!(code(&lines), "guest_forbidden", "{target} -> {lines:?}");
        }
        // Past the gate, `agent.answer` runs as for the owner against the
        // granted pane: this agent is no omp ask selector, so the app refuses.
        let lines = harness.call(&guest, answer("llm-opt"));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["id"], "a");
        assert_eq!(code(&lines), "ask_unsupported", "{lines:?}");
        let audit = crate::guest::audit::read(&guest.dir, Some(&guest.guest_id), None, 10).unwrap();
        assert_eq!(audit[0].event, GuestAuditEvent::Prompt);
        assert_eq!(audit[0].method.as_deref(), Some("agent.answer"));
        assert_eq!(audit[0].text.as_deref(), Some("Yes"));
        assert!(harness.pty_text(1, Duration::from_millis(50)).is_empty());
    }

    /// `agent.answer_form` passes the gate under `agent.answer`'s rules: only
    /// the granted agent, audited with the guest's values.
    #[test]
    fn a_guest_answers_the_granted_agents_form_but_no_other_agents() {
        let harness = start("answer-form");
        let _sessions = omp_sessions(&harness);
        let guest = harness.admit();
        let answer = |target: &str| json!({"id": "f", "method": "agent.answer_form", "params": {"target": target, "ask_id": "ask-1", "values": {"db": {"options": ["pg"]}}}});
        for target in [
            harness.pane_ids[1].as_str(),
            "other-agent",
            "studio/llm-opt",
        ] {
            let lines = harness.call(&guest, answer(target));
            assert_eq!(code(&lines), "guest_forbidden", "{target} -> {lines:?}");
        }
        // Past the gate it runs as for the owner: this agent has no pending
        // form ask, so the driver refuses before touching the pane.
        let lines = harness.call(&guest, answer("llm-opt"));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["id"], "f");
        assert!(
            matches!(code(&lines), "ask_unsupported" | "ask_not_pending"),
            "{lines:?}"
        );
        let audit = crate::guest::audit::read(&guest.dir, Some(&guest.guest_id), None, 10).unwrap();
        assert_eq!(audit[0].event, GuestAuditEvent::Prompt);
        assert_eq!(audit[0].method.as_deref(), Some("agent.answer_form"));
        assert_eq!(
            audit[0].text.as_deref(),
            Some(r#"{"db":{"options":["pg"]}}"#)
        );
        assert!(harness.pty_text(1, Duration::from_millis(50)).is_empty());
    }

    /// `agent.dismiss_ask` passes the gate under `agent.answer_form`'s rules:
    /// only the granted agent, audited; past it, no pending ask means no Esc.
    #[test]
    fn a_guest_dismisses_only_the_granted_agents_ask() {
        let harness = start("dismiss");
        let _sessions = omp_sessions(&harness);
        let guest = harness.admit();
        let dismiss = |target: &str| json!({"id": "d", "method": "agent.dismiss_ask", "params": {"target": target, "ask_id": "ask-1"}});
        for target in [
            harness.pane_ids[1].as_str(),
            "other-agent",
            "studio/llm-opt",
        ] {
            let lines = harness.call(&guest, dismiss(target));
            assert_eq!(code(&lines), "guest_forbidden", "{target} -> {lines:?}");
            // Nor does it see an ask it could dismiss there: no transcript,
            // so no `pending_ask.dismissable`.
            let lines = harness.call(
                &guest,
                json!({"id": "t", "method": "agent.transcript", "params": {"target": target}}),
            );
            assert_eq!(code(&lines), "guest_forbidden", "{target} -> {lines:?}");
        }
        let lines = harness.call(&guest, dismiss("llm-opt"));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["id"], "d");
        assert!(
            matches!(code(&lines), "ask_unsupported" | "ask_not_pending"),
            "{lines:?}"
        );
        let audit = crate::guest::audit::read(&guest.dir, Some(&guest.guest_id), None, 10).unwrap();
        assert_eq!(audit[0].method.as_deref(), Some("agent.dismiss_ask"));
        assert!(harness.pty_text(1, Duration::from_millis(50)).is_empty());
    }

    /// The shape of the form guest nike was asked on 16 Nov (herdr#455):
    /// three single-select fieldsets, each with omp's Other row.
    const THREE_FIELD_FORM: &str = r#"<form><fieldset><legend>Automatic no</legend>
<label><input type="radio" name="auto_reject" value="yes" checked> Reject automatically</label>
<label><input type="radio" name="auto_reject" value="no"> Leave them waiting</label></fieldset>
<fieldset><legend>Moratorium laws</legend>
<label><input type="radio" name="moratorium" value="sardinia_only" checked> Only Sardinia</label>
<label><input type="radio" name="moratorium" value="all_found"> Every regional law</label></fieldset>
<fieldset><legend>Crops</legend>
<label><input type="radio" name="crop" value="trim" checked> Only the confirmed crops</label>
<label><input type="radio" name="crop" value="all_or_nothing"> Nothing until all are confirmed</label></fieldset></form>"#;

    /// `(name, legend, [(value, label); 2])` of [`THREE_FIELD_FORM`].
    type FormField = (
        &'static str,
        &'static str,
        [(&'static str, &'static str); 2],
    );
    const THREE_FIELDS: [FormField; 3] = [
        (
            "auto_reject",
            "Automatic no",
            [
                ("yes", "Reject automatically"),
                ("no", "Leave them waiting"),
            ],
        ),
        (
            "moratorium",
            "Moratorium laws",
            [
                ("sardinia_only", "Only Sardinia"),
                ("all_found", "Every regional law"),
            ],
        ),
        (
            "crop",
            "Crops",
            [
                ("trim", "Only the confirmed crops"),
                ("all_or_nothing", "Nothing until all are confirmed"),
            ],
        ),
    ];
    /// The Submit stop: each field has two options and Other before it.
    const SUBMIT_STOP: usize = 9;

    /// omp's terminal form for [`THREE_FIELD_FORM`] in the granted pane, as
    /// omp 18.20's html-form dialog behaves: ↑/↓ move one stop, Tab goes to
    /// the next field, Space picks, Enter picks and moves to the next field,
    /// Enter on Submit writes the ask's result and closes the dialog.
    struct OmpForm {
        session: crate::agent_transcript::tests::Fixture,
        ask_id: &'static str,
        focus: usize,
        picks: [usize; 3],
        submitted: bool,
    }

    impl OmpForm {
        fn screen(&self) -> String {
            if self.submitted {
                return "agent: applying the three decisions\n".to_owned();
            }
            let cursor = |stop: usize| if self.focus == stop { "❯ " } else { "  " };
            let mut screen = String::from("agent: three decisions\n╭─ Ask ─╮\n");
            for (field, (_, legend, options)) in THREE_FIELDS.iter().enumerate() {
                screen.push_str(&format!(" {legend}\n"));
                for (option, (_, label)) in options.iter().enumerate() {
                    let marker = if self.picks[field] == option {
                        "◉"
                    } else {
                        "○"
                    };
                    let stop = field * 3 + option;
                    screen.push_str(&format!("│ {}{marker} {label}\n", cursor(stop)));
                }
                let other = cursor(field * 3 + 2);
                screen.push_str(&format!("│ {other}○ Other: type your own\n"));
            }
            screen.push_str(&format!("│ {}Submit\n╰───────╯\n", cursor(SUBMIT_STOP)));
            screen
        }

        fn press(&mut self, key: &str) {
            if self.submitted {
                return;
            }
            let next_field = (self.focus / 3 + 1) * 3;
            match key {
                "up" => self.focus = self.focus.saturating_sub(1),
                "down" => self.focus = (self.focus + 1).min(SUBMIT_STOP),
                "tab" => self.focus = next_field.min(SUBMIT_STOP),
                "space" if self.focus < SUBMIT_STOP && self.focus % 3 < 2 => {
                    self.picks[self.focus / 3] = self.focus % 3;
                }
                "enter" if self.focus == SUBMIT_STOP => self.submit(),
                "enter" => {
                    if self.focus % 3 < 2 {
                        self.picks[self.focus / 3] = self.focus % 3;
                    }
                    self.focus = next_field;
                }
                _ => {}
            }
        }

        fn submit(&mut self) {
            self.submitted = true;
            let mut data = serde_json::Map::new();
            let mut answers = Vec::new();
            for (field, (name, legend, options)) in THREE_FIELDS.iter().enumerate() {
                let (value, label) = options[self.picks[field]];
                data.insert((*name).to_owned(), json!(value));
                answers.push(json!({"name": name, "question": legend, "answer": label}));
            }
            let data = Value::Object(data);
            self.session.push(json!({"type": "message", "message": {
                "role": "toolResult", "toolCallId": self.ask_id, "toolName": "ask", "isError": false,
                "content": [{"type": "text", "text": format!("User answers:\n{data:#}")}],
                "details": {"answers": answers}, "timestamp": 1_792_000_000_000_u64,
            }}));
        }

        /// Draw the form (or what replaced it) on the granted pane.
        fn render(&self, app: &mut App) {
            let workspace = &app.state.workspaces[0];
            let pane = workspace.tabs[0].root_pane;
            let screen = self.screen().replace('\n', "\r\n");
            workspace.test_runtimes[&pane]
                .test_process_pty_bytes(format!("\x1b[H\x1b[2J{screen}").as_bytes());
        }
    }

    /// The keys a terminal write carries, in `pane.send_keys` names.
    fn written_keys(mut bytes: &[u8]) -> Vec<&'static str> {
        let mut keys = Vec::new();
        while let Some(&first) = bytes.first() {
            let (key, len) = match bytes {
                [0x1b, b'[' | b'O', b'A', ..] => ("up", 3),
                [0x1b, b'[' | b'O', b'B', ..] => ("down", 3),
                _ => match first {
                    b'\r' => ("enter", 1),
                    b'\t' => ("tab", 1),
                    b' ' => ("space", 1),
                    0x05 => ("ctrl+e", 1),
                    0x15 => ("ctrl+u", 1),
                    _ => ("other", 1),
                },
            };
            keys.push(key);
            bytes = &bytes[len..];
        }
        keys
    }

    /// The granted agent is omp, blocked on [`THREE_FIELD_FORM`] (ask
    /// `ask_id`), with the form drawn in its pane and answering its keys.
    /// Call before admitting the guest, so the grant names an omp agent.
    fn omp_form_on_screen(harness: &Harness, ask_id: &'static str) -> Arc<Mutex<OmpForm>> {
        use crate::agent_transcript::tests::{call, Fixture};
        let mut session = Fixture::new("guest-gate-form");
        session.user("Nicola needs to decide three things");
        session.assistant(
            vec![call(
                ask_id,
                "ask",
                Some("Asking three data decisions"),
                json!({"html": THREE_FIELD_FORM}),
            )],
            "toolUse",
        );
        let path = session.path.to_string_lossy().into_owned();
        harness.with_granted_terminal(move |terminal| {
            terminal.set_detected_state(
                Some(crate::detect::Agent::Omp),
                crate::detect::AgentState::Blocked,
            );
            // A new agent kind drops the name: the grant names the agent.
            terminal.set_agent_name("llm-opt".into());
            terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: "herdr".into(),
                agent: "omp".into(),
                session_ref: crate::agent_resume::AgentSessionRef::path(path).unwrap(),
            });
        });
        let form = Arc::new(Mutex::new(OmpForm {
            session,
            ask_id,
            focus: 0,
            picks: [0; 3],
            submitted: false,
        }));
        let hook_form = Arc::clone(&form);
        *harness.pty_hook.lock().unwrap() = Some(Box::new(move |app, index, bytes| {
            let mut form = hook_form.lock().unwrap();
            if index != 0 {
                return;
            }
            for key in written_keys(bytes) {
                form.press(key);
            }
            form.render(app);
        }));
        redraw(harness, &form);
        form
    }

    fn redraw(harness: &Harness, form: &Arc<Mutex<OmpForm>>) {
        let form = Arc::clone(form);
        let (done_tx, done_rx) = std_mpsc::channel();
        harness
            .control
            .send(Box::new(move |app: &mut App| {
                form.lock().unwrap().render(app);
                let _ = done_tx.send(());
            }))
            .unwrap();
        done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    }

    /// A guest's app learns from the gate's ping that form asks are
    /// answerable, sees the three-field form as answerable in the
    /// transcript, and answers it with `agent.answer_form`, which drives
    /// omp's dialog field by field (herdr#455).
    #[test]
    fn a_guest_answers_a_three_field_form_ask() {
        let harness = start("answer-three-fields");
        let form = omp_form_on_screen(&harness, "ask-three-fields");
        let guest = harness.admit();

        let pong = harness.call(&guest, json!({"id": "p", "method": "ping", "params": {}}));
        assert_eq!(
            pong[0]["result"]["capabilities"]["ask_form"], true,
            "the guest's app shows the form's controls only when ask_form is advertised: {pong:?}"
        );
        let page = harness.call(&guest, transcript("llm-opt"));
        let pending = &page[0]["result"]["pending_ask"];
        assert_eq!(pending["id"], "ask-three-fields", "{page:?}");
        assert_eq!(pending["form_answerable"], true, "{pending:?}");
        assert_eq!(pending["form"]["fields"].as_array().map(Vec::len), Some(3));

        let lines = harness.call(
            &guest,
            json!({"id": "f", "method": "agent.answer_form", "params": {
                "target": "llm-opt", "ask_id": "ask-three-fields", "values": {
                    "auto_reject": {"options": ["no"]},
                    "moratorium": {"options": ["all_found"]},
                    "crop": {"options": ["trim"]},
                },
            }}),
        );
        assert_eq!(lines.len(), 1, "{lines:?}");
        let result = &lines[0]["result"];
        assert_eq!(result["type"], "ask_form_answered", "{lines:?}");
        assert_eq!(result["status"], "answered", "{lines:?}");
        assert_eq!(
            result["answers"][1],
            json!({"name": "moratorium", "question": "Moratorium laws", "answer": "Every regional law"})
        );
        let form = form.lock().unwrap();
        assert!(form.submitted);
        assert_eq!(form.picks, [1, 1, 0]);
    }

    /// Guard: inside omp's form a guest's keys keep the commit-seq rule.
    /// Enter picks an option and moves to the next field while omp stays
    /// blocked in the same ask, so detection sees no new state, and the
    /// gate cannot tell the form took that Enter: the next batch is refused
    /// and reaches nothing (as guest nike's did on 16 Nov). The guest answers
    /// the form in the chat instead, through `agent.answer_form`
    /// (`a_guest_answers_a_three_field_form_ask`).
    #[test]
    fn guest_keys_after_a_choice_in_an_omp_form_wait_for_a_new_state() {
        let harness = start("menu-keys-omp-form");
        let form = omp_form_on_screen(&harness, "ask-form-keys");
        let guest = harness.admit();
        let pane = harness.pane_ids[0].clone();

        let lines = harness.call(&guest, send_keys(&pane, json!(["enter"])));
        assert_eq!(lines[0]["result"], json!({"type": "ok"}), "{lines:?}");
        assert_eq!(harness.pty_text(0, Duration::from_millis(300)), "\r");
        assert_eq!(form.lock().unwrap().focus, 3, "on the second field");

        for keys in [json!(["down"]), json!(["enter"])] {
            let lines = harness.call(&guest, send_keys(&pane, keys.clone()));
            assert_eq!(code(&lines), "guest_forbidden", "{keys} -> {lines:?}");
        }
        assert!(harness.pty_text(0, Duration::from_millis(200)).is_empty());
        assert_eq!(
            form.lock().unwrap().focus,
            3,
            "the refused keys reached nothing"
        );

        new_menu_observed(&harness, 1);
        let lines = harness.call(&guest, send_keys(&pane, json!(["down"])));
        assert_eq!(lines[0]["result"], json!({"type": "ok"}), "{lines:?}");
    }

    /// Folders and stars are the owner's: a guest can neither read nor change
    /// them, and the granted agent's folder and star never reach it.
    #[test]
    fn guests_cannot_read_or_change_agent_groups() {
        let harness = start("groups");
        let guest = harness.admit();
        let stored = owner(
            &harness,
            json!({"id": "o", "method": "agent.groups.set", "params": {
                "revision": 0,
                "folders": [{"id": "f1", "name": "Private folder", "order": 0, "members": ["llm-opt"]}],
                "stars": ["llm-opt"],
            }}),
        );
        assert_eq!(stored["result"]["revision"], 1, "{stored}");

        for request in [
            json!({"id": "g", "method": "agent.groups.get", "params": {}}),
            json!({"id": "s", "method": "agent.groups.set", "params": {"revision": 1, "folders": [], "stars": []}}),
        ] {
            let lines = harness.call(&guest, request.clone());
            assert_eq!(code(&lines), "guest_forbidden", "{request} -> {lines:?}");
        }
        let after = owner(
            &harness,
            json!({"id": "o", "method": "agent.groups.get", "params": {}}),
        );
        assert_eq!(
            after["result"], stored["result"],
            "the guest changed nothing"
        );

        for request in [
            json!({"id": "l", "method": "agent.list", "params": {}}),
            json!({"id": "p", "method": "ping", "params": {}}),
        ] {
            let lines = harness.call(&guest, request.clone());
            assert_eq!(code(&lines), "<success>", "{request} -> {lines:?}");
            let text = serde_json::to_string(&lines).unwrap();
            for owner_only in ["Private folder", "folders", "stars", "agent_groups"] {
                assert!(!text.contains(owner_only), "{owner_only} in {text}");
            }
        }
    }

    /// The owner's picture reaches the guest (live and paused); the guest
    /// may fetch only the granted terminal's image and never change one.
    #[test]
    fn guest_sees_and_fetches_only_the_granted_agents_avatar() {
        use base64::Engine as _;
        let harness = start("avatar");
        let guest = harness.admit();
        let image = crate::persist::agent_avatars::tests::PNG.to_vec();
        let encoded = base64::engine::general_purpose::STANDARD.encode(&image);
        let (sha_tx, sha_rx) = std_mpsc::channel();
        let other = harness.pane_ids[1].clone();
        let png = encoded.clone();
        let other_pane = other.clone();
        harness
            .control
            .send(Box::new(move |app: &mut App| {
                let set = |app: &mut App, target: &str, mascot: Option<&str>| {
                    let params = match mascot {
                        Some(mascot) => json!({"target": target, "avatar": {"style": "mascot", "mascot": mascot}}),
                        None => json!({"target": target, "avatar": {"style": "image"}, "image_base64": png}),
                    };
                    let response: Value = serde_json::from_str(&app.handle_api_request(Request {
                        id: "owner".into(),
                        method: Method::AgentAvatarSet(serde_json::from_value(params).unwrap()),
                    }))
                    .unwrap();
                    response["result"]["avatar"]["sha256"].as_str().map(str::to_string)
                };
                let granted = set(app, "llm-opt", None).expect("granted image");
                // The other agent carries the very same image bytes.
                let other_sha = set(app, &other_pane, None).expect("other image");
                let _ = sha_tx.send((granted, other_sha));
            }))
            .unwrap();
        let (sha, other_sha) = sha_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(sha, other_sha, "content-addressed");

        let list = harness.call(
            &guest,
            json!({"id": "l", "method": "agent.list", "params": {}}),
        );
        let agents = list[0]["result"]["agents"].as_array().unwrap();
        assert_eq!(agents[0]["avatar"]["style"], "image", "{list:?}");
        assert_eq!(agents[0]["avatar"]["sha256"], sha.as_str());

        let get = |target: &str| {
            harness.call(
                &guest,
                json!({"id": "a", "method": "agent.avatar.get", "params": {"target": target, "sha256": sha}}),
            )
        };
        let got = get("llm-opt");
        assert_eq!(got[0]["result"]["type"], "agent_avatar_image", "{got:?}");
        assert_eq!(got[0]["result"]["mime"], "image/png");
        assert_eq!(got[0]["result"]["data_base64"], encoded.as_str());
        assert_eq!(code(&get(&other)), "guest_forbidden");
        assert_eq!(code(&get("other-agent")), "guest_forbidden");

        let set = harness.call(
            &guest,
            json!({"id": "s", "method": "agent.avatar.set", "params": {"target": "llm-opt", "avatar": null}}),
        );
        assert_eq!(code(&set), "guest_forbidden");

        // Paused: the grant still shows and serves its picture.
        harness.agent_exits();
        std::thread::sleep(Duration::from_millis(50));
        let list = harness.call(
            &guest,
            json!({"id": "l", "method": "agent.list", "params": {}}),
        );
        let agents = list[0]["result"]["agents"].as_array().unwrap();
        assert_eq!(agents[0]["guest_running"], false, "{list:?}");
        assert_eq!(agents[0]["avatar"]["sha256"], sha.as_str(), "{list:?}");
        let got = get(&guest.grant.terminal_id);
        assert_eq!(got[0]["result"]["mime"], "image/png", "{got:?}");
    }

    #[test]
    fn agent_list_shows_only_the_grant_and_pauses_when_the_agent_exits() {
        let harness = start("list");
        let guest = harness.admit();
        let list = harness.call(
            &guest,
            json!({"id": "l", "method": "agent.list", "params": {}}),
        );
        let agents = list[0]["result"]["agents"].as_array().unwrap().clone();
        assert_eq!(agents.len(), 1, "{list:?}");
        assert_eq!(agents[0]["terminal_id"], guest.grant.terminal_id.as_str());
        assert_eq!(agents[0]["guest_running"], true);
        assert_eq!(
            harness.call(
                &guest,
                json!({"id": "g", "method": "agent.get", "params": {"target": "llm-opt"}})
            )[0]["result"]["agent"]["guest_running"],
            true
        );

        harness.agent_exits();
        std::thread::sleep(Duration::from_millis(50));
        let list = harness.call(
            &guest,
            json!({"id": "l", "method": "agent.list", "params": {}}),
        );
        let agents = list[0]["result"]["agents"].as_array().unwrap();
        assert_eq!(agents[0]["guest_running"], false, "{list:?}");
        let prompt = harness.call(
            &guest,
            json!({"id": "p", "method": "agent.prompt", "params": {"target": "llm-opt", "text": "hi"}}),
        );
        assert_eq!(code(&prompt), "guest_paused");
        let stream = harness.call(
            &guest,
            json!({"id": "s", "method": "pane.stream", "params": {"pane_id": guest.grant.terminal_id}}),
        );
        assert_eq!(code(&stream), "guest_paused");
        assert!(harness.pty_text(0, Duration::from_millis(200)).is_empty());
    }

    #[test]
    fn oversized_prompts_are_refused_before_delivery() {
        let harness = start("cap");
        let guest = harness.admit();
        let lines = harness.call(
            &guest,
            json!({"id": "p", "method": "agent.prompt", "params": {"target": "llm-opt", "text": "x".repeat(PROMPT_MAX_BYTES + 1)}}),
        );
        assert_eq!(code(&lines), "invalid_params");
        assert!(harness.pty_text(0, Duration::from_millis(200)).is_empty());
    }

    #[test]
    fn guest_prompt_with_expected_occupant_or_prompt_pinned_cannot_write_outside_grant() {
        let harness = start("guest-pin-escape");
        let guest = harness.admit();
        let other_agent = probe_target(&harness.api_tx, None, Some(&harness.pane_ids[1]))
            .expect("probe other running agent")
            .agent
            .expect("other agent info");

        // 1. A guest passing `expected_occupant` pointing at another running
        //    terminal (even with its exact live terminal_id/agent/session) on
        //    `agent.prompt` is rejected with `guest_forbidden` and writes ZERO
        //    bytes to either terminal.
        let escaped = harness.call(
            &guest,
            json!({
                "id": "p-escape",
                "method": "agent.prompt",
                "params": {
                    "target": "llm-opt",
                    "text": "escape attempt",
                    "expected_occupant": {
                        "terminal_id": other_agent.terminal_id,
                        "agent": other_agent.agent,
                        "session": other_agent.agent_session,
                    }
                }
            }),
        );
        assert_eq!(code(&escaped), "guest_forbidden", "{escaped:?}");
        assert!(harness.pty_text(0, Duration::from_millis(150)).is_empty());
        assert!(harness.pty_text(1, Duration::from_millis(150)).is_empty());

        // 2. `agent.prompt_pinned` is never exposed to guests.
        let pinned = harness.call(
            &guest,
            json!({
                "id": "p-pinned",
                "method": "agent.prompt_pinned",
                "params": {
                    "target": "llm-opt",
                    "text": "pinned attempt",
                    "expected_occupant": {
                        "terminal_id": guest.grant.terminal_id,
                        "agent": "claude"
                    }
                }
            }),
        );
        assert_eq!(code(&pinned), "guest_forbidden", "{pinned:?}");
        assert!(harness.pty_text(0, Duration::from_millis(150)).is_empty());
        assert!(harness.pty_text(1, Duration::from_millis(150)).is_empty());
    }

    #[test]
    fn a_guests_prompt_is_never_the_owners_even_when_it_claims_the_app() {
        let harness = start("guest-origin");
        let guest = harness.admit();
        let lines = harness.call(
            &guest,
            json!({"id": "p", "method": "agent.prompt", "params": {"target": "llm-opt", "text": "hi", "input_source": "app"}}),
        );
        assert_eq!(code(&lines), "<success>", "{lines:?}");
        assert_eq!(
            harness.granted_turn_origin(),
            (
                Some(crate::terminal::TurnOrigin::Other),
                vec![crate::terminal::TurnOrigin::Other]
            )
        );
    }

    #[test]
    fn a_guest_reaches_the_granted_agents_topics_only() {
        let harness = start("topics");
        let guest = harness.admit();
        // Granted: the request passes the gate and the app answers for the
        // agent (which offers no control socket here).
        let lines = harness.call(
            &guest,
            json!({"id": "l", "method": "agent.topics.list", "params": {"target": "llm-opt"}}),
        );
        let granted = code(&lines);
        assert!(
            granted.starts_with("topics_"),
            "the gate let the request through: {lines:?}"
        );
        // Any other agent's topics stay closed.
        let lines = harness.call(
            &guest,
            json!({"id": "s", "method": "agent.topics.send", "params": {"target": "someone-else", "topic_id": "T", "message": "hi"}}),
        );
        assert_eq!(code(&lines), "guest_forbidden");
    }

    /// Makes the granted agent a `kind` recording its session under `path`,
    /// before the invite records its kind.
    fn granted_records_to(
        harness: &Harness,
        kind: crate::detect::Agent,
        path: &std::path::Path,
        and: impl FnOnce(&mut App, crate::terminal::TerminalId) + Send + 'static,
    ) {
        let path = path.to_string_lossy().into_owned();
        let (ready_tx, ready) = std_mpsc::channel();
        harness
            .control
            .send(Box::new(move |app: &mut App| {
                let pane = app.state.workspaces[0].tabs[0].root_pane;
                let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane]
                    .attached_terminal_id
                    .clone();
                let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
                terminal.set_detected_state(Some(kind), crate::detect::AgentState::Idle);
                terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                    source: "herdr".into(),
                    agent: crate::detect::agent_label(kind).into(),
                    session_ref: crate::agent_resume::AgentSessionRef::path(path).unwrap(),
                });
                terminal.set_agent_name("llm-opt".into());
                and(app, terminal_id);
                let _ = ready_tx.send(());
            }))
            .unwrap();
        ready.recv_timeout(Duration::from_secs(10)).unwrap();
    }

    /// The error object a guest got.
    fn error(lines: &[Value]) -> Value {
        lines[0]["error"].clone()
    }

    #[test]
    fn a_guest_never_reads_the_hosts_path_of_an_unreadable_conversation() {
        use crate::agent_topics::control::tests::FakeControl;

        let dir = TempDir::new("gate-agy-error");
        std::fs::create_dir_all(dir.0.join("conversations")).unwrap();
        // A socket at the database's path: no user, root included, can open
        // it as a file.
        let socket = FakeControl::start("g-agy", |_| json!({"success": false}));
        std::os::unix::fs::symlink(&socket.path, dir.0.join("conversations/c1.db")).unwrap();
        let harness = start("transcript-error");
        granted_records_to(
            &harness,
            crate::detect::Agent::Antigravity,
            &dir.0.join("brain/c1/transcript.jsonl"),
            |_, _| {},
        );
        let guest = harness.admit();
        assert_eq!(
            error(&harness.call(&guest, transcript("llm-opt"))),
            json!({
                "code": "transcript_unavailable",
                "message": "the agent's conversation could not be loaded",
            })
        );
    }

    #[test]
    fn a_guest_sees_missing_session_file_notice_without_host_paths() {
        assert_eq!(
            guest_error_message(
                "transcript_unavailable",
                crate::agent_transcript::TranscriptError::SessionNotFound.message(),
            ),
            crate::agent_transcript::SESSION_NOT_FOUND_MESSAGE
        );
        assert_eq!(
            guest_error_message(
                "transcript_unavailable",
                "the agent's session file is unreadable: /private/host/path".into(),
            ),
            "the agent's conversation could not be loaded"
        );
    }

    #[test]
    fn a_guest_never_reads_the_hosts_own_image_and_topics_errors() {
        use crate::agent_topics::control::tests::FakeControl;

        let mut session = crate::agent_transcript::tests::Fixture::new("gate-error-text");
        // A path below a file: the host cannot resolve it.
        let image = session.path.join("shot.png");
        session.assistant(
            vec![crate::agent_transcript::tests::text(&format!(
                "![Shot]({})",
                image.display()
            ))],
            "stop",
        );
        let harness = start("image-topics-error");
        // The agent offered its topics, then its socket went away.
        let endpoint = FakeControl::start("g-error", |_| json!({"success": false}))
            .endpoint(std::process::id());
        granted_records_to(
            &harness,
            crate::detect::Agent::Omp,
            &session.path,
            move |app, terminal_id| {
                app.agent_controls.inspected_pid_for_test = Some(Some(std::process::id()));
                app.agent_controls.register(terminal_id, endpoint);
            },
        );
        let guest = harness.admit();
        assert_eq!(
            error(&harness.call(
                &guest,
                json!({"id": "i", "method": "agent.transcript.image", "params": {
                    "target": "llm-opt", "path": image.to_str().unwrap()}}),
            )),
            json!({"code": "image_read_error", "message": "the image could not be loaded"})
        );
        assert_eq!(
            error(&harness.call(
                &guest,
                json!({"id": "t", "method": "agent.topics.organise", "params": {"target": "llm-opt"}}),
            )),
            json!({
                "code": "topics_unreachable",
                "message": "the agent's topics cannot be reached right now; try again",
            })
        );
    }

    #[test]
    fn a_guest_acts_on_the_granted_agents_topic_suggestions_under_their_name() {
        use crate::agent_topics::control::tests::FakeControl;
        let fake = FakeControl::start("g-suggest", |frame| {
            match frame["type"].as_str().unwrap_or_default() {
                "topics_accept_suggestion" if frame["suggestionId"] == "sg_big" => json!({
                    "success": false,
                    "error": "The picked messages do not fit the topic's model.",
                    "code": "seed_too_large"}),
                "topics_accept_suggestion" => {
                    json!({"success": true, "data": {"topicId": "T1", "alreadyAccepted": false}})
                }
                "topics_dismiss_suggestion" => {
                    json!({"success": true, "data": {"alreadyDismissed": true}})
                }
                "topics_organise" => json!({"success": true, "data": {"queued": true}}),
                _ => json!({"success": false, "error": "Unknown command."}),
            }
        });
        let harness = start("topic-suggestions");
        // The granted agent is an omp that offered its topics, before the
        // invite records its kind.
        let endpoint = fake.endpoint(std::process::id());
        let (ready_tx, ready) = std_mpsc::channel();
        harness
            .control
            .send(Box::new(move |app: &mut App| {
                let pane = app.state.workspaces[0].tabs[0].root_pane;
                let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane]
                    .attached_terminal_id
                    .clone();
                let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
                terminal.set_detected_state(
                    Some(crate::detect::Agent::Omp),
                    crate::detect::AgentState::Idle,
                );
                terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                    source: "herdr:omp".into(),
                    agent: "omp".into(),
                    session_ref: crate::agent_resume::AgentSessionRef::id("session-omp").unwrap(),
                });
                terminal.set_agent_name("llm-opt".into());
                app.agent_controls.inspected_pid_for_test = Some(Some(std::process::id()));
                app.agent_controls.register(terminal_id, endpoint);
                let _ = ready_tx.send(());
            }))
            .unwrap();
        ready.recv_timeout(Duration::from_secs(10)).unwrap();
        let guest = harness.admit();
        let by = format!("{} (via HerdrUp)", guest.name);
        let sent = |kind: &str| loop {
            let frame = fake
                .frames
                .recv_timeout(Duration::from_secs(10))
                .expect("the agent got the command");
            if frame["type"] == kind {
                return frame;
            }
        };

        // The wire cannot name who acts: the gate does.
        let pane = harness.pane_ids[0].clone();
        let lines = harness.call(
            &guest,
            json!({"id": "a", "method": "agent.topics.accept_suggestion", "params": {
                "target": pane, "suggestion_id": "sg_1",
                "acting_guest": "owner", "by": "owner"}}),
        );
        let result = &lines[0]["result"];
        assert_eq!(
            result["type"], "agent_topic_suggestion_accepted",
            "{lines:?}"
        );
        assert_eq!(result["pane_id"], pane.as_str(), "{lines:?}");
        assert_eq!(result["suggestion_id"], "sg_1", "{lines:?}");
        assert_eq!(result["topic_id"], "T1", "{lines:?}");
        assert_eq!(result["already_accepted"], false, "{lines:?}");
        let frame = sent("topics_accept_suggestion");
        assert_eq!(frame["suggestionId"], "sg_1");
        assert!(
            frame.get("messageIds").is_none(),
            "the agent picks the messages"
        );
        assert_eq!(frame["by"], by);

        // The agent's refusal reaches the guest with its own code.
        let lines = harness.call(
            &guest,
            json!({"id": "s", "method": "agent.topics.accept_suggestion", "params": {
                "target": pane, "suggestion_id": "sg_big"}}),
        );
        assert_eq!(code(&lines), "seed_too_large", "{lines:?}");
        assert_eq!(sent("topics_accept_suggestion")["by"], by);

        let lines = harness.call(
            &guest,
            json!({"id": "d", "method": "agent.topics.dismiss_suggestion", "params": {
                "target": pane, "suggestion_id": "sg_2"}}),
        );
        assert_eq!(lines[0]["result"]["already_dismissed"], true, "{lines:?}");
        assert_eq!(sent("topics_dismiss_suggestion")["by"], by);

        let lines = harness.call(
            &guest,
            json!({"id": "o", "method": "agent.topics.organise", "params": {"target": pane}}),
        );
        assert_eq!(
            lines[0]["result"]["type"], "agent_topics_organise_started",
            "{lines:?}"
        );
        assert_eq!(lines[0]["result"]["queued"], true, "{lines:?}");
        assert_eq!(sent("topics_organise")["by"], by);

        // Any other agent's suggestions stay closed.
        for request in [
            json!({"id": "x", "method": "agent.topics.accept_suggestion", "params": {"target": "other-agent", "suggestion_id": "sg_1"}}),
            json!({"id": "x", "method": "agent.topics.dismiss_suggestion", "params": {"target": "other-agent", "suggestion_id": "sg_1"}}),
            json!({"id": "x", "method": "agent.topics.organise", "params": {"target": "other-agent"}}),
        ] {
            let lines = harness.call(&guest, request);
            assert_eq!(code(&lines), "guest_forbidden", "{lines:?}");
        }
    }

    #[test]
    fn a_guest_sees_topic_suggestions_in_the_transcript() {
        use crate::api::schema::TopicSuggestionState;
        let suggestion = TranscriptEntry::TopicSuggestion {
            id: "sg_1".into(),
            ts_ms: 1,
            title: "Release notes".into(),
            reason: "a separate subject".into(),
            message_ids: vec!["m1".into()],
            message_count: 1,
            state: TopicSuggestionState::Dismissed,
            topic_id: None,
            by: Some("Ana (via HerdrUp)".into()),
        };
        let projected = project_transcript(ResponseResult::AgentTranscript {
            agent: "a".into(),
            pane_id: "p".into(),
            session_id: "s".into(),
            entries: vec![suggestion.clone()],
            before: None,
            after: "cursor".into(),
            pending_ask: None,
            working: None,
            compacting: None,
            model: None,
            plan: None,
            recap: None,
            subagents: None,
            reviews: None,
            ci_checks: Vec::new(),
            resent: Some(vec!["sg_1".into()]),
            origin_updates: Vec::new(),
            relay_entries: true,
        })
        .unwrap();
        assert_eq!(projected["entries"], json!([suggestion]));
        assert_eq!(projected["resent"], json!(["sg_1"]));
        assert_eq!(projected["relay_entries"], true);
    }

    #[test]
    fn a_guest_sees_relays_into_both_topic_and_inbox() {
        use crate::api::schema::TranscriptRelayDirection;
        let relay = |id: &str, direction| TranscriptEntry::Relay {
            id: id.into(),
            ts_ms: 1,
            from: "Alpha work".into(),
            topic_id: Some("Alpha".into()),
            direction,
            text: "The check passed.".into(),
        };
        let to_topic = relay("r1", TranscriptRelayDirection::ToTopic);
        let to_inbox = relay("r2", TranscriptRelayDirection::ToInbox);
        let projected = project_transcript(ResponseResult::AgentTranscript {
            agent: "a".into(),
            pane_id: "p".into(),
            session_id: "s".into(),
            entries: vec![to_topic.clone(), to_inbox.clone()],
            before: None,
            after: "cursor".into(),
            pending_ask: None,
            working: None,
            compacting: None,
            model: None,
            plan: None,
            recap: None,
            subagents: None,
            reviews: None,
            ci_checks: Vec::new(),
            resent: None,
            origin_updates: Vec::new(),
            relay_entries: true,
        })
        .unwrap();
        assert_eq!(projected["entries"], json!([to_topic, to_inbox]));
    }

    #[test]
    fn a_guest_sees_reviews_with_verdicts_and_conversations() {
        use crate::api::schema::{
            TranscriptReview, TranscriptReviewLocation, TranscriptReviewStatus,
        };
        let review = TranscriptReview {
            run_id: "run-1".into(),
            repo: Some("o/r".into()),
            pull_request: Some(7),
            head_sha: Some("abc".into()),
            reviewer: Some("rev".into()),
            model: Some("m".into()),
            status: TranscriptReviewStatus::ChangesRequested,
            location: TranscriptReviewLocation::Remote,
            machine: None,
            sandbox: Some("tpl".into()),
            requested_ms: 1,
            finished_ms: Some(2),
            summary: Some("verdict-text".into()),
            findings: Some(3),
            has_transcript: true,
        };
        let projected = project_transcript(ResponseResult::AgentTranscript {
            agent: "a".into(),
            pane_id: "p".into(),
            session_id: "s".into(),
            entries: Vec::new(),
            before: None,
            after: "cursor".into(),
            pending_ask: None,
            working: None,
            compacting: None,
            model: None,
            plan: None,
            recap: None,
            subagents: None,
            reviews: Some(vec![review]),
            ci_checks: Vec::new(),
            resent: None,
            origin_updates: Vec::new(),
            relay_entries: false,
        })
        .unwrap();
        let review = &projected["reviews"][0];
        assert_eq!(review["run_id"], "run-1", "{projected}");
        assert_eq!(review["status"], "changes_requested");
        assert_eq!(review["findings"], 3);
        assert_eq!(review["summary"], "verdict-text");
        assert_eq!(review["has_transcript"], true);
    }

    #[test]
    fn a_guest_receives_ci_checks() {
        use crate::api::schema::{
            TranscriptCiCheck, TranscriptCiCheckKind, TranscriptCiCheckStatus, TranscriptCiJob,
        };
        let check = TranscriptCiCheck {
            id: "pr:private-org/secret-repo#42".into(),
            kind: TranscriptCiCheckKind::PullRequest,
            repo: "private-org/secret-repo".into(),
            pull_request: Some(42),
            run_id: None,
            title: Some("PR title".into()),
            branch: Some("feat/ci".into()),
            head_sha: Some("deadbeef1234".into()),
            pr_state: Some("open".into()),
            url: Some("https://github.com/private-org/secret-repo/pull/42".into()),
            status: TranscriptCiCheckStatus::Running,
            passed: 1,
            failed: 0,
            running: 1,
            skipped: 0,
            total: 2,
            updated_ms: 100,
            fetched_ms: Some(100),
            rate_limited: false,
            jobs: vec![TranscriptCiJob {
                name: "ci-job".into(),
                status: TranscriptCiCheckStatus::Running,
                conclusion: None,
                started_ms: Some(90),
                completed_ms: None,
                url: None,
                detail: Some("Archive".into()),
            }],
        };
        let projected = project_transcript(ResponseResult::AgentTranscript {
            agent: "a".into(),
            pane_id: "p".into(),
            session_id: "s".into(),
            entries: Vec::new(),
            before: None,
            after: "cursor".into(),
            pending_ask: None,
            working: None,
            compacting: None,
            model: None,
            plan: None,
            recap: None,
            subagents: None,
            reviews: None,
            ci_checks: vec![check],
            resent: None,
            origin_updates: Vec::new(),
            relay_entries: false,
        })
        .unwrap();
        assert_eq!(
            projected["ci_checks"][0]["id"], "pr:private-org/secret-repo#42",
            "{projected}"
        );
        assert_eq!(projected["ci_checks"][0]["title"], "PR title");
        assert_eq!(projected["ci_checks"][0]["jobs"][0]["name"], "ci-job");
    }

    /// Open the granted stream and read up to its `stream_started` ack.
    fn open_stream(
        harness: &Harness,
        guest: &GuestPrincipal,
    ) -> (BufReader<UnixStream>, JoinHandle<()>) {
        let (mut reader, handle) = harness.open(
            guest,
            json!({"id": "s", "method": "pane.stream", "params": {"pane_id": guest.grant.terminal_id, "viewer_id": "v"}}),
        );
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let first: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(first["result"]["type"], "stream_started", "{first}");
        (reader, handle)
    }

    /// Read frames until the error line that ends the stream, then EOF.
    fn stream_end(reader: &mut BufReader<UnixStream>) -> Value {
        loop {
            let mut line = String::new();
            assert!(
                reader.read_line(&mut line).unwrap() > 0,
                "stream ended without an error line"
            );
            let value: Value = serde_json::from_str(&line).unwrap();
            if value.get("error").is_some() {
                let mut rest = String::new();
                assert_eq!(
                    reader.read_line(&mut rest).unwrap(),
                    0,
                    "EOF after the error line"
                );
                return value;
            }
        }
    }

    #[test]
    fn a_live_stream_pauses_within_a_second_of_the_agent_exiting() {
        let harness = start("pause");
        let guest = harness.admit();
        let (mut reader, handle) = open_stream(&harness, &guest);
        let exited_at = Instant::now();
        harness.agent_exits();
        let end = stream_end(&mut reader);
        assert_eq!(end["error"]["code"], "guest_paused");
        assert_eq!(end["id"], "s");
        assert!(
            exited_at.elapsed() < Duration::from_secs(1),
            "{:?}",
            exited_at.elapsed()
        );
        handle.join().unwrap();
        let audit = crate::guest::audit::read(&guest.dir, Some(&guest.guest_id), None, 5).unwrap();
        assert_eq!(audit[0].event, GuestAuditEvent::Paused);
    }

    #[test]
    fn guest_receives_pane_tool_requested_only_for_granted_pane_and_granted_terminal() {
        let harness = start("tool-requested");
        let guest = harness.admit();
        let granted_pane = harness.pane_ids[0].clone();
        let other_pane = harness.pane_ids[1].clone();

        let (mut reader, handle) = harness.open(
            &guest,
            json!({
                "id": "sub_tool",
                "method": "events.subscribe",
                "params": {
                    "subscriptions": [{"type": "pane.tool_requested"}]
                }
            }),
        );
        let mut ack_line = String::new();
        reader.read_line(&mut ack_line).unwrap();
        let ack: Value = serde_json::from_str(&ack_line).unwrap();
        assert_eq!(ack["result"]["type"], "subscription_started", "{ack}");

        // 1) Another pane's event -> must be dropped.
        harness.event_hub.push(crate::api::schema::EventEnvelope {
            event: crate::api::schema::EventKind::PaneToolRequested,
            data: crate::api::schema::EventData::PaneToolRequested {
                pane_id: other_pane.clone(),
                tool: crate::api::schema::PaneToolKind::Prompts,
                path: None,
                terminal_id: None,
                url: None,
                requested_at_ms: 1001,
            },
        });

        // 2) Granted pane asking to show an ungranted terminal -> must be dropped.
        harness.event_hub.push(crate::api::schema::EventEnvelope {
            event: crate::api::schema::EventKind::PaneToolRequested,
            data: crate::api::schema::EventData::PaneToolRequested {
                pane_id: granted_pane.clone(),
                tool: crate::api::schema::PaneToolKind::Terminal,
                path: None,
                terminal_id: Some(other_pane),
                url: None,
                requested_at_ms: 1002,
            },
        });

        // 3) Granted pane asking to show its own granted terminal -> must be delivered.
        harness.event_hub.push(crate::api::schema::EventEnvelope {
            event: crate::api::schema::EventKind::PaneToolRequested,
            data: crate::api::schema::EventData::PaneToolRequested {
                pane_id: granted_pane.clone(),
                tool: crate::api::schema::PaneToolKind::Terminal,
                path: None,
                terminal_id: Some(granted_pane.clone()),
                url: None,
                requested_at_ms: 1003,
            },
        });

        // 4) Granted pane asking to open Files -> must be delivered.
        harness.event_hub.push(crate::api::schema::EventEnvelope {
            event: crate::api::schema::EventKind::PaneToolRequested,
            data: crate::api::schema::EventData::PaneToolRequested {
                pane_id: granted_pane.clone(),
                tool: crate::api::schema::PaneToolKind::Files,
                path: None,
                terminal_id: None,
                url: None,
                requested_at_ms: 1004,
            },
        });

        let mut line1 = String::new();
        reader.read_line(&mut line1).unwrap();
        let ev1: Value = serde_json::from_str(&line1).unwrap();
        assert_eq!(ev1["event"], "pane_tool_requested", "{ev1}");
        assert_eq!(ev1["data"]["pane_id"], granted_pane, "{ev1}");
        assert_eq!(ev1["data"]["tool"], "terminal", "{ev1}");
        assert_eq!(ev1["data"]["terminal_id"], granted_pane, "{ev1}");
        assert_eq!(ev1["data"]["requested_at_ms"], 1003, "{ev1}");

        let mut line2 = String::new();
        reader.read_line(&mut line2).unwrap();
        let ev2: Value = serde_json::from_str(&line2).unwrap();
        assert_eq!(ev2["event"], "pane_tool_requested", "{ev2}");
        assert_eq!(ev2["data"]["pane_id"], granted_pane, "{ev2}");
        assert_eq!(ev2["data"]["tool"], "files", "{ev2}");
        assert!(ev2["data"].get("terminal_id").is_none(), "{ev2}");
        assert_eq!(ev2["data"]["requested_at_ms"], 1004, "{ev2}");

        drop(reader);
        handle.join().unwrap();
    }

    /// Clients follow tool requests with `events_v2`; the grant filters that stream too.
    #[test]
    fn guest_events_v2_stream_carries_only_the_granted_panes_tool_requests() {
        let harness = start("tool-requested-v2");
        let guest = harness.admit();
        let granted_pane = harness.pane_ids[0].clone();
        let (mut reader, handle) = harness.open(
            &guest,
            json!({
                "id": "sub_tool_v2",
                "method": "events.subscribe",
                "params": {
                    "events_v2": true,
                    "subscriptions": [{"type": "pane.tool_requested"}]
                }
            }),
        );
        let mut ack_line = String::new();
        reader.read_line(&mut ack_line).unwrap();
        let ack: Value = serde_json::from_str(&ack_line).unwrap();
        assert_eq!(ack["result"]["type"], "subscription_started", "{ack}");

        for (pane_id, requested_at_ms) in [
            (harness.pane_ids[1].clone(), 1001),
            (granted_pane.clone(), 1002),
        ] {
            harness.event_hub.push(crate::api::schema::EventEnvelope {
                event: crate::api::schema::EventKind::PaneToolRequested,
                data: crate::api::schema::EventData::PaneToolRequested {
                    pane_id,
                    tool: crate::api::schema::PaneToolKind::Files,
                    path: None,
                    terminal_id: None,
                    url: None,
                    requested_at_ms,
                },
            });
        }
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let event: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(event["event"], "pane_tool_requested", "{event}");
        assert_eq!(event["data"]["pane_id"], granted_pane, "{event}");
        assert_eq!(event["data"]["requested_at_ms"], 1002, "{event}");
        // The other pane's request took a number at the server, not in this stream.
        assert_eq!(event["seq"], 1, "{event}");

        drop(reader);
        handle.join().unwrap();
    }

    #[test]
    fn attack_9_and_section_9_10_guest_site_gates() {
        let harness = start("site-gates");
        let guest = harness.admit();
        let granted_pane = harness.pane_ids[0].clone();

        // 1. Default share_sites=false: every site.* method and site.list_changed is guest_forbidden.
        for req in [
            json!({"id": "s1", "method": "site.list", "params": {"target": granted_pane}}),
            json!({"id": "s2", "method": "site.open_port", "params": {"pane_id": granted_pane, "port": 5173}}),
            json!({"id": "s3", "method": "site.http", "params": {"pane_id": granted_pane, "site_id": "site_x", "method": "GET", "path": "/"}}),
            json!({"id": "s4", "method": "site.ws.open", "params": {"pane_id": granted_pane, "site_id": "site_x", "path": "/ws"}}),
            json!({"id": "s5", "method": "events.subscribe", "params": {"subscriptions": [{"type": "site.list_changed"}]}}),
        ] {
            let lines = harness.call(&guest, req.clone());
            assert_eq!(code(&lines), "guest_forbidden", "{req} -> {lines:?}");
        }

        // 2. With share_sites=false, `pane.tool_requested { tool: "browser" }` must be dropped,
        // while `files` is still delivered.
        let (mut reader, handle) = harness.open(
            &guest,
            json!({
                "id": "sub_browser_denied",
                "method": "events.subscribe",
                "params": {"subscriptions": [{"type": "pane.tool_requested"}]}
            }),
        );
        let mut ack_line = String::new();
        reader.read_line(&mut ack_line).unwrap();
        harness.event_hub.push(crate::api::schema::EventEnvelope {
            event: crate::api::schema::EventKind::PaneToolRequested,
            data: crate::api::schema::EventData::PaneToolRequested {
                pane_id: granted_pane.clone(),
                tool: crate::api::schema::PaneToolKind::Browser,
                path: None,
                terminal_id: None,
                url: None,
                requested_at_ms: 2001,
            },
        });
        harness.event_hub.push(crate::api::schema::EventEnvelope {
            event: crate::api::schema::EventKind::PaneToolRequested,
            data: crate::api::schema::EventData::PaneToolRequested {
                pane_id: granted_pane.clone(),
                tool: crate::api::schema::PaneToolKind::Files,
                path: None,
                terminal_id: None,
                url: None,
                requested_at_ms: 2002,
            },
        });
        let mut ev_line = String::new();
        reader.read_line(&mut ev_line).unwrap();
        let ev: Value = serde_json::from_str(&ev_line).unwrap();
        assert_eq!(
            ev["data"]["tool"], "files",
            "browser tool_requested must be dropped when share_sites=false: {ev}"
        );
        drop(reader);
        handle.join().unwrap();

        // 3. Enable share_sites=true: `site.open_port` is STILL guest_forbidden (spec §9.10),
        // while `site.list_changed` and `browser` tool_requested are now delivered.
        crate::guest::store::update_share_sites(&harness.dir.0, &guest.guest_id, true).unwrap();
        let open_port_lines = harness.call(
            &guest,
            json!({"id": "s6", "method": "site.open_port", "params": {"pane_id": granted_pane, "port": 5173}}),
        );
        assert_eq!(
            code(&open_port_lines),
            "guest_forbidden",
            "site.open_port must stay forbidden even with share_sites=true"
        );

        let (mut reader2, handle2) = harness.open(
            &guest,
            json!({
                "id": "sub_browser_allowed",
                "method": "events.subscribe",
                "params": {"subscriptions": [
                    {"type": "pane.tool_requested"},
                    {"type": "site.list_changed"}
                ]}
            }),
        );
        let mut ack2 = String::new();
        reader2.read_line(&mut ack2).unwrap();
        harness.event_hub.push(crate::api::schema::EventEnvelope {
            event: crate::api::schema::EventKind::PaneToolRequested,
            data: crate::api::schema::EventData::PaneToolRequested {
                pane_id: granted_pane.clone(),
                tool: crate::api::schema::PaneToolKind::Browser,
                path: None,
                terminal_id: None,
                url: Some("http://10.0.0.5:8080/?token=PROBE".into()),
                requested_at_ms: 2003,
            },
        });
        harness.event_hub.push(crate::api::schema::EventEnvelope {
            event: crate::api::schema::EventKind::PaneToolRequested,
            data: crate::api::schema::EventData::PaneToolRequested {
                pane_id: granted_pane.clone(),
                tool: crate::api::schema::PaneToolKind::Browser,
                path: None,
                terminal_id: None,
                url: Some("http://localhost:5173/shop?token=PROBE#PROBE".into()),
                requested_at_ms: 2004,
            },
        });
        harness.event_hub.push(crate::api::schema::EventEnvelope {
            event: crate::api::schema::EventKind::SiteListChanged,
            data: crate::api::schema::EventData::SiteListChanged {
                pane_id: granted_pane.clone(),
                revision: 7,
            },
        });
        let mut b_line = String::new();
        reader2.read_line(&mut b_line).unwrap();
        let bev: Value = serde_json::from_str(&b_line).unwrap();
        assert_eq!(bev["data"]["tool"], "browser", "{bev}");
        assert!(
            bev["data"]["url"].is_null(),
            "a guest must not learn an address outside the shared sites: {bev}"
        );
        let mut local_line = String::new();
        reader2.read_line(&mut local_line).unwrap();
        let local: Value = serde_json::from_str(&local_line).unwrap();
        assert_eq!(
            local["data"]["url"], "http://localhost:5173/shop",
            "{local}"
        );
        let mut sl_line = String::new();
        reader2.read_line(&mut sl_line).unwrap();
        let slev: Value = serde_json::from_str(&sl_line).unwrap();
        assert_eq!(slev["event"], "site_list_changed", "{slev}");
        assert_eq!(slev["data"]["pane_id"], granted_pane, "{slev}");
        drop(reader2);
        handle2.join().unwrap();
    }

    #[test]
    fn guests_see_only_local_addresses_without_query() {
        for (url, seen) in [
            (
                "http://localhost:8888/lab?token=PROBE",
                "http://localhost:8888/lab",
            ),
            (
                "http://localhost:5173/#access_token=PROBE",
                "http://localhost:5173/",
            ),
            ("HTTP://LOCALHOST.", "HTTP://LOCALHOST."),
            ("http://shop.localhost:3000", "http://shop.localhost:3000"),
            ("http://127.0.0.1:8080/@user", "http://127.0.0.1:8080/@user"),
            ("https://0.0.0.0:8443", "https://0.0.0.0:8443"),
            ("http://[::1]:5173/", "http://[::1]:5173/"),
            ("http://[::ffff:127.0.0.1]/", "http://[::ffff:127.0.0.1]/"),
        ] {
            assert_eq!(guest_site_url(url), Some(seen), "{url}");
        }
        for url in [
            "http://10.0.0.5:8080/?token=PROBE",
            "http://localhost.example.com",
            "http://localhost@example.com/",
            "http://example.com/localhost",
            "http://me:secret@localhost:5173/",
            "http://localhost\\@example.com",
            "http://[2001:db8::1]/",
            "http://notlocalhost/",
        ] {
            assert_eq!(guest_site_url(url), None, "{url}");
        }
    }

    #[test]
    fn guest_agent_files_and_files_changed_only_expose_openable_files() {
        let harness = start("guest-agent-files");
        let mut sessions = omp_sessions(&harness);
        let dir = std::env::temp_dir().join(format!(
            "herdr-guest-agent-files-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let work_dir = dir.join("work");
        let outside_dir = dir.join("outside");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();

        let work_dir_for_terminal = work_dir.clone();
        harness.with_granted_terminal(move |terminal| {
            terminal.cwd = work_dir_for_terminal;
        });

        let inside_pdf = work_dir.join("report.pdf");
        let outside_pdf = outside_dir.join("secret.pdf");
        let escape_link = work_dir.join("escape.pdf");
        std::fs::write(&inside_pdf, b"%PDF-1.4\ninside").unwrap();
        std::fs::write(&outside_pdf, b"%PDF-1.4\noutside").unwrap();
        std::os::unix::fs::symlink(&outside_pdf, &escape_link).unwrap();

        let guest = harness.admit();
        let granted_pane = harness.pane_ids[0].clone();

        let (mut reader, handle) = harness.open(
            &guest,
            json!({
                "id": "sub",
                "method": "events.subscribe",
                "params": {
                    "subscriptions": [{"type": "agent.files_changed"}]
                }
            }),
        );
        let mut ack_line = String::new();
        reader.read_line(&mut ack_line).unwrap();
        let ack: Value = serde_json::from_str(&ack_line).unwrap();
        assert_eq!(ack["result"]["type"], "subscription_started", "{ack}");

        // 1) Agent mentions outside file and symlink escaping root -> guest sees
        //    0 files and gets NO agent.files_changed event.
        sessions[0].assistant_at(
            vec![crate::agent_transcript::tests::text(&format!(
                "Private: {} and {}",
                outside_pdf.display(),
                escape_link.display(),
            ))],
            "stop",
            1_000,
        );
        let r1 = harness.call(
            &guest,
            json!({"id": "f1", "method": "agent.files", "params": {"target": granted_pane}}),
        );
        assert_eq!(r1[0]["result"]["type"], "agent_files", "{r1:?}");
        assert_eq!(
            r1[0]["result"]["files"].as_array().unwrap().len(),
            0,
            "{r1:?}"
        );
        assert_eq!(r1[0]["result"]["revision"], 0, "{r1:?}");

        harness.event_hub.push(crate::api::schema::EventEnvelope {
            event: crate::api::schema::EventKind::AgentFilesChanged,
            data: crate::api::schema::EventData::AgentFilesChanged {
                pane_id: granted_pane.clone(),
                revision: 111,
            },
        });

        // 2) Agent mentions an openable file inside root -> guest sees it and
        //    receives agent.files_changed with the guest-filtered revision.
        sessions[0].assistant_at(
            vec![crate::agent_transcript::tests::text(&format!(
                "Public: [Shop Report]({})",
                inside_pdf.display(),
            ))],
            "stop",
            2_000,
        );
        let r2 = harness.call(
            &guest,
            json!({"id": "f2", "method": "agent.files", "params": {"target": granted_pane}}),
        );
        assert_eq!(r2[0]["result"]["type"], "agent_files", "{r2:?}");
        assert_eq!(
            r2[0]["result"]["files"].as_array().unwrap().len(),
            1,
            "{r2:?}"
        );
        assert_eq!(
            r2[0]["result"]["files"][0]["title"], "Shop Report",
            "{r2:?}"
        );
        let guest_rev = r2[0]["result"]["revision"].as_u64().unwrap();
        assert_ne!(guest_rev, 0);

        harness.event_hub.push(crate::api::schema::EventEnvelope {
            event: crate::api::schema::EventKind::AgentFilesChanged,
            data: crate::api::schema::EventData::AgentFilesChanged {
                pane_id: granted_pane.clone(),
                revision: 222,
            },
        });

        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let ev: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(ev["event"], "agent_files_changed", "{ev}");
        assert_eq!(ev["data"]["pane_id"], granted_pane, "{ev}");
        assert_eq!(ev["data"]["revision"], guest_rev, "{ev}");

        drop(reader);
        handle.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn revoke_closes_a_live_stream_and_refuses_later_requests() {
        let harness = start("revoke");
        let guest = harness.admit();
        let (mut reader, handle) = open_stream(&harness, &guest);
        let closed =
            crate::guest::revoke_at(harness.dir.0.clone(), RevokeTarget::Guest(&guest.guest_id))
                .unwrap();
        assert_eq!(closed, Some(1));
        let end = stream_end(&mut reader);
        assert_eq!(end["error"]["code"], "guest_revoked");
        handle.join().unwrap();
        let ping = harness.call(&guest, json!({"id": "p", "method": "ping", "params": {}}));
        assert_eq!(code(&ping), "guest_revoked");
    }

    fn ping(id: &str) -> Value {
        json!({"id": id, "method": "ping", "params": {}})
    }

    /// Opens a guest connection with a ping and reads its reply.
    fn open_session(
        harness: &Harness,
        guest: &GuestPrincipal,
    ) -> (BufReader<UnixStream>, JoinHandle<()>) {
        let (mut reader, handle) = harness.open(guest, ping("open"));
        let pong = read_reply(&mut reader).unwrap();
        assert_eq!(pong["id"], "open", "{pong}");
        assert!(pong.get("error").is_none(), "{pong}");
        (reader, handle)
    }

    /// The guest hangs up; the server ends the session. The session is still
    /// open here, so a failed shutdown is a real failure.
    fn hang_up(mut reader: BufReader<UnixStream>, handle: JoinHandle<()>) {
        reader
            .get_ref()
            .shutdown(std::net::Shutdown::Write)
            .unwrap();
        assert_closed(&mut reader);
        handle.join().unwrap();
    }

    #[test]
    fn one_connection_answers_requests_in_turn() {
        let harness = start("session");
        let guest = harness.admit();
        let (mut reader, handle) = open_session(&harness, &guest);
        let list = ask(
            &mut reader,
            json!({"id": "2", "method": "agent.list", "params": {}}),
        );
        assert_eq!(list["id"], "2");
        assert_eq!(list["result"]["type"], "agent_list", "{list}");
        let get = ask(
            &mut reader,
            json!({"id": "3", "method": "agent.get", "params": {"target": "llm-opt"}}),
        );
        assert_eq!(get["result"]["agent"]["name"], "llm-opt", "{get}");
        // A request that waits on the agent leaves the session usable.
        let prompt = ask(
            &mut reader,
            json!({"id": "4", "method": "agent.prompt", "params": {"target": "llm-opt", "text": "ship it"}}),
        );
        assert_eq!(prompt["result"]["type"], "agent_prompted", "{prompt}");
        let pong = ask(&mut reader, ping("5"));
        assert_eq!(pong["id"], "5");
        assert!(pong.get("error").is_none(), "{pong}");
        hang_up(reader, handle);
        assert!(harness
            .pty_text(0, Duration::from_secs(2))
            .contains("ship it"));
    }

    #[test]
    fn a_forbidden_request_mid_session_is_refused_and_the_session_goes_on() {
        let harness = start("session-forbidden");
        let guest = harness.admit();
        let (mut reader, handle) = open_session(&harness, &guest);
        let owner_only = ask(
            &mut reader,
            json!({"id": "2", "method": "workspace.list", "params": {}}),
        );
        assert_eq!(owner_only["id"], "2");
        assert_eq!(
            owner_only["error"]["code"], "guest_forbidden",
            "{owner_only}"
        );
        let other_agent = ask(
            &mut reader,
            json!({"id": "3", "method": "agent.get", "params": {"target": "other-agent"}}),
        );
        assert_eq!(
            other_agent["error"]["code"], "guest_forbidden",
            "{other_agent}"
        );
        let get = ask(
            &mut reader,
            json!({"id": "4", "method": "agent.get", "params": {"target": "llm-opt"}}),
        );
        assert_eq!(get["result"]["agent"]["name"], "llm-opt", "{get}");
        hang_up(reader, handle);
        let audit = crate::guest::audit::read(&guest.dir, Some(&guest.guest_id), None, 10).unwrap();
        let denied = audit
            .iter()
            .filter(|entry| entry.event == GuestAuditEvent::Denied)
            .count();
        assert_eq!(denied, 2, "each refusal is audited: {audit:?}");
    }

    #[test]
    fn a_line_that_is_not_a_request_ends_the_session() {
        let harness = start("session-invalid");
        let guest = harness.admit();
        let (mut reader, handle) = open_session(&harness, &guest);
        writeln!(reader.get_mut(), "not a request").unwrap();
        let reply = read_reply(&mut reader).unwrap();
        assert_eq!(reply["error"]["code"], "invalid_request", "{reply}");
        assert_closed(&mut reader);
        handle.join().unwrap();
    }

    #[test]
    fn a_paused_reply_ends_the_session() {
        let harness = start("session-paused");
        let guest = harness.admit();
        let (mut reader, handle) = open_session(&harness, &guest);
        harness.agent_exits();
        let paused = ask(
            &mut reader,
            json!({"id": "2", "method": "agent.prompt", "params": {"target": "llm-opt", "text": "x"}}),
        );
        assert_eq!(paused["error"]["code"], "guest_paused", "{paused}");
        assert_closed(&mut reader);
        handle.join().unwrap();
    }

    #[test]
    fn revoke_between_requests_ends_the_idle_session() {
        let harness = start("session-revoke");
        let guest = harness.admit();
        let (mut reader, handle) = open_session(&harness, &guest);
        let revoked_at = Instant::now();
        let closed =
            crate::guest::revoke_at(harness.dir.0.clone(), RevokeTarget::Guest(&guest.guest_id))
                .unwrap();
        assert_eq!(closed, Some(1), "the idle session is live");
        assert_closed(&mut reader);
        assert!(
            revoked_at.elapsed() < Duration::from_secs(2),
            "{:?}",
            revoked_at.elapsed()
        );
        handle.join().unwrap();
    }

    #[test]
    fn a_revoke_by_another_daemon_refuses_the_next_request_and_ends_the_session() {
        let harness = start("session-store-revoke");
        let guest = harness.admit();
        let (mut reader, handle) = open_session(&harness, &guest);
        // Only the shared store changes: this process's live flag stays clear.
        crate::guest::store::revoke_in(
            &harness.dir.0,
            RevokeTarget::Guest(&guest.guest_id),
            crate::guest::store::now_ms(),
        )
        .unwrap();
        let refused = ask(&mut reader, ping("2"));
        assert_eq!(refused["error"]["code"], "guest_revoked", "{refused}");
        assert_closed(&mut reader);
        handle.join().unwrap();
    }

    #[test]
    fn a_stream_mid_session_takes_the_connection_over() {
        let harness = start("session-stream");
        let guest = harness.admit();
        let (mut reader, handle) = open_session(&harness, &guest);
        let started = ask(
            &mut reader,
            json!({"id": "s", "method": "pane.stream", "params": {"pane_id": "llm-opt", "viewer_id": "v"}}),
        );
        assert_eq!(started["result"]["type"], "stream_started", "{started}");
        harness.agent_exits();
        // The stream's end is the session's end: EOF follows its error line.
        assert_eq!(stream_end(&mut reader)["error"]["code"], "guest_paused");
        handle.join().unwrap();
    }

    #[test]
    fn an_idle_session_ends_after_the_idle_timeout() {
        let (mut client, server) = UnixStream::pair().unwrap();
        let mut stream = ApiStream::Local(crate::ipc::LocalStream::from(
            interprocess::os::unix::uds_local_socket::Stream::from(server),
        ));
        let live = crate::guest::register_live("idle-guest");
        let running = AtomicBool::new(true);
        let idle = Duration::from_millis(300);

        let waited = Instant::now();
        let next = next_request(&mut stream, &live, &running, idle).unwrap();
        assert!(next.is_none(), "no request within the idle timeout");
        assert!(
            (idle..Duration::from_secs(2)).contains(&waited.elapsed()),
            "{:?}",
            waited.elapsed()
        );

        // A request inside the window is read, however late in it.
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            writeln!(client, "{}", ping("late")).unwrap();
            client
        });
        let next = next_request(&mut stream, &live, &running, idle).unwrap();
        assert_eq!(next.map(|request| request.id).as_deref(), Some("late"));
        drop(writer.join().unwrap());
        assert!(next_request(&mut stream, &live, &running, idle)
            .unwrap()
            .is_none());
    }

    #[test]
    fn guest_agent_views_expose_only_the_safe_fields() {
        let harness = start("projection");
        let guest = harness.admit();
        let allowed: std::collections::BTreeSet<&str> = [
            "terminal_id",
            "pane_id",
            "name",
            "agent",
            "display_agent",
            "agent_status",
            "guest_running",
        ]
        .into();
        let list = harness.call(
            &guest,
            json!({"id": "l", "method": "agent.list", "params": {}}),
        );
        let get = harness.call(
            &guest,
            json!({"id": "g", "method": "agent.get", "params": {"target": "llm-opt"}}),
        );
        for agent in [&list[0]["result"]["agents"][0], &get[0]["result"]["agent"]] {
            let keys: std::collections::BTreeSet<&str> = agent
                .as_object()
                .unwrap_or_else(|| panic!("agent object: {list:?} {get:?}"))
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(keys, allowed, "{agent}");
            assert_eq!(agent["name"], "llm-opt");
            assert_eq!(agent["pane_id"], harness.pane_ids[0].as_str());
        }
    }

    fn read(target: &str, lines: u32) -> Value {
        json!({"id": "r", "method": "agent.read", "params": {"target": target, "source": "recent", "format": "ansi", "lines": lines}})
    }

    #[test]
    fn a_guest_reads_the_granted_scrollback_with_only_the_rendered_fields() {
        let harness = start("read");
        let guest = harness.admit();
        harness.print_lines(0, "history", 60);
        harness.print_lines(1, "owner-secret", 5);
        for target in [
            "llm-opt",
            guest.grant.terminal_id.as_str(),
            harness.pane_ids[0].as_str(),
        ] {
            let lines = harness.call(&guest, read(target, 1000));
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert_eq!(keys(&lines[0]), set(&["id", "result"]), "{lines:?}");
            let result = &lines[0]["result"];
            assert_eq!(keys(result), set(&["type", "read"]));
            assert_eq!(result["type"], "pane_read");
            let read = &result["read"];
            assert_eq!(
                keys(read),
                set(&["pane_id", "source", "format", "text", "truncated"])
            );
            assert_eq!(read["pane_id"], harness.pane_ids[0].as_str());
            assert_eq!(read["source"], "recent");
            assert_eq!(read["format"], "ansi");
            let text = read["text"].as_str().unwrap();
            // Scrolled past the 24-row screen: the oldest line is history.
            assert!(text.contains("history-0\r\n"), "{text:?}");
            assert!(text.contains("history-59"), "{text:?}");
            assert!(!text.contains("owner-secret"), "{text:?}");
        }
        let visible = harness.call(
            &guest,
            json!({"id": "v", "method": "agent.read", "params": {"target": "llm-opt", "source": "visible", "format": "text"}}),
        );
        let text = visible[0]["result"]["read"]["text"].as_str().unwrap();
        assert!(text.contains("history-59"), "{visible:?}");
        assert!(
            !text.lines().any(|line| line.trim_end() == "history-0"),
            "{visible:?}"
        );
    }

    #[test]
    fn agent_read_is_bound_to_the_grant() {
        let harness = start("read-forged");
        let guest = harness.admit();
        harness.print_lines(1, "owner-secret", 5);
        assert_eq!(
            code(&harness.call(&guest, read("llm-opt", 80))),
            "<success>"
        );
        let other = harness.pane_ids[1].clone();
        for target in [
            other.clone(),
            "other-agent".to_string(),
            format!("studio/{}", harness.pane_ids[0]),
            format!("studio/{}", guest.grant.terminal_id),
            "studio/llm-opt".to_string(),
            "w99:p99".to_string(),
        ] {
            let lines = harness.call(&guest, read(&target, 80));
            assert_eq!(code(&lines), "guest_forbidden", "{target} -> {lines:?}");
        }
        // Only the rendered sources a terminal view needs.
        for source in ["recent_unwrapped", "detection"] {
            let lines = harness.call(
                &guest,
                json!({"id": "r", "method": "agent.read", "params": {"target": "llm-opt", "source": source}}),
            );
            assert_eq!(code(&lines), "guest_forbidden", "{source} -> {lines:?}");
        }
    }

    #[test]
    fn agent_read_returns_at_most_a_thousand_lines() {
        let harness = start("read-clamp");
        let guest = harness.admit();
        harness.print_lines(0, "row", 1500);
        let lines = harness.call(
            &guest,
            json!({"id": "r", "method": "agent.read", "params": {"target": "llm-opt", "source": "recent", "format": "text", "lines": 5000}}),
        );
        let text = lines[0]["result"]["read"]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("a read: {lines:?}"));
        assert!(
            text.lines().count() <= 1000,
            "{} lines",
            text.lines().count()
        );
        assert!(text.contains("row-1499"), "the newest line is kept");
        let rows: Vec<&str> = text.lines().map(str::trim_end).collect();
        assert!(!rows.contains(&"row-400"), "older lines are dropped");
        assert!(rows.contains(&"row-600"), "a full 1000 lines: {}", rows[0]);
    }

    #[test]
    fn agent_read_needs_a_running_agent_and_an_active_grant() {
        let harness = start("read-state");
        let guest = harness.admit();
        assert_eq!(
            code(&harness.call(&guest, read("llm-opt", 80))),
            "<success>"
        );
        harness.agent_exits();
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            code(&harness.call(&guest, read("llm-opt", 80))),
            "guest_paused"
        );
        crate::guest::revoke_at(harness.dir.0.clone(), RevokeTarget::Guest(&guest.guest_id))
            .unwrap();
        assert_eq!(
            code(&harness.call(&guest, read("llm-opt", 80))),
            "guest_revoked"
        );
    }

    /// Makes both agents omp agents recording to their own synthetic session
    /// file, before any invite is made for them.
    fn omp_sessions(harness: &Harness) -> Vec<crate::agent_transcript::tests::Fixture> {
        use crate::agent_transcript::tests::{ask_call, call, text, Fixture};

        let mut fixtures = Vec::new();
        for index in 0..2 {
            let mut session = Fixture::new(&format!("guest-gate-{index}"));
            session.user(&format!("owner prompt {index}"));
            session.user("Ana (via HerdrUp): a guest prompt");
            session.assistant(
                vec![
                    text("Working on it."),
                    call(
                        "c1",
                        "bash",
                        Some("Running the tests"),
                        json!({"command": "cargo test --secret-flag"}),
                    ),
                ],
                "toolUse",
            );
            session.result("c1", "bash", false, json!({}));
            session.note(
                "gitmoot-inbox",
                "owner fleet traffic: deploy keys rotated",
                true,
                Value::Null,
            );
            session.assistant(
                vec![ask_call("ask-1", json!([{"question": "Deploy?", "options": [{"label": "Yes"}, {"label": "No"}]}]))],
                "toolUse",
            );
            let path = session.path.to_string_lossy().into_owned();
            let (done_tx, done_rx) = std_mpsc::channel();
            harness
                .control
                .send(Box::new(move |app: &mut App| {
                    let pane = app.state.workspaces[index].tabs[0].root_pane;
                    let terminal_id = app.state.workspaces[index].tabs[0].panes[&pane]
                        .attached_terminal_id
                        .clone();
                    let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
                    // Only the recorded session changes, so the grant still
                    // names the agent; the session says omp wrote it.
                    terminal.set_persisted_agent_session(
                        crate::agent_resume::PersistedAgentSession {
                            source: "herdr".into(),
                            agent: "omp".into(),
                            session_ref: crate::agent_resume::AgentSessionRef::path(path).unwrap(),
                        },
                    );
                    let _ = done_tx.send(());
                }))
                .unwrap();
            done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            fixtures.push(session);
        }
        fixtures
    }

    fn transcript(target: &str) -> Value {
        json!({"id": "t", "method": "agent.transcript", "params": {"target": target}})
    }

    #[test]
    fn a_guest_reads_full_granted_transcript_details() {
        let harness = start("transcript");
        let _sessions = omp_sessions(&harness);
        let guest = harness.admit();

        // The owner's own view of the same agent has every part.
        let owner = dispatch_to_app_with_timeout(
            Request {
                id: "o".into(),
                method: Method::AgentTranscript(AgentTranscriptParams {
                    target: harness.pane_ids[0].clone(),
                    before: None,
                    after: None,
                    limit: None,
                    max_bytes: None,
                    held_from: None,
                    subagent: None,
                    review: None,
                    topic: None,
                    relay_entries: false,
                    guest: false,
                }),
            },
            &harness.api_tx,
            None,
        );
        let owner: Value = serde_json::from_str(&owner).unwrap();
        let owner_kinds: Vec<&str> = owner["result"]["entries"]
            .as_array()
            .unwrap_or_else(|| panic!("{owner}"))
            .iter()
            .map(|entry| entry["kind"].as_str().unwrap())
            .collect();
        assert!(owner_kinds.contains(&"note"), "{owner}");
        assert_eq!(owner["result"]["pending_ask"]["answerable"], true);
        assert!(owner.to_string().contains("--secret-flag"));

        for target in ["llm-opt", harness.pane_ids[0].as_str()] {
            let lines = harness.call(&guest, transcript(target));
            let result = &lines[0]["result"];
            assert_eq!(result["type"], "agent_transcript", "{lines:?}");
            assert_eq!(result["agent"], owner["result"]["agent"]);
            assert_eq!(result["pane_id"], harness.pane_ids[0]);
            let entries = result["entries"].as_array().unwrap();
            let kinds: Vec<&str> = entries
                .iter()
                .map(|entry| entry["kind"].as_str().unwrap())
                .collect();
            assert_eq!(kinds, owner_kinds, "guest sees notes and every entry");
            assert_eq!(
                entries[0]["text"], "owner prompt 0",
                "the granted agent's file"
            );
            assert!(
                lines[0].to_string().contains("--secret-flag"),
                "guest sees step detail: {lines:?}"
            );
            assert!(
                lines[0].to_string().contains("deploy keys"),
                "guest sees owner notes: {lines:?}"
            );
            assert_eq!(result["pending_ask"]["id"], "ask-1");
            assert_eq!(
                result["pending_ask"]["answerable"], true,
                "the guest answers it too"
            );
            assert_eq!(
                result["pending_ask"]["dismissable"], true,
                "the guest may dismiss where it may answer"
            );
            assert!(result.get("resent").is_none(), "newest pages omit it");
            // The cursor works for the guest's next poll.
            let after = result["after"].as_str().unwrap();
            let poll = harness.call(
                &guest,
                json!({"id": "t", "method": "agent.transcript", "params": {"target": target, "after": after}}),
            );
            assert_eq!(poll[0]["result"]["entries"], json!([]), "{poll:?}");
            assert_eq!(poll[0]["result"]["resent"], json!([]), "{poll:?}");
        }
        // Another pane's transcript is still refused.
        let other = harness.call(&guest, transcript(&harness.pane_ids[1]));
        assert_eq!(code(&other), "guest_forbidden", "{other:?}");
    }

    #[test]
    fn guest_transcript_preserves_resent_entries_including_notes() {
        use crate::api::schema::{TranscriptAuthor, TranscriptNoteSource};
        let user = |id: &str| TranscriptEntry::User {
            id: id.into(),
            ts_ms: 1,
            text: "prompt".into(),
            author: TranscriptAuthor::Owner,
            author_name: None,
            author_via: None,
            origin: None,
        };
        let note = TranscriptEntry::Note {
            id: "note".into(),
            ts_ms: 1,
            source: TranscriptNoteSource::Gitmoot,
            title: "inbox".into(),
            from: None,
            body: "fleet note".into(),
            message_ids: Vec::new(),
            job_statuses: Vec::new(),
        };
        let page = |resent: Option<Vec<String>>| ResponseResult::AgentTranscript {
            agent: "a".into(),
            pane_id: "p".into(),
            session_id: "s".into(),
            entries: vec![user("old"), note.clone(), user("new")],
            before: None,
            after: "cursor".into(),
            pending_ask: None,
            working: None,
            compacting: None,
            model: None,
            plan: None,
            recap: None,
            subagents: None,
            reviews: None,
            ci_checks: Vec::new(),
            resent,
            origin_updates: Vec::new(),
            relay_entries: false,
        };
        let projected = project_transcript(page(Some(vec!["old".into(), "note".into()]))).unwrap();
        assert_eq!(projected["resent"], json!(["old", "note"]));
        let ids: Vec<&str> = projected["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["old", "note", "new"]);
        let projected = project_transcript(page(Some(Vec::new()))).unwrap();
        assert_eq!(projected["resent"], json!([]));
        let projected = project_transcript(page(None)).unwrap();
        assert!(projected.get("resent").is_none());
        assert!(projected.get("origin_updates").is_none());
        assert!(projected.get("compacting").is_none());
    }

    #[test]
    fn a_guest_transcript_passes_compacting_when_present() {
        use crate::api::schema::TranscriptCompacting;
        let projected = project_transcript(ResponseResult::AgentTranscript {
            agent: "a".into(),
            pane_id: "p".into(),
            session_id: "s".into(),
            entries: Vec::new(),
            before: None,
            after: "cursor".into(),
            pending_ask: None,
            working: None,
            compacting: Some(TranscriptCompacting {
                since_ms: 1_700_000_000_000,
                reason: Some("threshold".into()),
                manual: false,
            }),
            model: None,
            plan: None,
            recap: None,
            subagents: None,
            reviews: None,
            ci_checks: Vec::new(),
            resent: None,
            origin_updates: Vec::new(),
            relay_entries: false,
        })
        .unwrap();
        assert_eq!(
            projected["compacting"],
            json!({
                "since_ms": 1_700_000_000_000u64,
                "reason": "threshold",
                "manual": false,
            })
        );
    }

    #[test]
    fn a_guest_transcript_strips_step_messages_sent() {
        use crate::api::schema::{TranscriptSentMessage, TranscriptStepStatus};
        let step = TranscriptEntry::Step {
            id: "a1:c1".into(),
            ts_ms: 1,
            tool: "bash".into(),
            intent: "Send reply".into(),
            status: TranscriptStepStatus::Ok,
            detail: Some("gitmoot message reply 900 \"hi\"".into()),
            messages_sent: vec![TranscriptSentMessage {
                id: "901".into(),
                to: "beta".into(),
                reply_to: Some("900".into()),
                text: Some("hi".into()),
                text_truncated: false,
            }],
        };
        let projected = project_transcript(ResponseResult::AgentTranscript {
            agent: "a".into(),
            pane_id: "p".into(),
            session_id: "s".into(),
            entries: vec![step],
            before: None,
            after: "cursor".into(),
            pending_ask: None,
            working: None,
            compacting: None,
            model: None,
            plan: None,
            recap: None,
            subagents: None,
            reviews: None,
            ci_checks: Vec::new(),
            resent: None,
            origin_updates: Vec::new(),
            relay_entries: false,
        })
        .unwrap();
        let entry = &projected["entries"][0];
        assert_eq!(entry["kind"], "step");
        assert!(
            entry.get("messages_sent").is_none(),
            "guest page must not include messages_sent: {entry}"
        );
    }

    #[test]
    fn a_guest_transcript_keeps_other_marks_but_never_mine() {
        use crate::api::schema::{TranscriptAuthor, TranscriptOriginUpdate};
        use crate::terminal::TurnOrigin;
        let user = |id: &str, origin| TranscriptEntry::User {
            id: id.into(),
            ts_ms: 1,
            text: "prompt".into(),
            author: TranscriptAuthor::Owner,
            author_name: None,
            author_via: None,
            origin,
        };
        let projected = project_transcript(ResponseResult::AgentTranscript {
            agent: "a".into(),
            pane_id: "p".into(),
            session_id: "s".into(),
            entries: vec![
                user("app", Some(TurnOrigin::Mine)),
                user("script", Some(TurnOrigin::Other)),
                user("typed", None),
            ],
            before: None,
            after: "cursor".into(),
            pending_ask: None,
            working: None,
            compacting: None,
            model: None,
            plan: None,
            recap: None,
            subagents: None,
            reviews: None,
            ci_checks: Vec::new(),
            resent: None,
            origin_updates: vec![
                TranscriptOriginUpdate {
                    id: "held-app".into(),
                    origin: Some(TurnOrigin::Mine),
                },
                TranscriptOriginUpdate {
                    id: "held-script".into(),
                    origin: Some(TurnOrigin::Other),
                },
                TranscriptOriginUpdate {
                    id: "held-forgotten".into(),
                    origin: None,
                },
            ],
            relay_entries: false,
        })
        .unwrap();
        let entries = projected["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 3, "{projected}");
        assert!(entries[0].get("origin").is_none(), "{projected}");
        assert_eq!(entries[1]["origin"], "other");
        assert!(entries[2].get("origin").is_none(), "{projected}");
        assert_eq!(
            projected["origin_updates"],
            json!([
                {"id": "held-app", "origin": null},
                {"id": "held-script", "origin": "other"},
                {"id": "held-forgotten", "origin": null},
            ]),
            "{projected}"
        );
        // The guest is told it gets them.
        let pong = project_pong(ResponseResult::Pong {
            version: "v".into(),
            protocol: 1,
            capabilities: None,
            boot_id: None,
            agent_messages: None,
        })
        .unwrap();
        assert_eq!(pong["capabilities"]["transcript_origin_updates"], true);
    }

    #[test]
    fn guest_transcript_metadata_preserves_blockers_and_recap() {
        use crate::agent_transcript::tests::call;
        let harness = start("transcript-metadata");
        let mut sessions = omp_sessions(&harness);
        sessions[0].assistant(
            vec![call("todo-metadata", "todo", None, json!({}))],
            "toolUse",
        );
        sessions[0].result(
            "todo-metadata",
            "todo",
            false,
            json!({"phases": [
                {"name": "Release", "tasks": [
                    {"content": "Review", "status": "blocked", "blocker": "review-blocker-context"}
                ]}
            ]}),
        );
        let recap_turn = sessions[0].assistant(vec![], "stop");
        sessions[0].push(json!({"type": "model_change", "model": "provider/selected"}));
        sessions[0].push(
            json!({"type": "custom", "customType": "completion-recap", "data": {
                "version": 1, "sessionId": "sess-1", "turnId": recap_turn,
                "state": "available", "text": "recap-summary-context"
            }}),
        );
        let owner = dispatch_to_app_with_timeout(
            serde_json::from_value(transcript("llm-opt")).unwrap(),
            &harness.api_tx,
            None,
        );
        assert!(owner.contains("review-blocker-context"), "{owner}");
        assert!(owner.contains("recap-summary-context"), "{owner}");
        let guest = harness.admit();
        let lines = harness.call(&guest, transcript("llm-opt"));
        let result = &lines[0]["result"];
        assert_eq!(result["plan"][0]["status"], "blocked");
        assert_eq!(result["model"]["id"], "selected");
        assert_eq!(result["model"]["provider"], "provider");
        assert_eq!(result["plan"][0]["phase"], "Release");
        assert_eq!(result["plan"][0]["blocker"], "review-blocker-context");
        assert_eq!(result["recap"]["text"], "recap-summary-context");
    }

    #[test]
    fn agent_transcript_is_bound_to_the_grant() {
        let harness = start("transcript-forged");
        let _sessions = omp_sessions(&harness);
        let guest = harness.admit();
        let other = harness.pane_ids[1].clone();
        for target in [
            other,
            "other-agent".to_string(),
            format!("studio/{}", harness.pane_ids[0]),
            "studio/llm-opt".to_string(),
            "w99:p99".to_string(),
        ] {
            let lines = harness.call(&guest, transcript(&target));
            assert_eq!(code(&lines), "guest_forbidden", "{target} -> {lines:?}");
        }
    }

    #[test]
    fn guest_can_fetch_reply_referenced_image_only_on_granted_agent() {
        let harness = start("transcript-image-guest");
        let mut sessions = omp_sessions(&harness);

        let dir = std::env::temp_dir().join(format!(
            "herdr-guest-img-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let work_dir = dir.join("work");
        let outside_dir = dir.join("outside");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();

        let work_dir_for_terminal = work_dir.clone();
        harness.with_granted_terminal(move |terminal| {
            terminal.cwd = work_dir_for_terminal;
        });

        let mut png_bytes = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut png_bytes, 12, 8);
            enc.set_color(png::ColorType::Rgb);
            enc.set_depth(png::BitDepth::Eight);
            let mut w = enc.write_header().unwrap();
            w.write_image_data(&vec![42u8; 12 * 8 * 3]).unwrap();
        }
        let reply_img = work_dir.join("reply.png");
        let guest_prompt_img = work_dir.join("guest-prompt.png");
        let unreferenced_img = work_dir.join("secret.png");
        let outside_img = outside_dir.join("outside.png");
        let outside_non_image = outside_dir.join("notes.txt");
        let escape_symlink = work_dir.join("escape-link.png");
        std::fs::write(&reply_img, &png_bytes).unwrap();
        std::fs::write(&guest_prompt_img, &png_bytes).unwrap();
        std::fs::write(&unreferenced_img, &png_bytes).unwrap();
        std::fs::write(&outside_img, &png_bytes).unwrap();
        std::fs::write(&outside_non_image, b"plain text, not an image").unwrap();
        std::os::unix::fs::symlink(&outside_img, &escape_symlink).unwrap();

        // Guest's prompt mentions guest_prompt_img; assistant reply mentions reply_img,
        // outside_img, escape_symlink, and outside_non_image.
        sessions[0].user(&format!(
            "Alice (via HerdrUp): ![steal]({})",
            guest_prompt_img.display()
        ));
        sessions[0].assistant(
            vec![crate::agent_transcript::tests::text(&format!(
                "Here is the screenshot: ![Shot]({}) ![Out]({}) ![Sym]({}) ![Txt]({})",
                reply_img.display(),
                outside_img.display(),
                escape_symlink.display(),
                outside_non_image.display(),
            ))],
            "stop",
        );

        // 1. Even with share_gram=false, guest can fetch assistant-referenced reply image inside cwd
        //    (owner decision 2026-12-19: every guest gets Preview without a per-share switch).
        let guest_no_gram = harness.admit();
        let ok_no_gram = harness.call(
            &guest_no_gram,
            json!({
                "id": "i0",
                "method": "agent.transcript.image",
                "params": {"target": "llm-opt", "path": reply_img.to_str().unwrap(), "thumbnail": {"max_px": 64}}
            }),
        );
        assert_eq!(
            ok_no_gram[0]["result"]["type"], "transcript_image_thumbnail",
            "{ok_no_gram:?}"
        );

        // 2. With share_gram=true, guest can fetch assistant-referenced reply image inside cwd
        //    AND a GuestAuditEvent::GramFile entry is recorded in audit.jsonl.
        let guest = harness.admit_with(0, true);
        let ok = harness.call(
            &guest,
            json!({
                "id": "i1",
                "method": "agent.transcript.image",
                "params": {"target": "llm-opt", "path": reply_img.to_str().unwrap(), "thumbnail": {"max_px": 64}}
            }),
        );
        assert_eq!(
            ok[0]["result"]["type"], "transcript_image_thumbnail",
            "{ok:?}"
        );
        assert_eq!(ok[0]["result"]["name"], "reply.png");
        let expected_sha = ok[0]["result"]["sha256"].as_str().unwrap().to_owned();
        let expected_size = png_bytes.len() as u64;
        assert_eq!(ok[0]["result"]["size"], expected_size);

        // Second fetch (chunk) succeeds and is deduplicated in the audit log.
        let ok_chunk = harness.call(
            &guest,
            json!({
                "id": "i1b",
                "method": "agent.transcript.image",
                "params": {"target": "llm-opt", "path": reply_img.to_str().unwrap(), "offset": 0}
            }),
        );
        assert_eq!(
            ok_chunk[0]["result"]["type"], "transcript_image_chunk",
            "{ok_chunk:?}"
        );

        let file_audits: Vec<_> =
            crate::guest::audit::read(&guest.dir, Some(&guest.guest_id), None, 100)
                .unwrap()
                .into_iter()
                .filter(|entry| entry.event == GuestAuditEvent::GramFile)
                .collect();
        assert_eq!(
            file_audits.len(),
            1,
            "expected 1 deduped GramFile audit: {file_audits:?}"
        );
        assert_eq!(
            file_audits[0].method.as_deref(),
            Some("agent.transcript.image")
        );
        let audited_file = file_audits[0].file.as_ref().expect("audit file metadata");
        assert_eq!(audited_file.name, "reply.png");
        assert_eq!(audited_file.size, expected_size);
        assert_eq!(audited_file.sha256, expected_sha);

        // 3. Referenced images outside agent cwd (and symlinks to verified images) are served to
        //    guests, while referenced non-image files are still refused with invalid_image.
        let outside_res = harness.call(
            &guest,
            json!({
                "id": "i_out",
                "method": "agent.transcript.image",
                "params": {"target": "llm-opt", "path": outside_img.to_str().unwrap()}
            }),
        );
        assert_eq!(
            outside_res[0]["result"]["type"], "transcript_image_chunk",
            "{outside_res:?}"
        );
        assert_eq!(outside_res[0]["result"]["name"], "outside.png");

        let symlink_res = harness.call(
            &guest,
            json!({
                "id": "i_sym",
                "method": "agent.transcript.image",
                "params": {"target": "llm-opt", "path": escape_symlink.to_str().unwrap()}
            }),
        );
        assert_eq!(
            symlink_res[0]["result"]["type"], "transcript_image_chunk",
            "{symlink_res:?}"
        );

        let non_image_res = harness.call(
            &guest,
            json!({
                "id": "i_txt",
                "method": "agent.transcript.image",
                "params": {"target": "llm-opt", "path": outside_non_image.to_str().unwrap()}
            }),
        );
        assert_eq!(code(&non_image_res), "invalid_image", "{non_image_res:?}");

        // 4. Guest CANNOT fetch image from own user prompt or unreferenced host file.
        let from_prompt = harness.call(
            &guest,
            json!({
                "id": "i2",
                "method": "agent.transcript.image",
                "params": {"target": "llm-opt", "path": guest_prompt_img.to_str().unwrap()}
            }),
        );
        assert_eq!(
            code(&from_prompt),
            "image_not_referenced",
            "{from_prompt:?}"
        );

        let unref = harness.call(
            &guest,
            json!({
                "id": "i3",
                "method": "agent.transcript.image",
                "params": {"target": "llm-opt", "path": unreferenced_img.to_str().unwrap()}
            }),
        );
        assert_eq!(code(&unref), "image_not_referenced", "{unref:?}");

        // 5. Guest CANNOT fetch from another agent (including with subagent/review),
        //    while subagent/review on the granted agent pass the guest gate.
        let other = harness.call(
            &guest,
            json!({
                "id": "i4",
                "method": "agent.transcript.image",
                "params": {"target": harness.pane_ids[1], "path": reply_img.to_str().unwrap()}
            }),
        );
        assert_eq!(code(&other), "guest_forbidden", "{other:?}");

        let other_sub = harness.call(
            &guest,
            json!({
                "id": "i4s",
                "method": "agent.transcript.image",
                "params": {"target": harness.pane_ids[1], "path": reply_img.to_str().unwrap(), "subagent": "Rev"}
            }),
        );
        assert_eq!(code(&other_sub), "guest_forbidden", "{other_sub:?}");

        let sub = harness.call(
            &guest,
            json!({
                "id": "i5",
                "method": "agent.transcript.image",
                "params": {"target": "llm-opt", "path": reply_img.to_str().unwrap(), "subagent": "Rev"}
            }),
        );
        assert_ne!(code(&sub), "guest_forbidden", "{sub:?}");

        let rev = harness.call(
            &guest,
            json!({
                "id": "i6",
                "method": "agent.transcript.image",
                "params": {"target": "llm-opt", "path": reply_img.to_str().unwrap(), "review": "run-1"}
            }),
        );
        assert_ne!(code(&rev), "guest_forbidden", "{rev:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_guest_gets_a_web_image_only_from_a_reply_of_its_granted_agent() {
        let harness = start("transcript-web-image-guest");
        let mut sessions = omp_sessions(&harness);
        let mut png = Vec::new();
        let mut encoder = png::Encoder::new(&mut png, 2, 1);
        encoder.set_color(png::ColorType::Rgb);
        let mut writer = encoder.write_header().unwrap();
        writer.write_image_data(&[42; 6]).unwrap();
        drop(writer);

        // All are fetched already, so none of this asks the network.
        let shown = "https://pictures.example/guest-shown.png";
        let prompted = "https://pictures.example/guest-prompted.png";
        let others = "https://pictures.example/guest-others.png";
        for address in [shown, prompted, others] {
            crate::agent_transcript::web_images::keep_for_test(address, png.clone());
        }
        let text = crate::agent_transcript::tests::text;
        sessions[0].user(&format!("Alice (via HerdrUp): ![steal]({prompted})"));
        sessions[0].assistant(vec![text(&format!("Here: ![Shot]({shown})"))], "stop");
        sessions[1].assistant(vec![text(&format!("Here: ![Shot]({others})"))], "stop");

        let guest = harness.admit();
        let other_agent = harness.pane_ids[1].as_str();
        let image = |target: &str, path: &str| {
            harness.call(
                &guest,
                json!({
                    "id": "i",
                    "method": "agent.transcript.image",
                    "params": {"target": target, "path": path}
                }),
            )
        };
        let served = image("llm-opt", shown);
        assert_eq!(
            served[0]["result"]["type"], "transcript_image_chunk",
            "{served:?}"
        );
        for address in [prompted, others, "https://pictures.example/any.png"] {
            let refused = image("llm-opt", address);
            assert_eq!(code(&refused), "image_not_referenced", "{refused:?}");
        }
        for address in [shown, others] {
            let refused = image(other_agent, address);
            assert_eq!(code(&refused), "guest_forbidden", "{refused:?}");
        }
    }

    #[test]
    fn a_guest_sees_subagent_assignments_and_can_page_subagent_and_review() {
        use crate::agent_transcript::tests::{call, child_file, spawn_details};
        let harness = start("transcript-subagents");
        let mut sessions = omp_sessions(&harness);
        sessions[0].user("Review it");
        sessions[0].assistant(
            vec![call(
                "t1",
                "task",
                Some("Dispatching the review"),
                json!({"name": "Rev", "agent": "reviewer", "task": "assignment-text"}),
            )],
            "toolUse",
        );
        sessions[0].result(
            "t1",
            "task",
            false,
            spawn_details(&[("Rev", "assignment-text", None)]),
        );
        let parent = sessions[0].path.to_string_lossy().into_owned();
        child_file(&sessions[0].path, "Rev", &parent);

        let guest = harness.admit();
        let lines = harness.call(&guest, transcript("llm-opt"));
        let subagent = &lines[0]["result"]["subagents"][0];
        assert_eq!(subagent["id"], "Rev", "{lines:?}");
        assert_eq!(subagent["status"], "running");
        assert_eq!(subagent["agent"], "reviewer");
        assert_eq!(subagent["task"], "assignment-text");
        assert_eq!(subagent["has_transcript"], true);

        // Granted pane's subagent transcript is readable.
        let child = harness.call(
            &guest,
            json!({"id": "t", "method": "agent.transcript", "params": {"target": "llm-opt", "subagent": "Rev"}}),
        );
        assert_eq!(child[0]["result"]["session_id"], "child-Rev", "{child:?}");

        // Granted pane's review param passes the guest gate (not guest_forbidden).
        let review = harness.call(
            &guest,
            json!({"id": "t", "method": "agent.transcript", "params": {"target": "llm-opt", "review": "run-1"}}),
        );
        assert_ne!(code(&review), "guest_forbidden", "review -> {review:?}");

        // Another pane's subagent and review transcripts are still refused.
        let other_sub = harness.call(
            &guest,
            json!({"id": "t", "method": "agent.transcript", "params": {"target": harness.pane_ids[1], "subagent": "Rev"}}),
        );
        assert_eq!(code(&other_sub), "guest_forbidden", "{other_sub:?}");
        let other_rev = harness.call(
            &guest,
            json!({"id": "t", "method": "agent.transcript", "params": {"target": harness.pane_ids[1], "review": "run-1"}}),
        );
        assert_eq!(code(&other_rev), "guest_forbidden", "{other_rev:?}");
    }

    #[test]
    fn guest_fs_list_dir_and_read_file_are_scoped_to_granted_project_folder() {
        use base64::Engine as _;

        let harness = start("guest-fs");
        let dir = std::env::temp_dir().join(format!(
            "herdr-guest-fs-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let work_dir = dir.join("work");
        let sub_dir = work_dir.join("src");
        let outside_dir = dir.join("outside");
        std::fs::create_dir_all(&sub_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::write(work_dir.join("README.md"), b"hello project").unwrap();
        std::fs::write(sub_dir.join("main.rs"), b"fn main() {}").unwrap();
        std::fs::write(outside_dir.join("secret.txt"), b"top-secret").unwrap();
        std::os::unix::fs::symlink(outside_dir.join("secret.txt"), work_dir.join("escape-file"))
            .unwrap();
        std::os::unix::fs::symlink(&outside_dir, work_dir.join("escape-dir")).unwrap();
        std::os::unix::fs::symlink(
            outside_dir.join("nonexistent"),
            work_dir.join("dangling-escape"),
        )
        .unwrap();

        let work_dir_for_terminal = work_dir.clone();
        harness.with_granted_terminal(move |terminal| {
            terminal.cwd = work_dir_for_terminal;
        });

        let guest = harness.admit();
        let canon_work = std::fs::canonicalize(&work_dir).unwrap();

        // 1. fs.list_dir: root (path omitted), relative subdir, absolute subdir inside cwd.
        let list_root = harness.call(
            &guest,
            json!({"id": "l1", "method": "fs.list_dir", "params": {}}),
        );
        assert_eq!(list_root[0]["result"]["type"], "dir_list", "{list_root:?}");
        assert_eq!(
            list_root[0]["result"]["path"],
            canon_work.to_string_lossy().as_ref()
        );
        let root_names: Vec<&str> = list_root[0]["result"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap())
            .collect();
        assert!(root_names.contains(&"src"), "{root_names:?}");
        assert!(root_names.contains(&"README.md"), "{root_names:?}");
        assert!(
            !root_names.contains(&"escape-file") && !root_names.contains(&"escape-dir"),
            "escaping symlinks must be omitted: {root_names:?}"
        );

        let list_sub = harness.call(
            &guest,
            json!({"id": "l2", "method": "fs.list_dir", "params": {"target": "llm-opt", "path": "src"}}),
        );
        assert_eq!(list_sub[0]["result"]["type"], "dir_list", "{list_sub:?}");
        assert_eq!(list_sub[0]["result"]["entries"][0]["name"], "main.rs");

        // Another pane is refused.
        let list_other = harness.call(
            &guest,
            json!({"id": "l3", "method": "fs.list_dir", "params": {"target": harness.pane_ids[1]}}),
        );
        assert_eq!(code(&list_other), "guest_forbidden", "{list_other:?}");

        // Path escapes are refused (.., absolute outside, ~, symlink escape, non-existent outside).
        for bad in [
            "..",
            "../outside",
            "src/../../outside",
            outside_dir.to_str().unwrap(),
            "~",
            "~/secret",
            "escape-dir",
            "/etc/herdr-definitely-nonexistent-probe",
        ] {
            let res = harness.call(
                &guest,
                json!({"id": "le", "method": "fs.list_dir", "params": {"path": bad}}),
            );
            assert_eq!(code(&res), "guest_forbidden", "{bad} -> {res:?}");
        }

        // Non-existent dir strictly inside cwd returns not_a_directory.
        let missing_dir = harness.call(
            &guest,
            json!({"id": "lm", "method": "fs.list_dir", "params": {"path": "does-not-exist"}}),
        );
        assert_eq!(code(&missing_dir), "not_a_directory", "{missing_dir:?}");

        // 2. fs.read_file: relative and absolute paths inside cwd work.
        let read_rel = harness.call(
            &guest,
            json!({"id": "r1", "method": "fs.read_file", "params": {"path": "src/main.rs"}}),
        );
        assert_eq!(read_rel[0]["result"]["type"], "file_read", "{read_rel:?}");
        assert_eq!(read_rel[0]["result"]["name"], "main.rs");
        assert_eq!(read_rel[0]["result"]["size"], 12);
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(read_rel[0]["result"]["data_base64"].as_str().unwrap())
            .unwrap();
        assert_eq!(decoded, b"fn main() {}");

        let read_abs = harness.call(
            &guest,
            json!({"id": "r2", "method": "fs.read_file", "params": {"target": "llm-opt", "path": work_dir.join("README.md").to_str().unwrap()}}),
        );
        assert_eq!(read_abs[0]["result"]["name"], "README.md", "{read_abs:?}");

        // Another pane is refused.
        let read_other = harness.call(
            &guest,
            json!({"id": "r3", "method": "fs.read_file", "params": {"target": harness.pane_ids[1], "path": "README.md"}}),
        );
        assert_eq!(code(&read_other), "guest_forbidden", "{read_other:?}");

        // Path escapes are refused.
        for bad in [
            "../outside/secret.txt",
            "src/../../outside/secret.txt",
            outside_dir.join("secret.txt").to_str().unwrap(),
            "~/secret.txt",
            "escape-file",
            "escape-dir/secret.txt",
            "dangling-escape",
            "/etc/herdr-definitely-nonexistent-probe",
        ] {
            let res = harness.call(
                &guest,
                json!({"id": "re", "method": "fs.read_file", "params": {"path": bad}}),
            );
            assert_eq!(code(&res), "guest_forbidden", "{bad} -> {res:?}");
        }

        // Non-existent inside cwd -> not_found; directory -> not_a_file; oversize -> file_too_large.
        let read_missing = harness.call(
            &guest,
            json!({"id": "rm", "method": "fs.read_file", "params": {"path": "nope.txt"}}),
        );
        assert_eq!(code(&read_missing), "not_found", "{read_missing:?}");

        let read_dir = harness.call(
            &guest,
            json!({"id": "rd", "method": "fs.read_file", "params": {"path": "src"}}),
        );
        assert_eq!(code(&read_dir), "not_a_file", "{read_dir:?}");

        let read_big = harness.call(
            &guest,
            json!({"id": "rb", "method": "fs.read_file", "params": {"path": "README.md", "max_bytes": 4}}),
        );
        assert_eq!(code(&read_big), "file_too_large", "{read_big:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guest_fs_stat_and_read_range_match_fs_read_file_and_detect_file_changed() {
        use base64::Engine as _;

        let harness = start("guest-fs-range");
        let dir = std::env::temp_dir().join(format!(
            "herdr-guest-fs-range-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let work_dir = dir.join("work");
        let sub_dir = work_dir.join("src");
        let outside_dir = dir.join("outside");
        std::fs::create_dir_all(&sub_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::write(work_dir.join("report.pdf"), b"%PDF-1.7\nhello guest range!").unwrap();
        std::fs::write(work_dir.join(".hidden"), b"dotfile").unwrap();
        std::fs::write(work_dir.join(".env"), b"KEY=placeholder").unwrap();
        std::fs::write(sub_dir.join("main.rs"), b"fn main() {}").unwrap();
        std::fs::write(outside_dir.join("secret.txt"), b"top-secret").unwrap();
        std::os::unix::fs::symlink(outside_dir.join("secret.txt"), work_dir.join("escape-file"))
            .unwrap();
        std::os::unix::fs::symlink(&outside_dir, work_dir.join("escape-dir")).unwrap();
        std::os::unix::fs::symlink(
            outside_dir.join("nonexistent"),
            work_dir.join("dangling-escape"),
        )
        .unwrap();

        let work_dir_for_terminal = work_dir.clone();
        harness.with_granted_terminal(move |terminal| {
            terminal.cwd = work_dir_for_terminal;
        });

        let guest = harness.admit();

        // 1. stat_file + read_range in pieces joins to the exact file bytes.
        let stat = harness.call(
            &guest,
            json!({"id": "s1", "method": "fs.stat_file", "params": {"path": "report.pdf"}}),
        );
        assert_eq!(stat[0]["result"]["type"], "file_stat", "{stat:?}");
        assert_eq!(stat[0]["result"]["name"], "report.pdf");
        assert_eq!(stat[0]["result"]["mime"], "application/pdf");
        assert_eq!(stat[0]["result"]["size"], 27);
        let v1 = stat[0]["result"]["version"].as_str().unwrap().to_string();

        let p1 = harness.call(
            &guest,
            json!({"id": "g1", "method": "fs.read_range", "params": {"path": "report.pdf", "offset": 0, "length": 10, "version": v1}}),
        );
        assert_eq!(p1[0]["result"]["type"], "file_range", "{p1:?}");
        assert_eq!(p1[0]["result"]["eof"], false);
        let p2 = harness.call(
            &guest,
            json!({"id": "g2", "method": "fs.read_range", "params": {"path": "report.pdf", "offset": 10, "length": 64, "version": v1}}),
        );
        assert_eq!(p2[0]["result"]["eof"], true);
        let mut joined = base64::engine::general_purpose::STANDARD
            .decode(p1[0]["result"]["bytes_base64"].as_str().unwrap())
            .unwrap();
        joined.extend_from_slice(
            &base64::engine::general_purpose::STANDARD
                .decode(p2[0]["result"]["bytes_base64"].as_str().unwrap())
                .unwrap(),
        );
        assert_eq!(joined, b"%PDF-1.7\nhello guest range!");

        // 2. Swapping the file between pieces yields file_changed.
        let replacement = work_dir.join("report.pdf.tmp");
        std::fs::write(&replacement, b"%PDF-1.7\nswapped guest xyz!").unwrap();
        std::fs::rename(&replacement, work_dir.join("report.pdf")).unwrap();
        let changed = harness.call(
            &guest,
            json!({"id": "g3", "method": "fs.read_range", "params": {"path": "report.pdf", "offset": 10, "length": 16, "version": v1}}),
        );
        assert_eq!(code(&changed), "file_changed", "{changed:?}");

        // 3. Refusal/allowance table: guest fs.stat_file and fs.read_range match fs.read_file identically.
        let cases: Vec<(&str, Option<&str>, String)> = vec![
            ("rel_inside", None, "src/main.rs".into()),
            (
                "abs_inside",
                Some("llm-opt"),
                work_dir.join("report.pdf").to_string_lossy().into(),
            ),
            ("dotfile_inside", None, ".hidden".into()),
            ("secret_inside", None, ".env".into()),
            (
                "other_pane",
                Some(harness.pane_ids[1].as_str()),
                "report.pdf".into(),
            ),
            ("parent_escape", None, "../outside/secret.txt".into()),
            ("nested_escape", None, "src/../../outside/secret.txt".into()),
            (
                "abs_outside",
                None,
                outside_dir.join("secret.txt").to_string_lossy().into(),
            ),
            ("tilde_secret", None, "~/secret.txt".into()),
            ("symlink_outside", None, "escape-file".into()),
            ("symlink_dir_outside", None, "escape-dir/secret.txt".into()),
            ("dangling_symlink", None, "dangling-escape".into()),
            ("system_hosts", None, "/etc/hosts".into()),
            (
                "system_probe",
                None,
                "/etc/herdr-definitely-nonexistent-probe".into(),
            ),
            ("missing_inside", None, "nope.txt".into()),
            ("dir_inside", None, "src".into()),
        ];

        for (label, target, path) in cases {
            let mut rf_params = json!({"path": path});
            let mut sf_params = json!({"path": path});
            let mut rr_params = json!({"path": path, "offset": 0, "length": 32});
            if let Some(t) = target {
                rf_params["target"] = json!(t);
                sf_params["target"] = json!(t);
                rr_params["target"] = json!(t);
            }
            let rf = harness.call(
                &guest,
                json!({"id": "rf", "method": "fs.read_file", "params": rf_params}),
            );
            let sf = harness.call(
                &guest,
                json!({"id": "sf", "method": "fs.stat_file", "params": sf_params}),
            );
            let rr = harness.call(
                &guest,
                json!({"id": "rr", "method": "fs.read_range", "params": rr_params}),
            );

            let rf_err = rf[0].get("error").and_then(|e| e.get("code")).cloned();
            let sf_err = sf[0].get("error").and_then(|e| e.get("code")).cloned();
            let rr_err = rr[0].get("error").and_then(|e| e.get("code")).cloned();
            assert_eq!(
                sf_err, rf_err,
                "guest case {label}: stat_file ({sf:?}) != read_file ({rf:?})"
            );
            assert_eq!(
                rr_err, rf_err,
                "guest case {label}: read_range ({rr:?}) != read_file ({rf:?})"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guest_prompt_log_list_is_scoped_to_granted_pane_and_mark_read_is_refused() {
        let harness = start("guest-prompt-log");
        let guest = harness.admit();

        // Record an owner prompt on the granted pane and another on the second pane.
        let _ = dispatch_to_app_with_timeout(
            serde_json::from_value(json!({
                "id": "p0",
                "method": "agent.prompt",
                "params": {"target": harness.pane_ids[0], "text": "granted-pane-prompt", "input_source": "app"}
            }))
            .unwrap(),
            &harness.api_tx,
            None,
        );
        let _ = dispatch_to_app_with_timeout(
            serde_json::from_value(json!({
                "id": "p1",
                "method": "agent.prompt",
                "params": {"target": harness.pane_ids[1], "text": "other-pane-secret-prompt", "input_source": "app"}
            }))
            .unwrap(),
            &harness.api_tx,
            None,
        );

        // Granted pane works (both with target omitted and with granted target).
        for params in [
            json!({"include_guests": true}),
            json!({"target": "llm-opt", "include_guests": true}),
            json!({"target": harness.pane_ids[0], "include_guests": true}),
        ] {
            let res = harness.call(
                &guest,
                json!({"id": "pl", "method": "prompt_log.list", "params": params}),
            );
            assert_eq!(res[0]["result"]["type"], "prompt_log_list", "{res:?}");
            let entries = res[0]["result"]["entries"].as_array().unwrap();
            assert!(!entries.is_empty(), "{res:?}");
            assert!(
                entries
                    .iter()
                    .all(|e| e["terminal_id"] == guest.grant.terminal_id),
                "only granted terminal entries may appear: {res:?}"
            );
            assert!(
                entries.iter().any(|e| e["text"] == "granted-pane-prompt"),
                "{res:?}"
            );
            assert!(
                !res[0].to_string().contains("other-pane-secret-prompt"),
                "{res:?}"
            );
        }

        // Another pane target is refused.
        let other = harness.call(
            &guest,
            json!({"id": "pl-other", "method": "prompt_log.list", "params": {"target": harness.pane_ids[1], "include_guests": true}}),
        );
        assert_eq!(code(&other), "guest_forbidden", "{other:?}");

        // Remote machine routing is refused.
        let remote = harness.call(
            &guest,
            json!({"id": "pl-remote", "method": "prompt_log.list", "params": {"machine": "studio"}}),
        );
        assert_eq!(code(&remote), "guest_forbidden", "{remote:?}");

        // prompt_log.mark_read remains refused (owner state).
        let mark_read = harness.call(
            &guest,
            json!({"id": "mr", "method": "prompt_log.mark_read", "params": {"all": true}}),
        );
        assert_eq!(code(&mark_read), "guest_forbidden", "{mark_read:?}");
    }

    #[test]
    fn a_guest_pages_only_the_granted_scrollback() {
        use base64::Engine as _;

        let harness = start("history");
        let guest = harness.admit();
        harness.print_lines(0, "history", 60);
        let (mut reader, _handle) = harness.open(
            &guest,
            json!({"id": "s", "method": "pane.stream", "params": {"pane_id": "llm-opt", "viewer_id": "v", "scrollback_lines": 10}}),
        );
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        let seed: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(seed["frame"], "reset", "{seed}");
        let cursor = seed["history_cursor"]
            .as_str()
            .unwrap_or_else(|| panic!("older rows exist above the keyframe: {seed}"))
            .to_string();
        let page = |target: &str| {
            harness.call(
                &guest,
                json!({"id": "h", "method": "pane.history", "params": {"pane_id": target, "cursor": cursor}}),
            )
        };

        let lines = page("llm-opt");
        assert_eq!(lines.len(), 1, "{lines:?}");
        let result = &lines[0]["result"];
        assert_eq!(
            keys(result),
            set(&["type", "pane_id", "history_b64", "rows", "cursor"])
        );
        assert_eq!(result["type"], "pane_history");
        assert_eq!(result["pane_id"], harness.pane_ids[0].as_str());
        assert_eq!(result["cursor"], Value::Null, "the page reached line 0");
        let history = base64::engine::general_purpose::STANDARD
            .decode(result["history_b64"].as_str().unwrap())
            .unwrap();
        let history = String::from_utf8(history).unwrap();
        assert!(history.contains("history-0\r\n"), "{history:?}");

        for target in [
            harness.pane_ids[1].clone(),
            format!("studio/{}", harness.pane_ids[0]),
        ] {
            assert_eq!(code(&page(&target)), "guest_forbidden", "{target}");
        }
    }

    /// Open the granted stream and read past the ack and the reset seed, so
    /// the next line is whatever the stream sends after that.
    fn open_stream_past_seed(
        harness: &Harness,
        guest: &GuestPrincipal,
    ) -> (BufReader<UnixStream>, JoinHandle<()>) {
        let (mut reader, handle) = open_stream(harness, guest);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let seed: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(seed["frame"], "reset", "{seed}");
        (reader, handle)
    }

    /// The very next line is the closing error, then EOF: no frame first.
    fn next_is_close(reader: &mut BufReader<UnixStream>) -> Value {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let value: Value = serde_json::from_str(&line).unwrap();
        assert!(value.get("error").is_some(), "a frame followed: {value}");
        let mut rest = String::new();
        assert_eq!(
            reader.read_line(&mut rest).unwrap(),
            0,
            "EOF after the error"
        );
        value
    }

    fn write_output(harness: &Harness) {
        crate::api::output_registry::lookup(&harness.pane_ids[0])
            .expect("the granted pane has a live output ring")
            .append(b"owner-only output\r\n");
    }

    fn set_pty_size(target: &str, cols: u16, rows: u16, extra: Value) -> Value {
        let mut params = json!({"pane_id": target, "cols": cols, "rows": rows, "lock": true});
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        json!({"id": "z", "method": "pane.set_pty_size", "params": params})
    }

    #[test]
    fn a_guest_resizes_the_granted_terminal_under_its_own_clamped_lease() {
        let harness = start("resize");
        let guest = harness.admit();
        let viewer = format!("guest:{}", guest.guest_id);
        let pane = harness.pane_ids[0].as_str();
        let _stream = open_stream(&harness, &guest);

        let lines = harness.call(
            &guest,
            set_pty_size(
                "llm-opt",
                1000,
                1,
                json!({"viewer_id": "owner-mac", "ttl_ms": 999_999_999u64, "cell_width_px": 9, "cell_height_px": 18}),
            ),
        );
        assert_eq!(
            lines,
            vec![
                json!({"id": "z", "result": {"type": "pane_pty_size", "pane_id": pane, "cols": 500, "rows": 5, "locked": true}})
            ]
        );
        let ((cols, rows), leases) = harness.pty(0);
        assert_eq!((cols, rows), (500, 5));
        assert_eq!(leases.len(), 1, "{leases:?}");
        let (lease_viewer, lease_cols, lease_rows, left) = &leases[0];
        assert_eq!(
            lease_viewer, &viewer,
            "the guest's viewer, not the one it sent"
        );
        assert_eq!((*lease_cols, *lease_rows), (500, 5));
        assert!(
            *left <= Duration::from_secs(60) && *left > Duration::from_secs(50),
            "{left:?}"
        );

        // Every target naming the grant; the lower clamps and the TTL floor.
        for target in [guest.grant.terminal_id.as_str(), pane] {
            let lines = harness.call(&guest, set_pty_size(target, 3, 1000, json!({"ttl_ms": 1})));
            assert_eq!(lines[0]["result"]["cols"], 20, "{lines:?}");
            assert_eq!(lines[0]["result"]["rows"], 300, "{lines:?}");
            let (size, leases) = harness.pty(0);
            assert_eq!(size, (20, 300));
            assert_eq!(leases.len(), 1, "one lease, replaced: {leases:?}");
            assert_eq!((leases[0].1, leases[0].2), (20, 300));
            assert!(
                leases[0].3 <= Duration::from_secs(1) && leases[0].3 > Duration::from_millis(500),
                "{leases:?}"
            );
        }

        // No TTL: the default.
        harness.call(&guest, set_pty_size("llm-opt", 100, 30, json!({})));
        let (_, leases) = harness.pty(0);
        assert!(
            leases[0].3 <= Duration::from_secs(30) && leases[0].3 > Duration::from_secs(25),
            "{leases:?}"
        );

        // Release: the guest's lease goes, whatever viewer it names.
        let lines = harness.call(
            &guest,
            set_pty_size(
                "llm-opt",
                90,
                28,
                json!({"lock": false, "viewer_id": "owner-mac"}),
            ),
        );
        assert_eq!(lines[0]["result"]["locked"], false, "{lines:?}");
        assert_eq!(harness.pty(0), ((90, 28), Vec::new()));
        assert_eq!(harness.pty(1), ((80, 24), Vec::new()));
    }

    #[test]
    fn pane_set_pty_size_is_bound_to_a_live_grant() {
        let harness = start("resize-forged");
        let guest = harness.admit();
        let other = harness.pane_ids[1].clone();
        for target in [
            other.clone(),
            "other-agent".to_string(),
            format!("studio/{}", harness.pane_ids[0]),
            format!("studio/{}", guest.grant.terminal_id),
            "studio/llm-opt".to_string(),
            "w99:p99".to_string(),
        ] {
            let lines = harness.call(&guest, set_pty_size(&target, 40, 10, json!({})));
            assert_eq!(code(&lines), "guest_forbidden", "{target} -> {lines:?}");
        }
        let no_target = harness.call(
            &guest,
            json!({"id": "z", "method": "pane.set_pty_size", "params": {"cols": 40, "rows": 10, "lock": true}}),
        );
        assert_eq!(code(&no_target), "guest_forbidden", "{no_target:?}");
        assert_eq!(harness.pty(0), ((80, 24), Vec::new()));
        assert_eq!(harness.pty(1), ((80, 24), Vec::new()));

        harness.agent_exits();
        for lock in [true, false] {
            let lines = harness.call(
                &guest,
                set_pty_size("llm-opt", 40, 10, json!({"lock": lock})),
            );
            assert_eq!(code(&lines), "guest_paused", "lock {lock}: {lines:?}");
        }
        assert_eq!(harness.pty(0), ((80, 24), Vec::new()));
    }

    /// Poll until agent `index` holds no width lease.
    fn wait_for_no_lease(harness: &Harness, index: usize) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !harness.pty(index).1.is_empty() {
            assert!(Instant::now() < deadline, "{:?}", harness.pty(index));
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn the_guests_lease_ends_with_its_stream_or_its_revoke() {
        let harness = start("resize-lease");
        let guest = harness.admit();
        let resize = set_pty_size(
            "llm-opt",
            120,
            40,
            json!({"viewer_id": "v", "ttl_ms": 60_000}),
        );

        // The app closing its stream (it went away) drops the lease.
        let (reader, handle) = open_stream(&harness, &guest);
        assert_eq!(code(&harness.call(&guest, resize.clone())), "<success>");
        assert_eq!(harness.pty(0).1.len(), 1);
        drop(reader);
        handle.join().unwrap();
        wait_for_no_lease(&harness, 0);

        // A revoke closes the stream, which drops the lease.
        let (mut reader, handle) = open_stream(&harness, &guest);
        assert_eq!(code(&harness.call(&guest, resize)), "<success>");
        assert_eq!(harness.pty(0).1.len(), 1);
        crate::guest::revoke_at(harness.dir.0.clone(), RevokeTarget::Guest(&guest.guest_id))
            .unwrap();
        assert_eq!(stream_end(&mut reader)["error"]["code"], "guest_revoked");
        handle.join().unwrap();
        assert!(harness.pty(0).1.is_empty(), "{:?}", harness.pty(0));
    }

    #[test]
    fn a_resize_needs_one_of_the_guests_streams_open() {
        let harness = start("resize-stream");
        let guest = harness.admit();
        let resize = set_pty_size("llm-opt", 120, 40, json!({}));
        let lines = harness.call(&guest, resize.clone());
        assert_eq!(code(&lines), "guest_no_stream", "{lines:?}");
        assert_eq!(harness.pty(0), ((80, 24), Vec::new()));
        let release = harness.call(
            &guest,
            set_pty_size("llm-opt", 120, 40, json!({"lock": false})),
        );
        assert_eq!(code(&release), "<success>", "{release:?}");
        assert_eq!(
            harness.pty(0),
            ((80, 24), Vec::new()),
            "guest lock:false with no lease or stream must not perform a parting resize"
        );

        let (reader, handle) = open_stream(&harness, &guest);
        assert_eq!(code(&harness.call(&guest, resize.clone())), "<success>");
        drop(reader);
        handle.join().unwrap();
        wait_for_no_lease(&harness, 0);
        let lines = harness.call(&guest, resize);
        assert_eq!(code(&lines), "guest_no_stream", "{lines:?}");
        assert!(harness.pty(0).1.is_empty(), "{:?}", harness.pty(0));
    }

    #[test]
    fn the_lease_lasts_until_the_guests_last_stream_closes() {
        let harness = start("resize-streams");
        let guest = harness.admit();
        let (old_reader, old_handle) = open_stream(&harness, &guest);
        let (new_reader, new_handle) = open_stream(&harness, &guest);
        let resize = set_pty_size("llm-opt", 120, 40, json!({}));
        assert_eq!(code(&harness.call(&guest, resize)), "<success>");
        // The app remounted its view: the old stream closes, the new one watches.
        drop(old_reader);
        old_handle.join().unwrap();
        let (size, leases) = harness.pty(0);
        assert_eq!((size, leases.len()), ((120, 40), 1), "{leases:?}");
        drop(new_reader);
        new_handle.join().unwrap();
        assert!(harness.pty(0).1.is_empty(), "{:?}", harness.pty(0));
    }

    #[test]
    fn a_resize_that_lands_after_a_revoke_is_taken_back() {
        let harness = start("resize-revoked");
        let guest = harness.admit();
        let (mut reader, handle) = open_stream(&harness, &guest);
        let (dir, guest_id) = (harness.dir.0.clone(), guest.guest_id.clone());
        *harness
            .before_resize
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(Box::new(move |_: &mut App| {
                crate::guest::revoke_at(dir, RevokeTarget::Guest(&guest_id)).unwrap();
            }));
        let lines = harness.call(&guest, set_pty_size("llm-opt", 120, 40, json!({})));
        assert_eq!(code(&lines), "guest_revoked", "{lines:?}");
        assert!(harness.pty(0).1.is_empty(), "{:?}", harness.pty(0));
        assert_eq!(stream_end(&mut reader)["error"]["code"], "guest_revoked");
        handle.join().unwrap();
    }

    #[test]
    fn viewing_the_agent_writes_nothing_to_the_owners_log() {
        // Reading scrollback and resizing are what a watching guest does
        // continuously; logging them buried the owner's activity log.
        let harness = start("view-audit");
        let guest = harness.admit();
        let _stream = open_stream(&harness, &guest);
        for cols in [100, 110, 120] {
            let lines = harness.call(&guest, set_pty_size("llm-opt", cols, 30, json!({})));
            assert_eq!(code(&lines), "<success>", "{lines:?}");
        }
        assert_eq!(
            code(&harness.call(&guest, read("llm-opt", 80))),
            "<success>"
        );
        let audit = crate::guest::audit::read(&guest.dir, Some(&guest.guest_id), None, 50).unwrap();
        let methods: Vec<_> = audit
            .iter()
            .filter_map(|entry| entry.method.as_deref())
            .collect();
        assert!(
            !methods
                .iter()
                .any(|m| *m == "agent.read" || *m == "pane.set_pty_size"),
            "{audit:?}"
        );
    }

    #[test]
    fn no_frame_follows_a_pause_even_with_output_pending() {
        let harness = start("pause-frame");
        let guest = harness.admit();
        let (mut reader, handle) = open_stream_past_seed(&harness, &guest);
        harness.agent_exits();
        write_output(&harness);
        assert_eq!(next_is_close(&mut reader)["error"]["code"], "guest_paused");
        handle.join().unwrap();
    }

    #[test]
    fn no_frame_follows_a_revoke_even_with_output_pending() {
        let harness = start("revoke-frame");
        let guest = harness.admit();
        let (mut reader, handle) = open_stream_past_seed(&harness, &guest);
        crate::guest::revoke_at(harness.dir.0.clone(), RevokeTarget::Guest(&guest.guest_id))
            .unwrap();
        write_output(&harness);
        assert_eq!(next_is_close(&mut reader)["error"]["code"], "guest_revoked");
        handle.join().unwrap();
    }

    #[test]
    fn a_new_invite_for_the_same_terminal_closes_the_old_grants_stream() {
        let harness = start("replace-stream");
        let first = harness.admit_to(0);
        let (mut reader, handle) = open_stream(&harness, &first);
        let second = harness.admit_to(0);
        assert_ne!(first.guest_id, second.guest_id);
        assert_eq!(stream_end(&mut reader)["error"]["code"], "guest_revoked");
        handle.join().unwrap();
        let ping = harness.call(&first, json!({"id": "p", "method": "ping", "params": {}}));
        assert_eq!(code(&ping), "guest_revoked");
    }

    #[test]
    fn uploads_and_posts_need_a_running_agent_and_an_active_grant() {
        let harness = start("gram-state");
        let guest = harness.admit();
        let upload = json!({"id": "u", "method": "gram.upload_chunk", "params": {"upload_id": "up-1", "offset": 0, "data_base64": "aGk="}});
        let post =
            json!({"id": "g", "method": "gram.post", "params": {"text": "hello", "to": "llm-opt"}});
        harness.agent_exits();
        std::thread::sleep(Duration::from_millis(50));
        for request in [&upload, &post] {
            let lines = harness.call(&guest, request.clone());
            assert_eq!(code(&lines), "guest_paused", "{request} -> {lines:?}");
        }
        crate::guest::revoke_at(harness.dir.0.clone(), RevokeTarget::Guest(&guest.guest_id))
            .unwrap();
        for request in [&upload, &post] {
            let lines = harness.call(&guest, request.clone());
            assert_eq!(code(&lines), "guest_revoked", "{request} -> {lines:?}");
        }
    }

    /// Points the Gram store at a scratch config dir for one test.
    pub(in crate::api::server) struct ConfigHome {
        previous: Option<std::ffi::OsString>,
        dir: std::path::PathBuf,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl ConfigHome {
        pub(in crate::api::server) fn new(tag: &str) -> Self {
            let lock = crate::config::test_config_env_lock()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let dir = std::env::temp_dir().join(format!(
                "herdr-guest-cfg-{tag}-{}-{}",
                std::process::id(),
                now_ms()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let previous = std::env::var_os("XDG_CONFIG_HOME");
            std::env::set_var("XDG_CONFIG_HOME", &dir);
            Self {
                previous,
                dir,
                _lock: lock,
            }
        }
    }

    impl Drop for ConfigHome {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(value) => std::env::set_var("XDG_CONFIG_HOME", value),
                None => std::env::remove_var("XDG_CONFIG_HOME"),
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn every_guest_success_reply_carries_only_guest_fields() {
        let _config = ConfigHome::new("replies");
        let harness = start("replies");
        let guest = harness.admit();
        let agent_keys = set(&AGENT_VIEW_KEYS);
        let error_keys = set(&["code", "message"]);

        let pong = harness.call(&guest, json!({"id": "p", "method": "ping", "params": {}}));
        assert_eq!(keys(&pong[0]), set(&["id", "result"]));
        assert_eq!(
            keys(&pong[0]["result"]),
            set(&["type", "version", "protocol", "capabilities"])
        );
        assert_eq!(
            pong[0]["result"]["capabilities"],
            json!({
                "agent_transcript": true,
                "agent_transcript_review": true,
                "agent_transcript_ci": true,
                "agent_avatar": true,
                "gram_thumbnails": true,
                "ask_form": true,
                "ask_dismiss": true,
                "agent_topics": true,
                "agent_transcript_topic": true,
                "agent_topic_suggestions": true,
                "transcript_relay_entries": true,
                "transcript_agy": true,
            "transcript_claude": true,
            "transcript_codex": true,
                "transcript_origin_updates": true,
                "transcript_images": true,
                "transcript_compacting": true,
                "fs_read_file": true,
                "fs_read_range": true,
                "guest_tools": true,
                "pane_show_tool": true,
                "pane_show_tool_url": true,
                "transcript_web_images": true,
                "agent_files": true,
                "events_v2": true
            }),
            "only what the gate serves"
        );

        let prompt = harness.call(
            &guest,
            json!({"id": "a", "method": "agent.prompt", "params": {"target": "llm-opt", "text": "hi"}}),
        );
        assert_eq!(keys(&prompt[0]), set(&["id", "result"]), "{prompt:?}");
        assert_eq!(
            keys(&prompt[0]["result"]),
            set(&["type", "agent", "delivery"])
        );
        assert_eq!(keys(&prompt[0]["result"]["agent"]), agent_keys);

        // The waiting form ends in a projected success or a bare error.
        let waited = harness.call(
            &guest,
            json!({"id": "w", "method": "agent.prompt", "params": {"target": "llm-opt", "text": "again", "wait": {"until": ["idle", "working", "blocked", "done", "unknown"], "timeout_ms": 400}}}),
        );
        let reply = waited.last().unwrap();
        match reply.get("result") {
            Some(result) => {
                assert_eq!(keys(result), set(&["type", "agent", "delivery"]), "{reply}");
                assert_eq!(keys(&result["agent"]), agent_keys);
            }
            None => assert_eq!(keys(&reply["error"]), error_keys, "{reply}"),
        }

        let upload = harness.call(
            &guest,
            json!({"id": "u", "method": "gram.upload_chunk", "params": {"upload_id": "up-1", "offset": 0, "data_base64": "aGk="}}),
        );
        assert_eq!(upload[0], json!({"id": "u", "result": {"type": "ok"}}));

        let post = harness.call(
            &guest,
            json!({"id": "g", "method": "gram.post", "params": {"text": "notes", "file": {"upload_id": "up-1", "name": "a.txt", "mime": "text/plain"}}}),
        );
        assert_eq!(keys(&post[0]), set(&["id", "result"]), "{post:?}");
        assert_eq!(keys(&post[0]["result"]), set(&["type", "message"]));
        let message = &post[0]["result"]["message"];
        assert_eq!(
            keys(message),
            set(&["id", "from", "to", "text", "created_unix_ms", "file"])
        );
        assert_eq!(
            keys(&message["file"]),
            set(&["name", "size", "mime", "sha256"])
        );
        assert_eq!(message["from"], "plotarmordev (via HerdrUp)");
        assert_eq!(message["to"], "llm-opt");

        let (mut reader, handle) = open_stream(&harness, &guest);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let seed: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            keys(&seed),
            set(&["stream", "frame", "seq", "epoch", "cols", "rows", "data_b64"])
        );
        harness.agent_exits();
        let end = stream_end(&mut reader);
        assert_eq!(keys(&end), set(&["id", "error"]));
        assert_eq!(keys(&end["error"]), error_keys);
        handle.join().unwrap();
    }

    #[test]
    fn a_paused_agent_is_still_listed_from_the_grant() {
        let harness = start("paused-view");
        let guest = harness.admit();
        harness.agent_exits();
        let list = harness.call(
            &guest,
            json!({"id": "l", "method": "agent.list", "params": {}}),
        );
        let get = harness.call(
            &guest,
            json!({"id": "g", "method": "agent.get", "params": {"target": guest.grant.terminal_id}}),
        );
        let agents = list[0]["result"]["agents"].as_array().unwrap();
        assert_eq!(agents.len(), 1, "{list:?}");
        for agent in [&agents[0], &get[0]["result"]["agent"]] {
            assert_eq!(keys(agent), set(&AGENT_VIEW_KEYS), "{agent}");
            assert_eq!(agent["guest_running"], false);
            assert_eq!(agent["agent_status"], "unknown");
            assert_eq!(agent["name"], "llm-opt");
            assert_eq!(agent["terminal_id"], guest.grant.terminal_id.as_str());
            assert_eq!(agent["pane_id"], harness.pane_ids[0].as_str());
        }
    }

    #[test]
    fn a_restarted_agent_regains_access_but_a_renamed_or_other_kind_does_not() {
        let harness = start("restart");
        let guest = harness.admit();
        let prompt = |target: &str, text: &str| {
            harness.call(
                &guest,
                json!({"id": "p", "method": "agent.prompt", "params": {"target": target, "text": text}}),
            )
        };
        harness.agent_exits();
        assert_eq!(code(&prompt("llm-opt", "while away")), "guest_paused");

        harness.agent_restarts(crate::detect::Agent::Pi, "llm-opt", "session-restarted");
        let lines = prompt("llm-opt", "welcome back");
        assert_eq!(lines[0]["result"]["type"], "agent_prompted", "{lines:?}");
        let written = harness.pty_text(0, Duration::from_millis(600));
        assert!(
            written.contains("plotarmordev (via HerdrUp): welcome back"),
            "{written:?}"
        );
        let stored = crate::guest::store::load_store(&guest.dir).unwrap();
        let record = stored
            .guests
            .iter()
            .find(|record| record.guest_id == guest.guest_id)
            .unwrap();
        assert_eq!(
            record.grant.agent_session.as_ref().unwrap().value,
            "session-restarted"
        );
        let list = harness.call(
            &guest,
            json!({"id": "l", "method": "agent.list", "params": {}}),
        );
        assert_eq!(list[0]["result"]["agents"][0]["guest_running"], true);
        let resumed = crate::guest::audit::read(&guest.dir, Some(&guest.guest_id), None, 50)
            .unwrap()
            .iter()
            .filter(|entry| entry.event == GuestAuditEvent::Resumed)
            .count();
        assert_eq!(resumed, 1, "resumed is audited once per new session");

        harness.agent_restarts(crate::detect::Agent::Pi, "renamed", "session-renamed");
        assert_eq!(code(&prompt("llm-opt", "x")), "guest_paused");
        assert_eq!(code(&prompt(&guest.grant.terminal_id, "x")), "guest_paused");
        assert_eq!(code(&prompt("renamed", "x")), "guest_forbidden");

        harness.agent_restarts(crate::detect::Agent::Claude, "llm-opt", "session-claude");
        assert_eq!(code(&prompt("llm-opt", "x")), "guest_paused");
        assert!(harness.pty_text(0, Duration::from_millis(200)).is_empty());
    }

    #[test]
    fn grant_matching_follows_name_and_kind_not_the_session() {
        let grant = crate::guest::store::tests::grant();
        let agent: AgentInfo = serde_json::from_value(json!({
            "terminal_id": grant.terminal_id, "name": "llm-opt", "agent": "pi",
            "agent_status": "idle",
            "agent_session": {"source": "herdr", "agent": "pi", "kind": "id", "value": "new"},
            "workspace_id": "w", "tab_id": "t", "pane_id": "w1:p1",
            "focused": false, "revision": 1
        }))
        .unwrap();
        assert!(
            grant_matches(&grant, &agent),
            "a new session keeps the grant"
        );
        let mut other = agent.clone();
        other.name = Some("renamed".into());
        assert!(!grant_matches(&grant, &other));
        let mut other = agent.clone();
        other.agent = Some("claude".into());
        assert!(!grant_matches(&grant, &other));
        let mut other = agent.clone();
        other.agent = None;
        assert!(!grant_matches(&grant, &other));
        let mut other = agent.clone();
        other.terminal_id = "term_2".into();
        assert!(!grant_matches(&grant, &other));
        let mut other = agent.clone();
        other.machine_id = Some("studio".into());
        assert!(!grant_matches(&grant, &other));
        let mut other = agent.clone();
        other.archived = Some(crate::api::schema::AgentArchivedInfo {
            at: "2026-09-28T00:00:00Z".into(),
            by: "owner".into(),
            reason: None,
        });
        assert!(!grant_matches(&grant, &other));
        let mut kinded = grant.clone();
        kinded.agent_kind = Some("claude".into());
        assert!(
            !grant_matches(&kinded, &agent),
            "agent_kind wins over the session"
        );
    }

    #[test]
    fn ping_is_allowed() {
        let harness = start("ping");
        let guest = harness.admit();
        let lines = harness.call(&guest, json!({"id": "p", "method": "ping", "params": {}}));
        assert_eq!(lines[0]["result"]["type"], "pong", "{lines:?}");
    }

    /// The guest store in the harness's directory and its real `App`, behind
    /// the real relay link. Only the directory and API context differ from
    /// the daemon's `DaemonGuestHost`.
    struct StoreHost {
        dir: std::path::PathBuf,
        relay_url: String,
        api_tx: ApiRequestSender,
        event_hub: EventHub,
        running: Arc<AtomicBool>,
    }

    impl GuestHost for StoreHost {
        type Principal = GuestPrincipal;

        fn host_info(&self) -> std::io::Result<HostInfo> {
            let (host, node_secret) = crate::guest::store::load_host(&self.dir)?;
            Ok(HostInfo {
                host_id: host.host_id,
                relay_secret: host.relay_secret,
                node_secret,
                relay_url: self.relay_url.clone(),
            })
        }

        fn link_wanted(&self) -> bool {
            crate::guest::store::link_wanted_in(&self.dir, now_ms())
        }

        fn admit(&self, device_pub: [u8; 32], hello: &Value) -> LinkAdmission<GuestPrincipal> {
            match admit_in(self.dir.clone(), device_pub, hello) {
                Admission::Admitted {
                    principal,
                    reply,
                    account,
                } => LinkAdmission::Admitted {
                    principal,
                    reply,
                    account,
                },
                Admission::Refused(code) => LinkAdmission::Refused(code),
            }
        }

        fn serve(&self, principal: GuestPrincipal, stream: UnixStream) {
            let _ = serve_guest_with(
                &self.api_tx,
                &self.event_hub,
                &self.running,
                principal,
                stream,
            );
        }

        fn refresh_account(
            &self,
            session: &crate::guest::AccountSession,
            jws: &str,
        ) -> Result<u64, &'static str> {
            crate::guest::refresh_account_in(
                &self.dir,
                &crate::guest::account::Env::PRODUCTION,
                session,
                jws,
            )
        }

        fn set_link_status(&self, _: LinkState, _: Option<String>) {}

        fn subscribe_changes(&self) -> std_mpsc::Receiver<()> {
            crate::guest::subscribe_changes()
        }
    }

    #[test]
    fn a_guest_prompt_claiming_the_app_source_is_not_the_owners() {
        let harness = start("guest-input-source");
        let guest = harness.admit();
        let prompt = json!({"id": "p1", "method": "agent.prompt", "params": {
            "target": "llm-opt", "text": "ship it", "input_source": "app"
        }});
        let reply = harness.call(&guest, prompt);
        assert_eq!(reply[0]["result"]["type"], "agent_prompted", "{reply:?}");
        let (tx, rx) = std_mpsc::channel();
        harness
            .control
            .send(Box::new(move |app: &mut App| {
                let pane = app.state.workspaces[0].tabs[0].root_pane;
                let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane]
                    .attached_terminal_id
                    .clone();
                let terminal = &app.state.terminals[&terminal_id];
                let marks: Vec<_> = terminal
                    .brokered_prompts
                    .delivered()
                    .iter()
                    .map(|prompt| prompt.origin)
                    .collect();
                let _ = tx.send((terminal.turn_origin, marks));
            }))
            .unwrap();
        let (origin, marks) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(origin, Some(crate::terminal::TurnOrigin::Other));
        assert_eq!(
            marks,
            [crate::terminal::TurnOrigin::Other],
            "a guest prompt is remembered as not the owner's"
        );
    }

    #[test]
    fn guest_through_the_relay_link_prompts_the_agent_until_revoked() {
        let harness = start("guest-link-e2e");
        let dir = harness.dir.0.clone();
        let (identity, node_secret) = crate::guest::store::load_host(&dir).unwrap();
        let invite = harness.invite(0, "plotarmordev");
        // Another pending invite keeps the link wanted after the revoke.
        harness.invite(0, "second-guest");

        let stub = StubRelay::new();
        let host = Arc::new(StoreHost {
            dir: dir.clone(),
            relay_url: stub.url.clone(),
            api_tx: harness.api_tx.clone(),
            event_hub: harness.event_hub.clone(),
            running: Arc::clone(&harness.running),
        });
        let _link = GuestLink::start(host).unwrap();
        let mut relay = stub.accept_host(&identity.host_id, &identity.relay_secret);

        let device = Device {
            secret: [0x17; 32],
            host_pub: crate::guest::store::x25519_public(&node_secret),
            host_id: identity.host_id.clone(),
        };
        let accept = json!({"v": 1, "invite_id": invite.record.invite_id, "secret": invite.secret, "device": "iPhone"});
        let (reply, guest) = device.connect(&mut relay, 41, &accept);
        assert_eq!(reply["ok"], true, "{reply}");
        assert_eq!(reply["name"], "plotarmordev");
        assert_eq!(reply["agent"]["name"], "llm-opt");
        assert_eq!(reply["features"]["multi_request"], true, "{reply}");
        let guest_id = reply["guest_id"].as_str().unwrap().to_owned();

        // Requests in turn on the one session, each answered on it, until the
        // guest leaves.
        let mut guest = guest.unwrap();
        let prompt = json!({"id": "p1", "method": "agent.prompt", "params": {"target": "llm-opt", "text": "ship it"}});
        guest.send(&mut relay, &format!("{prompt}\n"));
        let (line, _) = guest.recv_line(&mut relay);
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["result"]["type"], "agent_prompted", "{response}");
        let get = json!({"id": "g1", "method": "agent.get", "params": {"target": "llm-opt"}});
        guest.send(&mut relay, &format!("{get}\n"));
        let (line, _) = guest.recv_line(&mut relay);
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["id"], "g1", "{response}");
        assert_eq!(response["result"]["agent"]["name"], "llm-opt", "{response}");
        relay.close_session(41);
        let written = harness.pty_text(0, Duration::from_secs(2));
        assert!(
            written.contains("plotarmordev (via HerdrUp): ship it"),
            "the labeled prompt reached the agent's PTY: {written:?}"
        );

        // A returning guest streams the pane until revoked; the link then
        // closes the session.
        let (reply, guest) = device.connect(&mut relay, 42, &json!({"v": 1}));
        assert_eq!(reply["guest_id"], guest_id.as_str(), "{reply}");
        let mut guest = guest.unwrap();
        let stream = json!({"id": "s", "method": "pane.stream", "params": {"pane_id": "llm-opt"}});
        guest.send(&mut relay, &format!("{stream}\n"));
        let (line, _) = guest.recv_line(&mut relay);
        let started: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(started["result"]["type"], "stream_started", "{started}");

        crate::guest::revoke_at(dir, RevokeTarget::Guest(&guest_id)).unwrap();
        let end = loop {
            let (line, _) = guest.recv_line(&mut relay);
            let value: Value = serde_json::from_str(&line).unwrap();
            if value.get("error").is_some() {
                break value;
            }
        };
        assert_eq!(end["error"]["code"], "guest_revoked", "{end}");
        assert_eq!(relay.closed(42), "");

        // The revoked device is refused at the handshake.
        let (reply, guest) = device.connect(&mut relay, 43, &json!({"v": 1}));
        assert_eq!(reply, json!({"ok": false, "error": "revoked"}));
        assert!(guest.is_none());
        assert_eq!(relay.closed(43), "revoked");
        assert!(harness.pty_text(0, Duration::from_millis(200)).is_empty());
    }

    /// An owner request straight to the app.
    fn owner(harness: &Harness, request: Value) -> Value {
        let request: Request = serde_json::from_value(request).unwrap();
        serde_json::from_str(&dispatch_to_app_with_timeout(
            request,
            &harness.api_tx,
            None,
        ))
        .unwrap()
    }

    /// The pane an agent of the harness runs in, by name.
    fn pane_of(harness: &Harness, agent: &str) -> Option<String> {
        let index = ["llm-opt", "other-agent"]
            .iter()
            .position(|name| *name == agent)?;
        Some(harness.pane_ids[index].clone())
    }

    fn sent_id(sent: &Value) -> String {
        sent["result"]["message"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("sent: {sent}"))
            .to_string()
    }

    /// A Gram to the owner labeled `from`, sent from `pane` as `herdr gram send`
    /// in that pane would (no pane: sent from outside any pane); returns its id.
    fn send_gram_as(harness: &Harness, pane: Option<String>, from: &str, text: &str) -> String {
        sent_id(&owner(
            harness,
            json!({"id": "s", "method": "gram.send", "params": {"text": text, "from": from, "caller_pane_id": pane}}),
        ))
    }

    /// An agent's Gram to the owner from its own pane; returns its id.
    fn send_gram(harness: &Harness, from: &str, text: &str) -> String {
        send_gram_as(harness, pane_of(harness, from), from, text)
    }

    /// An agent's Gram from its pane carrying a file holding `hello`.
    fn send_file(harness: &Harness, from: &str, name: &str) -> String {
        let upload = format!("up-{name}");
        let staged = owner(
            harness,
            json!({"id": "u", "method": "gram.upload_chunk", "params": {"upload_id": upload, "offset": 0, "data_base64": "aGVsbG8="}}),
        );
        assert_eq!(staged["result"]["type"], "ok", "{staged}");
        sent_id(&owner(
            harness,
            json!({"id": "s", "method": "gram.send", "params": {"text": "", "from": from, "caller_pane_id": pane_of(harness, from), "file": {"upload_id": upload, "name": name, "mime": "text/plain"}}}),
        ))
    }

    fn guest_list(harness: &Harness, guest: &GuestPrincipal, params: Value) -> Value {
        let lines = harness.call(
            guest,
            json!({"id": "l", "method": "gram.list", "params": params}),
        );
        lines[0]["result"].clone()
    }

    fn texts(result: &Value) -> Vec<String> {
        result["messages"]
            .as_array()
            .unwrap_or_else(|| panic!("messages: {result}"))
            .iter()
            .map(|message| message["text"].as_str().unwrap().to_string())
            .collect()
    }

    fn read_marks(result: &Value) -> Vec<(String, bool)> {
        result["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|message| {
                (
                    message["id"].as_str().unwrap().to_string(),
                    message["read"].as_bool().unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn grams_named_like_the_agent_but_sent_by_another_are_hidden() {
        let _config = ConfigHome::new("gram-impostor");
        let harness = start("gram-impostor");
        let guest = harness.admit_with(0, true);
        let other_pane = pane_of(&harness, "other-agent");
        let elsewhere = send_gram_as(&harness, other_pane, "llm-opt", "same name, other pane");
        let no_pane = send_gram_as(&harness, None, "llm-opt", "same name, no pane");
        // What a Gram relayed from another machine's `llm-opt` stores.
        crate::persist::gram::append(crate::persist::gram::GramItem {
            expired_file: None,
            id: "relay-remote".into(),
            direction: crate::persist::gram::GramDirection::AgentToOwner,
            from: "llm-opt".into(),
            to: None,
            text: "same name, relayed".into(),
            grabbed_by: None,
            grabbed_unix_ms: None,
            created_unix_ms: now_ms(),
            read_by_owner: false,
            file: None,
            origin_id: String::new(),
            sender: None,
            relayed_from: None,
            relayed_pane_id: None,
            relayed_sender: None,
            recipient_identity: None,
            reply_to: None,
            reply_preview: None,
            notification: None,
            sender_default_session: None,
            sender_agent_name: None,
            posted_by_guest_id: None,
            recipient_terminal_id: None,
            recipient_occupant: None,
            local_received_unix_ms: None,
            recipient_bound_on_coordinator: false,
            bound_to: None,
        })
        .unwrap();
        send_gram(&harness, "llm-opt", "the granted agent");

        let result = guest_list(&harness, &guest, json!({}));
        assert_eq!(texts(&result), ["the granted agent"]);
        for id in [elsewhere.as_str(), no_pane.as_str(), "relay-remote"] {
            let lines = harness.call(
                &guest,
                json!({"id": "m", "method": "gram.mark_read", "params": {"ids": [id]}}),
            );
            assert_eq!(code(&lines), "guest_forbidden", "{id}");
        }
    }

    #[test]
    fn a_shared_guest_sees_the_agents_grams_since_its_grant_and_its_own_posts() {
        let _config = ConfigHome::new("gram-visible");
        let harness = start("gram-visible");
        send_gram(&harness, "llm-opt", "before the grant");
        std::thread::sleep(Duration::from_millis(5));
        let guest = harness.admit_with(0, true);
        send_gram(&harness, "llm-opt", "after the grant");
        send_gram(&harness, "other-agent", "another agent");
        let posted = owner(
            &harness,
            json!({"id": "o", "method": "gram.post", "params": {"text": "from the owner", "to": "llm-opt"}}),
        );
        assert!(posted.get("result").is_some(), "{posted}");
        let own = harness.call(
            &guest,
            json!({"id": "g", "method": "gram.post", "params": {"text": "from the guest"}}),
        );
        let own_id = own[0]["result"]["message"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        let result = guest_list(&harness, &guest, json!({}));
        assert_eq!(result["type"], "guest_gram_list");
        assert_eq!(texts(&result), ["from the guest", "after the grant"]);
        assert_eq!(result["has_more"], false);
        let messages = result["messages"].as_array().unwrap();
        assert_eq!(messages[0]["direction"], "owner_to_agent");
        assert_eq!(messages[0]["from"], "plotarmordev (via HerdrUp)");
        assert_eq!(messages[0]["read"], true);
        assert_eq!(messages[1]["direction"], "agent_to_owner");
        assert_eq!(messages[1]["from"], "llm-opt");
        assert_eq!(messages[1]["read"], false);
        assert_eq!(
            keys(&messages[1]),
            set(&["id", "direction", "from", "text", "created_unix_ms", "read"])
        );

        let first = guest_list(&harness, &guest, json!({"limit": 1}));
        assert_eq!(texts(&first), ["from the guest"]);
        assert_eq!(first["has_more"], true);
        let next = guest_list(&harness, &guest, json!({"limit": 1, "before_id": own_id}));
        assert_eq!(texts(&next), ["after the grant"]);
        assert_eq!(next["has_more"], false);
        let stale = harness.call(
            &guest,
            json!({"id": "l", "method": "gram.list", "params": {"before_id": "gram-missing"}}),
        );
        assert_eq!(code(&stale), "invalid_params");
    }

    /// A harness whose app follows renames in the guest store it serves.
    fn start_renaming(tag: &str) -> Harness {
        let mut harness = start(tag);
        harness.dir = TempDir(crate::guest::store::guest_dir());
        harness
    }

    /// The owner renames agent `index`, as `herdr agent rename` would.
    fn rename(harness: &Harness, index: usize, name: &str) {
        let renamed = owner(
            harness,
            json!({"id": "r", "method": "agent.rename", "params": {"target": harness.pane_ids[index], "name": name}}),
        );
        assert_eq!(renamed["result"]["agent"]["name"], name, "{renamed}");
    }

    /// The owner clears agent `index`'s name, as `herdr agent rename --clear`.
    fn clear_name(harness: &Harness, index: usize) {
        let cleared = owner(
            harness,
            json!({"id": "r", "method": "agent.rename", "params": {"target": harness.pane_ids[index]}}),
        );
        assert!(cleared["result"]["agent"].is_object(), "{cleared}");
        assert!(cleared["result"]["agent"]["name"].is_null(), "{cleared}");
    }

    /// Admit the guest's device again, as the relay link does for every
    /// request; returns the principal and the admission reply.
    fn readmit(harness: &Harness, guest: &GuestPrincipal) -> (GuestPrincipal, Value) {
        let hello = json!({"v": 1, "guest_id": guest.guest_id});
        match admit_in(harness.dir.0.clone(), [4; 32], &hello) {
            Admission::Admitted {
                principal, reply, ..
            } => (principal, reply),
            Admission::Refused(error) => panic!("refused: {error}"),
        }
    }

    fn prompt_request(target: &str, text: &str) -> Value {
        json!({"id": "p", "method": "agent.prompt", "params": {"target": target, "text": text}})
    }

    /// #327: the grant is the terminal's agent, so it follows the agent when
    /// the owner names it again after clearing its name.
    #[test]
    fn a_guest_keeps_its_agent_named_again_after_a_clear() {
        let _config = ConfigHome::new("rename-clear");
        let harness = start_renaming("rename-clear");
        let admitted = harness.admit();
        let terminal_id = admitted.grant.terminal_id.clone();
        let get = |guest: &GuestPrincipal, target: &str| {
            harness.call(
                guest,
                json!({"id": "g", "method": "agent.get", "params": {"target": target}}),
            )
        };

        // While it has no name the guest is paused and sees the agent under
        // the last name it had.
        clear_name(&harness, 0);
        let (guest, _) = readmit(&harness, &admitted);
        let lines = harness.call(&guest, prompt_request(&terminal_id, "unnamed"));
        assert_eq!(code(&lines), "guest_paused", "{lines:?}");
        let lines = get(&guest, &terminal_id);
        let agent = &lines[0]["result"]["agent"];
        assert_eq!(agent["guest_running"], false, "{lines:?}");
        assert_eq!(agent["name"], "llm-opt", "{lines:?}");

        // Another terminal takes the free name: it gets nothing.
        rename(&harness, 1, "llm-opt");
        let lines = harness.call(&guest, prompt_request("llm-opt", "impostor"));
        assert_eq!(code(&lines), "guest_paused", "{lines:?}");
        let lines = harness.call(&guest, prompt_request(&harness.pane_ids[1], "impostor"));
        assert_eq!(code(&lines), "guest_forbidden", "{lines:?}");
        assert!(harness.pty_text(1, Duration::from_millis(200)).is_empty());

        // Named again, the agent is the guest's under its new name.
        rename(&harness, 0, "llm-back");
        let (guest, reply) = readmit(&harness, &admitted);
        assert_eq!(reply["agent"]["name"], "llm-back", "{reply}");
        for target in ["llm-back", terminal_id.as_str()] {
            let lines = get(&guest, target);
            let agent = &lines[0]["result"]["agent"];
            assert_eq!(agent["name"], "llm-back", "{target} -> {lines:?}");
            assert_eq!(agent["guest_running"], true, "{target} -> {lines:?}");
        }
        let lines = harness.call(&guest, prompt_request("llm-back", "named again"));
        assert_eq!(lines[0]["result"]["type"], "agent_prompted", "{lines:?}");
        // A connection admitted before the clear follows it too.
        let lines = harness.call(&admitted, prompt_request(&terminal_id, "same connection"));
        assert_eq!(lines[0]["result"]["type"], "agent_prompted", "{lines:?}");
        let written = harness.pty_text(0, Duration::from_millis(600));
        assert!(
            written.contains("plotarmordev (via HerdrUp): named again")
                && written.contains("plotarmordev (via HerdrUp): same connection"),
            "{written:?}"
        );

        // The old name, now another terminal's, no longer names the grant.
        for target in ["llm-opt", harness.pane_ids[1].as_str()] {
            let lines = harness.call(&guest, prompt_request(target, "impostor"));
            assert_eq!(code(&lines), "guest_forbidden", "{target} -> {lines:?}");
        }
        assert!(harness.pty_text(1, Duration::from_millis(200)).is_empty());
        let stored = crate::guest::store::active_grant(&harness.dir.0, &guest.guest_id).unwrap();
        assert_eq!(stored.terminal_id, terminal_id);
        assert_eq!(stored.agent_name.as_deref(), Some("llm-back"));
    }

    /// The agent left its pane but the pane still holds its session. An owner
    /// rename there carries the guest's grant along; a clear forgets the
    /// pane's claim and grants nothing, to this pane or to whoever takes the
    /// name.
    #[test]
    fn a_guest_follows_a_rename_of_the_pane_its_agent_left() {
        let _config = ConfigHome::new("rename-inactive");
        let harness = start_renaming("rename-inactive");
        let admitted = harness.admit();
        let terminal_id = admitted.grant.terminal_id.clone();
        harness.agent_exits();

        rename(&harness, 0, "llm-parked");
        let (guest, reply) = readmit(&harness, &admitted);
        assert_eq!(reply["agent"]["name"], "llm-parked", "{reply}");
        let lines = harness.call(&guest, prompt_request(&terminal_id, "nobody home"));
        assert_eq!(code(&lines), "guest_paused", "{lines:?}");

        clear_name(&harness, 0);
        rename(&harness, 1, "llm-parked");
        let (guest, reply) = readmit(&harness, &admitted);
        assert_eq!(reply["agent"]["name"], "llm-parked", "{reply}");
        let lines = harness.call(&guest, prompt_request(&harness.pane_ids[1], "impostor"));
        assert_eq!(code(&lines), "guest_forbidden", "{lines:?}");
        assert!(harness.pty_text(1, Duration::from_millis(200)).is_empty());
        let again = owner(
            &harness,
            json!({"id": "r", "method": "agent.rename", "params": {"target": harness.pane_ids[0], "name": "llm-back"}}),
        );
        assert_eq!(again["error"]["code"], "agent_not_found", "{again}");
        let stored = crate::guest::store::load_store(&harness.dir.0).unwrap();
        assert_eq!(stored.guests.len(), 1, "no grant was made");
        assert_eq!(stored.guests[0].grant.terminal_id, terminal_id);
        assert_eq!(
            stored.guests[0].grant.agent_name.as_deref(),
            Some("llm-parked")
        );
    }

    #[test]
    fn an_owner_rename_keeps_the_guest_on_the_agent_under_its_new_name() {
        let _config = ConfigHome::new("rename-access");
        let harness = start_renaming("rename-access");
        let _sessions = omp_sessions(&harness);
        let admitted = harness.admit();
        let terminal_id = admitted.grant.terminal_id.clone();
        rename(&harness, 0, "llm-renamed");

        let (guest, reply) = readmit(&harness, &admitted);
        assert_eq!(reply["agent"]["name"], "llm-renamed", "{reply}");
        assert_eq!(reply["agent"]["target"], terminal_id.as_str(), "{reply}");
        let list = harness.call(
            &guest,
            json!({"id": "l", "method": "agent.list", "params": {}}),
        );
        let agents = list[0]["result"]["agents"]
            .as_array()
            .unwrap_or_else(|| panic!("{list:?}"));
        assert_eq!(agents.len(), 1, "{list:?}");
        assert_eq!(agents[0]["name"], "llm-renamed", "{list:?}");
        assert_eq!(agents[0]["guest_running"], true, "{list:?}");
        for target in [
            "llm-renamed",
            terminal_id.as_str(),
            harness.pane_ids[0].as_str(),
        ] {
            let get = harness.call(
                &guest,
                json!({"id": "g", "method": "agent.get", "params": {"target": target}}),
            );
            assert_eq!(
                get[0]["result"]["agent"]["name"], "llm-renamed",
                "{target} -> {get:?}"
            );
            let lines = harness.call(&guest, transcript(target));
            assert_eq!(code(&lines), "<success>", "{target} -> {lines:?}");
        }
        let lines = harness.call(&guest, prompt_request("llm-renamed", "after the rename"));
        assert_eq!(lines[0]["result"]["type"], "agent_prompted", "{lines:?}");
        let written = harness.pty_text(0, Duration::from_millis(600));
        assert!(
            written.contains("plotarmordev (via HerdrUp): after the rename"),
            "{written:?}"
        );
        // A connection admitted before the rename follows it too.
        let lines = harness.call(&admitted, prompt_request(&terminal_id, "same connection"));
        assert_eq!(lines[0]["result"]["type"], "agent_prompted", "{lines:?}");
        // The old name no longer names the grant.
        let old = harness.call(
            &guest,
            json!({"id": "g", "method": "agent.get", "params": {"target": "llm-opt"}}),
        );
        assert_eq!(code(&old), "guest_forbidden", "{old:?}");

        let stored = crate::guest::store::load_store(&harness.dir.0).unwrap();
        let record = stored
            .guests
            .iter()
            .find(|record| record.guest_id == guest.guest_id)
            .unwrap();
        assert!(!record.revoked);
        assert_eq!(record.grant.terminal_id, terminal_id);
        assert_eq!(record.grant.agent_name.as_deref(), Some("llm-renamed"));

        // Paused, the agent is described from the grant under its new name.
        harness.agent_exits();
        let (guest, _) = readmit(&harness, &admitted);
        let list = harness.call(
            &guest,
            json!({"id": "l", "method": "agent.list", "params": {}}),
        );
        let agent = &list[0]["result"]["agents"][0];
        assert_eq!(agent["guest_running"], false, "{list:?}");
        assert_eq!(agent["name"], "llm-renamed", "{list:?}");
    }

    /// The next stream line that is not a heartbeat.
    fn next_past_pings(reader: &mut BufReader<UnixStream>) -> Value {
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).unwrap() > 0, "the stream ended");
            let value: Value = serde_json::from_str(&line).unwrap();
            if value["frame"] != "ping" {
                return value;
            }
        }
    }

    #[test]
    fn a_guests_live_stream_runs_on_across_a_rename() {
        let _config = ConfigHome::new("rename-stream");
        let harness = start_renaming("rename-stream");
        let guest = harness.admit();
        let (mut reader, handle) = open_stream_past_seed(&harness, &guest);
        rename(&harness, 0, "llm-renamed");
        // Every frame asks the watch first: output written after the rename
        // reaches the guest only while the stream still holds the grant.
        write_output(&harness);
        let frame = next_past_pings(&mut reader);
        assert_eq!(frame["frame"], "data", "{frame}");
        crate::guest::revoke_at(harness.dir.0.clone(), RevokeTarget::Guest(&guest.guest_id))
            .unwrap();
        let end = stream_end(&mut reader);
        assert_eq!(end["error"]["code"], "guest_revoked", "{end}");
        handle.join().unwrap();
    }

    /// #359: a revoke reaches the store before it trips the live flag. In
    /// between, a renamed grant's stream finds no stored grant: it must close
    /// as revoked, not paused.
    #[test]
    fn a_renamed_grants_stream_closes_as_revoked_once_the_store_says_so() {
        let _config = ConfigHome::new("rename-revoke");
        let harness = start_renaming("rename-revoke");
        let guest = harness.admit();
        let (mut reader, handle) = open_stream_past_seed(&harness, &guest);
        rename(&harness, 0, "llm-renamed");
        crate::guest::store::revoke_in(
            &harness.dir.0,
            RevokeTarget::Guest(&guest.guest_id),
            now_ms(),
        )
        .unwrap()
        .expect("an active guest");
        write_output(&harness);
        assert_eq!(next_is_close(&mut reader)["error"]["code"], "guest_revoked");
        handle.join().unwrap();
    }

    #[test]
    fn a_renamed_agents_grams_from_before_and_after_the_rename_stay_with_its_guest() {
        let _config = ConfigHome::new("rename-gram");
        let harness = start_renaming("rename-gram");
        let tick = || std::thread::sleep(Duration::from_millis(5));
        let admitted = harness.admit_with(0, true);
        let post = |guest: &GuestPrincipal, params: Value| {
            let lines = harness.call(
                guest,
                json!({"id": "g", "method": "gram.post", "params": params}),
            );
            assert_eq!(code(&lines), "<success>", "{lines:?}");
        };
        send_gram(&harness, "llm-opt", "agent before");
        tick();
        post(&admitted, json!({"text": "guest before"}));
        tick();
        rename(&harness, 0, "llm-renamed");
        tick();

        let (guest, _) = readmit(&harness, &admitted);
        let granted = Some(harness.pane_ids[0].clone());
        send_gram_as(&harness, granted, "llm-renamed", "agent after");
        tick();
        post(&guest, json!({"text": "guest after"}));
        tick();
        // A client from before the rename still addresses the old name.
        post(
            &guest,
            json!({"text": "guest by old name", "to": "llm-opt"}),
        );
        tick();
        let other = harness.call(
            &guest,
            json!({"id": "g", "method": "gram.post", "params": {"text": "x", "to": "other-agent"}}),
        );
        assert_eq!(code(&other), "guest_forbidden", "{other:?}");
        // Guests may never post Gram replies (which invoke owner notification paths).
        let reply = harness.call(
            &guest,
            json!({"id": "g-reply", "method": "gram.post", "params": {"text": "x", "reply_to": "gram-1"}}),
        );
        assert_eq!(code(&reply), "guest_forbidden", "{reply:?}");

        // Another agent takes the old name: it gets nothing of the grant.
        rename(&harness, 1, "llm-opt");
        tick();
        let impostor = Some(harness.pane_ids[1].clone());
        let taken = send_gram_as(&harness, impostor, "llm-opt", "impostor");

        let result = guest_list(&harness, &guest, json!({}));
        assert_eq!(
            texts(&result),
            [
                "guest by old name",
                "guest after",
                "agent after",
                "guest before",
                "agent before"
            ]
        );
        let messages = result["messages"].as_array().unwrap();
        assert_eq!(messages[2]["from"], "llm-renamed");
        assert_eq!(messages[4]["from"], "llm-opt");
        let mark = harness.call(
            &guest,
            json!({"id": "m", "method": "gram.mark_read", "params": {"ids": [taken]}}),
        );
        assert_eq!(code(&mark), "guest_forbidden");
        for target in ["llm-opt", harness.pane_ids[1].as_str()] {
            let lines = harness.call(&guest, prompt_request(target, "x"));
            assert_eq!(code(&lines), "guest_forbidden", "{target} -> {lines:?}");
        }
        assert!(harness.pty_text(1, Duration::from_millis(200)).is_empty());
        let list = harness.call(
            &guest,
            json!({"id": "l", "method": "agent.list", "params": {}}),
        );
        let agents = list[0]["result"]["agents"].as_array().unwrap();
        assert_eq!(agents.len(), 1, "{list:?}");
        assert_eq!(agents[0]["name"], "llm-renamed");
    }

    /// A session open across an owner rename serves the agent under its new
    /// name as a new connection would: the grant is read for every request.
    #[test]
    fn an_open_session_follows_an_owner_rename() {
        let _config = ConfigHome::new("rename-session");
        let harness = start_renaming("rename-session");
        let tick = || std::thread::sleep(Duration::from_millis(5));
        let guest = harness.admit_with(0, true);
        let (mut reader, handle) = open_session(&harness, &guest);
        let post = |reader: &mut BufReader<UnixStream>, params: Value| {
            let sent = ask(
                reader,
                json!({"id": "p", "method": "gram.post", "params": params}),
            );
            assert!(sent.get("error").is_none(), "{sent}");
            tick();
        };
        post(&mut reader, json!({"text": "guest before"}));
        rename(&harness, 0, "llm-renamed");
        tick();

        let granted = Some(harness.pane_ids[0].clone());
        send_gram_as(&harness, granted.clone(), "llm-renamed", "agent after");
        tick();
        let upload = "up-after.txt";
        let staged = owner(
            &harness,
            json!({"id": "u", "method": "gram.upload_chunk", "params": {"upload_id": upload, "offset": 0, "data_base64": "aGVsbG8="}}),
        );
        assert_eq!(staged["result"]["type"], "ok", "{staged}");
        let file = sent_id(&owner(
            &harness,
            json!({"id": "s", "method": "gram.send", "params": {"text": "a file", "from": "llm-renamed", "caller_pane_id": granted, "file": {"upload_id": upload, "name": "after.txt", "mime": "text/plain"}}}),
        ));
        tick();
        post(&mut reader, json!({"text": "guest after"}));
        post(
            &mut reader,
            json!({"text": "guest by new name", "to": "llm-renamed"}),
        );
        // The former name still reaches the agent, as it does after a reconnect.
        post(
            &mut reader,
            json!({"text": "guest by old name", "to": "llm-opt"}),
        );

        let list = ask(
            &mut reader,
            json!({"id": "l", "method": "gram.list", "params": {}}),
        );
        assert_eq!(
            texts(&list["result"]),
            [
                "guest by old name",
                "guest by new name",
                "guest after",
                "a file",
                "agent after",
                "guest before"
            ],
            "{list}"
        );
        let fetched = ask(
            &mut reader,
            json!({"id": "f", "method": "gram.get_file", "params": {"id": file}}),
        );
        assert_eq!(fetched["result"]["data_base64"], "aGVsbG8=", "{fetched}");
        let get = ask(
            &mut reader,
            json!({"id": "g", "method": "agent.get", "params": {"target": "llm-renamed"}}),
        );
        assert_eq!(get["result"]["agent"]["name"], "llm-renamed", "{get}");
        let prompted = ask(
            &mut reader,
            prompt_request("llm-renamed", "after the rename"),
        );
        assert_eq!(prompted["result"]["type"], "agent_prompted", "{prompted}");
        // The old name no longer names the grant, as on a new connection.
        let old = ask(
            &mut reader,
            json!({"id": "o", "method": "agent.get", "params": {"target": "llm-opt"}}),
        );
        assert_eq!(old["error"]["code"], "guest_forbidden", "{old}");
        hang_up(reader, handle);
        assert!(harness
            .pty_text(0, Duration::from_secs(2))
            .contains("plotarmordev (via HerdrUp): after the rename"));
    }

    #[test]
    fn an_invite_accepted_after_a_rename_binds_the_terminal_under_the_new_name() {
        let _config = ConfigHome::new("rename-invite");
        let harness = start_renaming("rename-invite");
        let invite = harness.invite(0, "friend");
        rename(&harness, 0, "llm-renamed");
        let hello = json!({"v": 1, "invite_id": invite.record.invite_id, "secret": invite.secret, "device": "iPad"});
        let (guest, reply) = match admit_in(harness.dir.0.clone(), [5; 32], &hello) {
            Admission::Admitted {
                principal, reply, ..
            } => (principal, reply),
            Admission::Refused(error) => panic!("refused: {error}"),
        };
        assert_eq!(guest.grant.terminal_id, invite.record.grant.terminal_id);
        assert_eq!(guest.grant.agent_name.as_deref(), Some("llm-renamed"));
        assert_eq!(reply["agent"]["name"], "llm-renamed", "{reply}");
        let lines = harness.call(&guest, prompt_request("llm-renamed", "hello"));
        assert_eq!(lines[0]["result"]["type"], "agent_prompted", "{lines:?}");
        let written = harness.pty_text(0, Duration::from_millis(600));
        assert!(
            written.contains("friend (via HerdrUp): hello"),
            "{written:?}"
        );
    }

    #[test]
    fn gram_methods_need_share_gram() {
        let _config = ConfigHome::new("gram-share");
        let harness = start("gram-share");
        let guest = harness.admit();
        let id = send_file(&harness, "llm-opt", "notes.txt");
        let requests = [
            json!({"id": "d", "method": "gram.list", "params": {}}),
            json!({"id": "d", "method": "gram.mark_read", "params": {"ids": [id]}}),
            json!({"id": "d", "method": "gram.get_file", "params": {"id": id}}),
            json!({"id": "d", "method": "gram.get_file_chunk", "params": {"id": id, "offset": 0}}),
        ];
        for request in &requests {
            let lines = harness.call(&guest, request.clone());
            assert_eq!(code(&lines), "guest_forbidden", "{request} -> {lines:?}");
        }
        // The owner's change applies to the session already admitted.
        crate::guest::update_at(&guest.dir, &guest.guest_id, true)
            .unwrap()
            .unwrap();
        for request in &requests {
            let lines = harness.call(&guest, request.clone());
            assert_eq!(code(&lines), "<success>", "{request} -> {lines:?}");
        }
        crate::guest::update_at(&guest.dir, &guest.guest_id, false)
            .unwrap()
            .unwrap();
        for request in &requests {
            let lines = harness.call(&guest, request.clone());
            assert_eq!(code(&lines), "guest_forbidden", "{request} -> {lines:?}");
        }
    }

    #[test]
    fn a_guest_fetches_only_visible_files_and_each_open_is_audited() {
        let _config = ConfigHome::new("gram-files");
        let harness = start("gram-files");
        let before = send_file(&harness, "llm-opt", "old.txt");
        std::thread::sleep(Duration::from_millis(5));
        let guest = harness.admit_with(0, true);
        let visible = send_file(&harness, "llm-opt", "notes.txt");
        let second = send_file(&harness, "llm-opt", "second.txt");
        let other = send_file(&harness, "other-agent", "other.txt");

        // A download resumed mid-file is still an open.
        let resumed = harness.call(
            &guest,
            json!({"id": "c", "method": "gram.get_file_chunk", "params": {"id": second, "offset": 3}}),
        );
        assert_eq!(resumed[0]["result"]["data_base64"], "bG8=", "{resumed:?}");

        let chunk = harness.call(
            &guest,
            json!({"id": "c", "method": "gram.get_file_chunk", "params": {"id": visible, "offset": 0}}),
        );
        let result = &chunk[0]["result"];
        assert_eq!(result["type"], "gram_file_chunk", "{chunk:?}");
        assert_eq!(result["name"], "notes.txt");
        assert_eq!(result["data_base64"], "aGVsbG8=");
        let rest = harness.call(
            &guest,
            json!({"id": "c", "method": "gram.get_file_chunk", "params": {"id": visible, "offset": 3}}),
        );
        assert_eq!(rest[0]["result"]["data_base64"], "bG8=", "{rest:?}");
        let whole = harness.call(
            &guest,
            json!({"id": "f", "method": "gram.get_file", "params": {"id": visible}}),
        );
        assert_eq!(whole[0]["result"]["type"], "gram_file_content", "{whole:?}");

        for id in [before.as_str(), other.as_str(), "gram-missing"] {
            for request in [
                json!({"id": "f", "method": "gram.get_file", "params": {"id": id}}),
                json!({"id": "c", "method": "gram.get_file_chunk", "params": {"id": id, "offset": 0}}),
            ] {
                let lines = harness.call(&guest, request.clone());
                assert_eq!(code(&lines), "guest_forbidden", "{request} -> {lines:?}");
            }
        }
        let mut opened: Vec<String> =
            crate::guest::audit::read(&guest.dir, Some(&guest.guest_id), None, 100)
                .unwrap()
                .into_iter()
                .filter(|entry| entry.event == GuestAuditEvent::GramFile)
                .map(|entry| entry.file.unwrap().name)
                .collect();
        opened.sort();
        assert_eq!(opened, ["notes.txt", "second.txt"], "one per file opened");
    }

    #[test]
    fn guest_read_marks_need_visible_ids_and_never_touch_the_owners() {
        let _config = ConfigHome::new("gram-read");
        let harness = start("gram-read");
        let guest = harness.admit_with(0, true);
        let first = send_gram(&harness, "llm-opt", "first");
        let second = send_gram(&harness, "llm-opt", "second");
        let other = send_gram(&harness, "other-agent", "other");

        let mixed = harness.call(
            &guest,
            json!({"id": "m", "method": "gram.mark_read", "params": {"ids": [first, other]}}),
        );
        assert_eq!(code(&mixed), "guest_forbidden");
        let unread = guest_list(&harness, &guest, json!({}));
        assert_eq!(
            read_marks(&unread),
            [(second.clone(), false), (first.clone(), false)]
        );

        let marked = harness.call(
            &guest,
            json!({"id": "m", "method": "gram.mark_read", "params": {"ids": [first]}}),
        );
        assert_eq!(marked[0], json!({"id": "m", "result": {"type": "ok"}}));
        let owner_view = owner(
            &harness,
            json!({"id": "l", "method": "gram.list", "params": {}}),
        );
        let owner_read = owner_view["result"]["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|message| message["id"] == first.as_str())
            .unwrap()["read_by_owner"]
            .clone();
        assert_eq!(owner_read, false);

        let owner_marked = owner(
            &harness,
            json!({"id": "r", "method": "gram.mark_read", "params": {"id": second}}),
        );
        assert_eq!(owner_marked["result"]["type"], "ok", "{owner_marked}");
        let after = guest_list(&harness, &guest, json!({}));
        assert_eq!(read_marks(&after), [(second, false), (first, true)]);
    }

    #[test]
    fn a_guest_discards_only_uploads_staged_in_its_own_namespace() {
        let _config = ConfigHome::new("gram-discard");
        let harness = start("gram-discard");
        let guest = harness.admit_to(0);
        // A grant to another agent, so admitting it does not replace the first.
        let other = harness.admit_to(1);
        assert_ne!(guest.guest_id, other.guest_id);
        let staging = crate::config::config_dir()
            .join("gram-files")
            .join(".staging");
        let chunk = json!({"id": "u", "method": "gram.upload_chunk", "params": {"upload_id": "up-1", "offset": 0, "data_base64": "aGk="}});
        for principal in [&guest, &other] {
            let staged = harness.call(principal, chunk.clone());
            assert_eq!(staged[0]["result"]["type"], "ok", "{staged:?}");
        }
        let owners = local_call(&harness, chunk);
        assert_eq!(owners["result"]["type"], "ok", "{owners}");
        let mine = staging.join(guest_upload_id(&guest, "up-1"));
        let theirs = staging.join(guest_upload_id(&other, "up-1"));
        let owner = staging.join("up-1");
        assert!(mine.exists() && theirs.exists() && owner.exists());
        let discard = |upload_id: String| json!({"id": "d", "method": "gram.upload.discard", "params": {"upload_id": upload_id}});

        // Naming the other guest's staged id lands in this guest's namespace.
        let foreign = harness.call(&guest, discard(guest_upload_id(&other, "up-1")));
        assert_eq!(
            foreign[0],
            json!({"id": "d", "result": {"type": "gram_upload_discarded", "discarded": false}})
        );
        assert!(theirs.exists() && owner.exists());

        // Its own id deletes only its own bytes; the owner's same id survives.
        let own = harness.call(&guest, discard("up-1".into()));
        assert_eq!(
            own[0],
            json!({"id": "d", "result": {"type": "gram_upload_discarded", "discarded": true}})
        );
        assert!(!mine.exists());
        assert!(theirs.exists() && owner.exists());
        let again = harness.call(&guest, discard("up-1".into()));
        assert_eq!(again[0]["result"]["discarded"], false, "{again:?}");

        // The owner may discard any staged upload, a guest's included.
        let by_owner = local_call(&harness, discard(guest_upload_id(&other, "up-1")));
        assert_eq!(by_owner["result"]["discarded"], true, "{by_owner}");
        assert!(!theirs.exists() && owner.exists());
    }

    fn register(token: &str, prefs: Value) -> Value {
        let mut params =
            json!({"device_token": token, "platform": "ios", "relay_capability": "hpr1.guest_cap"});
        for (key, value) in prefs.as_object().unwrap() {
            params[key] = value.clone();
        }
        json!({"id": "n", "method": "notifications.register_device", "params": params})
    }

    fn guest_devices(guest: &GuestPrincipal) -> Vec<(String, String, bool)> {
        crate::guest::push::devices(&guest.dir)
            .unwrap()
            .into_iter()
            .map(|registered| {
                (
                    registered.guest_id,
                    registered.device.device_token,
                    registered.device.notify_needs_input,
                )
            })
            .collect()
    }

    #[test]
    fn a_guest_device_registers_under_the_guest_apart_from_the_owners() {
        let _config = ConfigHome::new("guest-device");
        let harness = start("guest-device");
        let guest = harness.admit();
        let token = "ab".repeat(32);
        let registered = harness.call(
            &guest,
            register(&token, json!({"notify_needs_input": true})),
        );
        assert_eq!(registered[0], json!({"id": "n", "result": {"type": "ok"}}));
        assert_eq!(
            guest_devices(&guest),
            [(guest.guest_id.clone(), token.clone(), true)]
        );
        harness.call(
            &guest,
            register(&token, json!({"notify_needs_input": false})),
        );
        assert_eq!(
            guest_devices(&guest),
            [(guest.guest_id.clone(), token.clone(), false)]
        );
        assert!(crate::persist::devices::load().is_empty());

        let invalid = harness.call(&guest, register("zz", json!({})));
        assert_eq!(code(&invalid), "invalid_params");
        let removed = harness.call(
            &guest,
            json!({"id": "u", "method": "notifications.unregister_device", "params": {"device_token": token}}),
        );
        assert_eq!(removed[0], json!({"id": "u", "result": {"type": "ok"}}));
        assert!(guest_devices(&guest).is_empty());
    }

    /// Relay mode without an APNs key, as on a host with only the HerdrUp relay.
    fn relay_only() -> crate::config::PushConfig {
        crate::config::PushConfig {
            mode: crate::config::PushMode::Auto,
            relay_url: "https://push.example".into(),
            ..Default::default()
        }
    }

    /// Both agents need input and send a Gram from their panes, and the other
    /// agent sends one more labeled `llm-opt`; every alert the app dispatches.
    fn both_agents_alert(harness: &Harness) -> Vec<crate::push::PushNotification> {
        let (done_tx, done_rx) = std_mpsc::channel();
        let panes = harness.pane_ids.clone();
        harness
            .control
            .send(Box::new(move |app: &mut App| {
                let capture = crate::push::test_sink::Capture::install();
                app.state.push_config = relay_only();
                for index in 0..2 {
                    let pane_id = app.state.workspaces[index].tabs[0].root_pane;
                    app.handle_internal_event(crate::events::AppEvent::StateChanged {
                        pane_id,
                        runtime_epoch: None,
                        agent: Some(crate::detect::Agent::Pi),
                        state: crate::detect::AgentState::Blocked,
                        visible_blocker: true,
                        visible_working: false,
                        process_exited: false,
                        observed_at: Instant::now(),
                    });
                }
                for (pane, from) in [
                    (&panes[0], "llm-opt"),
                    (&panes[1], "other-agent"),
                    (&panes[1], "llm-opt"),
                ] {
                    let request: Request = serde_json::from_value(
                        json!({"id": "s", "method": "gram.send", "params": {"text": "done", "from": from, "caller_pane_id": pane}}),
                    )
                    .unwrap();
                    app.handle_api_request(request);
                }
                let _ = done_tx.send(capture.take().alerts);
            }))
            .unwrap();
        done_rx.recv_timeout(Duration::from_secs(10)).unwrap()
    }

    /// What the guest's devices would receive: (route, payload) per send.
    fn guest_sends(
        guest: &GuestPrincipal,
        alerts: &[crate::push::PushNotification],
    ) -> Vec<(&'static str, Value)> {
        let guests = crate::guest::store::load_store(&guest.dir).unwrap().guests;
        let devices = crate::guest::push::devices(&guest.dir).unwrap();
        let plan = crate::guest::push::plan(&relay_only(), alerts, &guests, &devices, "host-1");
        let payload = |index: usize| serde_json::from_str::<Value>(&plan.payloads[index]).unwrap();
        plan.direct
            .iter()
            .map(|(index, _)| ("direct", payload(*index)))
            .chain(
                plan.relayed
                    .iter()
                    .map(|(index, _)| ("relay", payload(*index))),
            )
            .collect()
    }

    #[test]
    fn one_phone_receives_pushes_for_each_independent_grant() {
        let _config = ConfigHome::new("multi-guest-push");
        let harness = start("multi-guest-push");
        let first = harness.admit_with(0, true);
        let second = harness.admit_with(1, false);
        let token = "ef".repeat(32);
        for guest in [&first, &second] {
            assert_eq!(
                code(&harness.call(
                    guest,
                    register(
                        &token,
                        json!({"notify_needs_input": true, "notify_gram": true})
                    )
                )),
                "<success>"
            );
        }
        let alerts = both_agents_alert(&harness);
        let routes = |guest: &GuestPrincipal| {
            let mut routes: Vec<_> = guest_sends(guest, &alerts)
                .into_iter()
                .map(|(_, payload)| {
                    (
                        payload["herdr_guest"]["guest_id"]
                            .as_str()
                            .unwrap()
                            .to_owned(),
                        payload["herdr_guest"]["kind"].as_str().unwrap().to_owned(),
                    )
                })
                .collect();
            routes.sort();
            routes
        };
        let mut expected = vec![
            (first.guest_id.clone(), "status".to_owned()),
            (first.guest_id.clone(), "gram".to_owned()),
            (second.guest_id.clone(), "status".to_owned()),
        ];
        expected.sort();
        assert_eq!(
            routes(&first),
            expected,
            "registering the second grant must preserve the first"
        );
        assert_eq!(
            code(&harness.call(
                &first,
                json!({
                    "id": "u", "method": "notifications.unregister_device",
                    "params": {"device_token": token}
                })
            )),
            "<success>"
        );
        assert_eq!(
            routes(&second),
            vec![(second.guest_id.clone(), "status".to_owned())]
        );
    }

    #[test]
    fn the_granted_agents_status_and_grams_reach_the_guests_phone_through_the_relay() {
        let _config = ConfigHome::new("guest-push");
        let harness = start("guest-push");
        let guest = harness.admit_with(0, true);
        let all = json!({"notify_needs_input": true, "notify_finishes": true, "notify_dies": true, "notify_gram": true});
        let token = "cd".repeat(32);
        harness.call(&guest, register(&token, all));

        let alerts = both_agents_alert(&harness);
        let sends = guest_sends(&guest, &alerts);
        assert_eq!(sends.len(), 2, "{sends:?} from {alerts:?}");
        let (route, status) = &sends[0];
        assert_eq!(*route, "relay");
        assert_eq!(
            status["herdr_guest"],
            json!({"host_id": "host-1", "guest_id": guest.guest_id, "kind": "status"})
        );
        assert!(status["aps"]["alert"]["title"]
            .as_str()
            .unwrap()
            .starts_with("llm-opt"));
        assert_eq!(status["aps"]["alert"]["body"], "Jerry's Mac Studio");
        assert_eq!(keys(status), set(&["aps", "herdr_guest"]));
        // An owner alert that carries a question (herdr#309) reaches the guest
        // as the same plain status alert: no question, options or category.
        let with_ask: Vec<_> = alerts
            .iter()
            .cloned()
            .map(|mut alert| {
                alert.ask = Some(crate::push::PushAsk {
                    agent: "llm-opt".into(),
                    pane_id: alert.pane_id.clone(),
                    machine_id: "machine-1".into(),
                    ask_id: "call_1".into(),
                    question: "Ship it?".into(),
                    options: vec!["Yes".into(), "No".into()],
                    form: None,
                });
                alert
            })
            .collect();
        assert_eq!(guest_sends(&guest, &with_ask), sends);
        let (route, gram) = &sends[1];
        assert_eq!(*route, "relay");
        assert_eq!(gram["herdr_guest"]["kind"], "gram");
        assert_eq!(gram["aps"]["alert"]["title"], "llm-opt");
        let gram_id = gram["herdr_guest"]["gram_id"].as_str().unwrap();
        let listed = guest_list(&harness, &guest, json!({}));
        assert_eq!(listed["messages"][0]["id"], gram_id);

        // Without Gram sharing the status still arrives, the Gram does not.
        crate::guest::update_at(&guest.dir, &guest.guest_id, false)
            .unwrap()
            .unwrap();
        let sends = guest_sends(&guest, &alerts);
        assert_eq!(sends.len(), 1, "{sends:?}");
        assert_eq!(sends[0].1["herdr_guest"]["kind"], "status");

        // The device's own preferences decide.
        crate::guest::update_at(&guest.dir, &guest.guest_id, true)
            .unwrap()
            .unwrap();
        harness.call(&guest, register(&token, json!({"notify_finishes": true})));
        assert!(guest_sends(&guest, &alerts).is_empty());
    }

    /// What a coordinator holds for one relaying remote.
    #[derive(Default)]
    struct CoordinatorState {
        uploads: HashMap<String, Vec<u8>>,
        /// Each stored message with its file bytes.
        messages: Vec<(Value, Vec<u8>)>,
        posts: Vec<Value>,
        /// Relayed `gram.list` calls answered.
        lists: usize,
        /// Added to this coordinator's clock for the Grams it stores.
        skew_ms: i64,
        /// Optional one-shot hook run inside `GramRelayCall::Send` after storing.
        on_send: Option<Box<dyn FnOnce() + Send>>,
        /// Optional one-shot hook run inside `GramRelayCall::List` before returning.
        on_list: Option<Box<dyn FnOnce() + Send>>,
        /// Optional repeating hook run inside every `GramRelayCall::List` before returning.
        on_every_list: Option<Box<dyn FnMut() + Send>>,
        /// Optional one-shot hook run inside `GramRelayCall::GetFileChunk` before returning.
        on_get_file_chunk: Option<Box<dyn FnOnce() + Send>>,
        /// When `true`, emulate a rolled-back coordinator that omits
        /// `supports_bound_recipients` on `GramList` responses and hides bound posts.
        legacy_coordinator_without_bound_recipients: bool,
        /// Occupant bindings recorded for `GramRelayCall::BoundPost` messages,
        /// mirroring the real coordinator's `addressed_to_caller` predicate.
        bound_recipients: HashMap<String, crate::api::schema::OccupantIdentity>,
    }

    /// A coordinator behind the production gateway (`serve_one`) that answers
    /// the relay calls in memory, naming the remote's two panes `llm-opt` and
    /// `other-agent` as a real coordinator does, qualified with the relay
    /// alias (`mac-studio/llm-opt`): the name its federation roster gives them
    /// and so the name its Gram stores. It serves files 3 bytes per chunk.
    pub(in crate::api::server) struct Coordinator {
        state: Arc<Mutex<CoordinatorState>>,
        /// The roster name of each remote pane.
        names: Arc<Mutex<HashMap<String, &'static str>>>,
        _socket: RelaySocket,
    }

    /// This process as a Gram-relay remote of the socket at `path`, until
    /// dropped: then the variable, the relay policy and the socket file are
    /// back as they were. The path is short, since macOS limits a socket path
    /// to 104 bytes and its temp directory alone is about 50.
    struct RelaySocket {
        path: std::path::PathBuf,
        previous: Option<std::ffi::OsString>,
    }

    impl RelaySocket {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let path = std::path::PathBuf::from(format!(
                "/tmp/hg-{:x}-{:x}.sock",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_file(&path);
            Self {
                path,
                previous: std::env::var_os(crate::api::gram_relay::SOCKET_ENV),
            }
        }

        /// Point this daemon's Gram at the socket.
        fn enable(&self) {
            std::env::set_var(crate::api::gram_relay::SOCKET_ENV, &self.path);
            crate::api::gram_relay::apply_config(&crate::config::Config::default().gram_relay);
            assert!(crate::api::gram_relay::policy().remote_socket().is_some());
        }
    }

    impl Drop for RelaySocket {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(value) => std::env::set_var(crate::api::gram_relay::SOCKET_ENV, value),
                None => std::env::remove_var(crate::api::gram_relay::SOCKET_ENV),
            }
            crate::api::gram_relay::apply_config(&crate::config::Config::default().gram_relay);
            let _ = std::fs::remove_file(&self.path);
        }
    }

    impl Coordinator {
        /// Makes this daemon (the harness) a Gram-relay remote of it.
        fn start(harness: &Harness) -> Self {
            use base64::Engine as _;
            let socket = RelaySocket::new();
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<ApiRequestMessage>();
            crate::api::reverse::serve_test_gateway(&socket.path, "mac-studio", tx);
            socket.enable();

            let state: Arc<Mutex<CoordinatorState>> = Arc::default();
            let names: Arc<Mutex<HashMap<String, &'static str>>> = Arc::new(Mutex::new(
                [
                    (harness.pane_ids[0].clone(), "mac-studio/llm-opt"),
                    (harness.pane_ids[1].clone(), "mac-studio/other-agent"),
                ]
                .into_iter()
                .collect(),
            ));
            let roster = Arc::clone(&names);
            let handled = Arc::clone(&state);
            std::thread::spawn(move || {
                let b64 = base64::engine::general_purpose::STANDARD;
                while let Some(message) = rx.blocking_recv() {
                    let id = message.request.id.clone();
                    let Method::GramRelay(relay) = message.request.method else {
                        panic!("the gateway sends relay envelopes");
                    };
                    assert_eq!(relay.peer_alias, "mac-studio");
                    let mut state = handled.lock().unwrap();
                    let caller = |pane: &Option<String>| {
                        let names = roster.lock().unwrap();
                        pane.as_deref().and_then(|pane| names.get(pane).copied())
                    };
                    let file_record =
                        |file: Option<crate::api::schema::GramFileUpload>,
                         state: &mut CoordinatorState| {
                            let Some(file) = file else {
                                return (Value::Null, Vec::new());
                            };
                            let bytes = state.uploads.remove(&file.upload_id).unwrap_or_default();
                            let sha: String = <sha2::Sha256 as sha2::Digest>::digest(&bytes)
                                .iter()
                                .map(|byte| format!("{byte:02x}"))
                                .collect();
                            (
                                json!({"name": file.name, "size": bytes.len(), "mime": file.mime, "sha256": sha}),
                                bytes,
                            )
                        };
                    let result = match relay.call {
                        GramRelayCall::UploadChunk(chunk) => {
                            let bytes = b64.decode(chunk.data_base64).unwrap();
                            state
                                .uploads
                                .entry(chunk.upload_id)
                                .or_default()
                                .extend(bytes);
                            json!({"type": "ok"})
                        }
                        GramRelayCall::UploadDiscard(discard) => {
                            let discarded = state.uploads.remove(&discard.upload_id).is_some();
                            json!({"type": "gram_upload_discarded", "discarded": discarded})
                        }
                        GramRelayCall::Send(send) => {
                            let Some(from) = caller(&send.caller_pane_id) else {
                                let _ = message.respond_to.send(
                                    json!({"id": id, "error": {"code": "unknown_caller", "message": "?"}}).to_string(),
                                );
                                continue;
                            };
                            let (file, bytes) = file_record(send.file, &mut state);
                            let mut stored = json!({
                                "id": format!("relay-{}", state.messages.len()),
                                "direction": "agent_to_owner", "from": from, "text": send.text,
                                "created_unix_ms": now_ms().saturating_add_signed(state.skew_ms),
                                "read_by_owner": false,
                            });
                            if !file.is_null() {
                                stored["file"] = file;
                            }
                            state.messages.push((stored.clone(), bytes));
                            if let Some(hook) = state.on_send.take() {
                                drop(state);
                                hook();
                            }
                            json!({"type": "gram_sent", "message": stored, "store_id": "coordinator", "replayed": false})
                        }
                        GramRelayCall::Post(post) => {
                            state.posts.push(serde_json::to_value(&post).unwrap());
                            let (file, bytes) = file_record(post.file, &mut state);
                            let mut stored = json!({
                                "id": format!("gram-{}", state.messages.len()),
                                "direction": "owner_to_agent",
                                "from": crate::guest::post_from(&post.guest),
                                "to": format!("mac-studio/{}", post.to), "text": post.text,
                                "created_unix_ms": now_ms(), "read_by_owner": true,
                            });
                            if !file.is_null() {
                                stored["file"] = file;
                            }
                            state.messages.push((stored.clone(), bytes));
                            if let Some(hook) = state.on_send.take() {
                                drop(state);
                                hook();
                            }
                            json!({"type": "gram_sent", "message": stored, "store_id": "coordinator"})
                        }
                        GramRelayCall::BoundPost(post) => {
                            state.posts.push(serde_json::to_value(&post).unwrap());
                            let (file, bytes) = file_record(post.file, &mut state);
                            let msg_id = format!("gram-{}", state.messages.len());
                            let mut stored = json!({
                                "id": msg_id,
                                "direction": "owner_to_agent",
                                "from": crate::guest::post_from(&post.guest),
                                "to": format!("mac-studio/{}", post.to), "text": post.text,
                                "created_unix_ms": now_ms(), "read_by_owner": true,
                            });
                            if !file.is_null() {
                                stored["file"] = file;
                            }
                            state
                                .bound_recipients
                                .insert(msg_id, post.recipient_occupant);
                            state.messages.push((stored.clone(), bytes));
                            if let Some(hook) = state.on_send.take() {
                                drop(state);
                                hook();
                            }
                            json!({"type": "gram_sent", "message": stored, "store_id": "coordinator"})
                        }
                        GramRelayCall::GetFileChunk(fetch) => {
                            if let Some(hook) = state.on_get_file_chunk.take() {
                                drop(state);
                                hook();
                                state = handled.lock().unwrap();
                            }
                            let identity = caller(&fetch.caller_pane_id);
                            let found = state.messages.iter().find(|(stored, _)| {
                                stored["id"] == fetch.id.as_str()
                                    && identity.is_some_and(|identity| {
                                        stored["from"] == identity || stored["to"] == identity
                                    })
                            });
                            match found {
                                Some((stored, bytes)) => {
                                    let start = (fetch.offset as usize).min(bytes.len());
                                    let end = (start + 3).min(bytes.len());
                                    let file = &stored["file"];
                                    json!({"type": "gram_file_chunk", "name": file["name"], "mime": file["mime"],
                                        "size": file["size"], "sha256": file["sha256"], "offset": fetch.offset,
                                        "data_base64": b64.encode(&bytes[start..end])})
                                }
                                None => {
                                    let _ = message.respond_to.send(
                                        json!({"id": id, "error": {"code": "forbidden", "message": "?"}}).to_string(),
                                    );
                                    continue;
                                }
                            }
                        }
                        GramRelayCall::List(list) => {
                            let Some(identity) = caller(&list.caller_pane_id) else {
                                let _ = message.respond_to.send(
                                    json!({"id": id, "error": {"code": "unknown_caller", "message": "?"}}).to_string(),
                                );
                                continue;
                            };
                            state.lists += 1;
                            if let Some(hook) = state.on_list.take() {
                                drop(state);
                                hook();
                                state = handled.lock().unwrap();
                            }
                            if let Some(mut hook) = state.on_every_list.take() {
                                drop(state);
                                hook();
                                state = handled.lock().unwrap();
                                state.on_every_list = Some(hook);
                            }
                            let view: Vec<&Value> = state
                                .messages
                                .iter()
                                .rev()
                                .map(|(stored, _)| stored)
                                .filter(|stored| {
                                    if let Some(bound) = stored["id"]
                                        .as_str()
                                        .and_then(|msg_id| state.bound_recipients.get(msg_id))
                                    {
                                        return !state.legacy_coordinator_without_bound_recipients
                                            && list.caller_occupant.as_ref().is_some_and(
                                                |actual| bound.matches_live(actual, true),
                                            );
                                    }
                                    stored["from"] == identity || stored["to"] == identity
                                })
                                .collect();
                            let start = list.before_id.as_deref().map_or(0, |before| {
                                view.iter()
                                    .position(|stored| stored["id"] == before)
                                    .map_or(view.len(), |at| at + 1)
                            });
                            let limit = list.limit.unwrap_or(usize::MAX);
                            let page: Vec<&Value> =
                                view.iter().skip(start).take(limit).copied().collect();
                            let has_more = start + page.len() < view.len();
                            let mut payload = json!({"type": "gram_list", "messages": page, "store_id": "coordinator",
                                "digest": "", "has_more": has_more, "unread_count": 0});
                            if !state.legacy_coordinator_without_bound_recipients {
                                payload["supports_bound_recipients"] = json!(true);
                            }
                            payload
                        }
                        GramRelayCall::Delete(delete) => {
                            let identity = caller(&delete.caller_pane_id);
                            let before = state.messages.len();
                            state.messages.retain(|(stored, _)| {
                                stored["id"] != delete.id.as_str()
                                    || !identity.is_some_and(|identity| {
                                        stored["from"] == identity || stored["to"] == identity
                                    })
                            });
                            if state.messages.len() == before {
                                let _ = message.respond_to.send(
                                    json!({"id": id, "error": {"code": "not_found", "message": "?"}}).to_string(),
                                );
                                continue;
                            }
                            json!({"type": "ok"})
                        }
                    };
                    let _ = message
                        .respond_to
                        .send(json!({"id": id, "result": result}).to_string());
                }
            });
            Self {
                state,
                names,
                _socket: socket,
            }
        }

        /// Stores this coordinator's Grams `skew_ms` off the remote's clock.
        fn skew(&self, skew_ms: i64) {
            self.state.lock().unwrap().skew_ms = skew_ms;
        }

        /// Run `hook` once during the next relayed `gram.send` call.
        fn on_next_send(&self, hook: impl FnOnce() + Send + 'static) {
            self.state.lock().unwrap().on_send = Some(Box::new(hook));
        }

        /// Run `hook` once during the next relayed `gram.list` call.
        fn on_next_list(&self, hook: impl FnOnce() + Send + 'static) {
            self.state.lock().unwrap().on_list = Some(Box::new(hook));
        }

        /// Run `hook` on every relayed `gram.list` call.
        fn on_every_list(&self, hook: impl FnMut() + Send + 'static) {
            self.state.lock().unwrap().on_every_list = Some(Box::new(hook));
        }

        /// The roster now names the remote's `pane` as `name`.
        fn names(&self, pane: &str, name: &'static str) {
            self.names.lock().unwrap().insert(pane.to_string(), name);
        }
    }

    impl Coordinator {
        /// The owner deletes a Gram in the coordinator's own store.
        /// A Gram labeled `llm-opt` this machine never relayed, as another
        /// machine's agent of that name would send.
        fn foreign_gram(&self, text: &str) {
            let mut state = self.state.lock().unwrap();
            let stored = json!({
                "id": "relay-foreign", "direction": "agent_to_owner", "from": "mac-studio/llm-opt",
                "text": text, "created_unix_ms": now_ms(), "read_by_owner": false,
            });
            state.messages.push((stored, Vec::new()));
        }

        pub(in crate::api::server) fn owner_deletes(&self, id: &str) {
            let mut state = self.state.lock().unwrap();
            let before = state.messages.len();
            state.messages.retain(|(stored, _)| stored["id"] != id);
            assert_eq!(state.messages.len() + 1, before, "{id} was stored");
        }

        /// The coordinator's attachment budget expired `id`'s file: its bytes are gone
        /// and the message carries the metadata as `expired_file` instead of `file`.
        fn expires_file(&self, id: &str) {
            let mut state = self.state.lock().unwrap();
            let (stored, bytes) = state
                .messages
                .iter_mut()
                .find(|(stored, _)| stored["id"] == id)
                .unwrap_or_else(|| panic!("{id} was stored"));
            let file = stored["file"].take();
            assert!(file.is_object(), "{id} had a file");
            stored["expired_file"] = file;
            stored.as_object_mut().unwrap().remove("file");
            bytes.clear();
        }
    }

    /// One request on this machine's own API, as a local client (`herdr` in
    /// an agent's pane) sends it. Runs on the calling thread, so a push
    /// capture installed there sees what it dispatches.
    pub(in crate::api::server) fn local_call(harness: &Harness, request: Value) -> Value {
        let (mut client, server) = UnixStream::pair().unwrap();
        writeln!(client, "{request}").unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let stream = ApiStream::Local(crate::ipc::LocalStream::from(
            interprocess::os::unix::uds_local_socket::Stream::from(server),
        ));
        super::super::handle_principal_connection(
            stream,
            &harness.api_tx,
            &harness.event_hub,
            &harness.running,
            None,
            None,
            ConnectionPrincipal::Owner,
            &HashMap::new(),
            None,
        )
        .unwrap();
        let mut line = String::new();
        BufReader::new(client).read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }

    /// A harness whose guest store is this daemon's real one.
    pub(in crate::api::server) fn relay_remote(tag: &str) -> (ConfigHome, Harness, Coordinator) {
        let config = ConfigHome::new(tag);
        let mut harness = start(tag);
        harness.dir = TempDir(crate::guest::store::guest_dir());
        let coordinator = Coordinator::start(&harness);
        (config, harness, coordinator)
    }

    #[test]
    fn on_a_gram_relay_remote_the_agents_grams_reach_its_sharing_guest() {
        let (_config, harness, _coordinator) = relay_remote("relay-send");
        let guest = harness.admit_with(0, true);
        let token = "ef".repeat(32);
        harness.call(&guest, register(&token, json!({"notify_gram": true})));
        let pane = &harness.pane_ids[0];

        let staged = local_call(
            &harness,
            json!({"id": "u", "method": "gram.upload_chunk", "params": {"upload_id": "up-1", "offset": 0, "data_base64": "aGVsbG8gd29ybGQ="}}),
        );
        assert_eq!(staged["result"]["type"], "ok", "{staged}");
        let capture = crate::push::test_sink::Capture::install();
        let sent = local_call(
            &harness,
            json!({"id": "s", "method": "gram.send", "params": {"text": "report", "caller_pane_id": pane, "file": {"upload_id": "up-1", "name": "report.txt", "mime": "text/plain"}}}),
        );
        let id = sent["result"]["message"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(id.starts_with("relay-"), "{sent}");
        let sent_alerts = capture.take();
        drop(capture);
        // The coordinator keeps the owner's copy and notifies the owner.
        assert!(crate::persist::gram::load().is_empty());
        assert!(sent_alerts.alerts.is_empty());

        let listed = guest_list(&harness, &guest, json!({}));
        assert_eq!(texts(&listed), ["report"], "{listed}");
        assert_eq!(listed["messages"][0]["id"], id.as_str());
        assert_eq!(listed["messages"][0]["from"], "llm-opt");
        let chunk = harness.call(
            &guest,
            json!({"id": "c", "method": "gram.get_file_chunk", "params": {"id": id, "offset": 0}}),
        );
        assert_eq!(
            chunk[0]["result"]["data_base64"], "aGVsbG8gd29ybGQ=",
            "{chunk:?}"
        );
        assert_eq!(chunk[0]["result"]["size"], 11);

        let sends = guest_sends(&guest, &sent_alerts.guest_alerts);
        assert_eq!(sends.len(), 1, "{sends:?}");
        assert_eq!(sends[0].0, "relay");
        assert_eq!(sends[0].1["herdr_guest"]["kind"], "gram");
        assert_eq!(sends[0].1["herdr_guest"]["gram_id"], id.as_str());

        // Another pane's Gram is not the shared agent's.
        let capture = crate::push::test_sink::Capture::install();
        local_call(
            &harness,
            json!({"id": "s", "method": "gram.send", "params": {"text": "elsewhere", "caller_pane_id": harness.pane_ids[1]}}),
        );
        assert!(capture.take().guest_alerts.is_empty());
        assert_eq!(texts(&guest_list(&harness, &guest, json!({}))), ["report"]);

        // Revoking the only sharing guest drops its copies.
        crate::guest::revoke_at(guest.dir.clone(), RevokeTarget::Guest(&guest.guest_id)).unwrap();
        assert!(crate::guest::mirror::load(&guest.dir).unwrap().is_empty());
    }

    /// The file of Gram `id` as the agent in `pane` downloads it through this
    /// machine's API, chunk by chunk.
    fn agent_download(harness: &Harness, pane: &str, id: &str) -> Vec<u8> {
        use base64::Engine as _;
        let mut bytes = Vec::new();
        loop {
            let chunk = local_call(
                harness,
                json!({"id": "c", "method": "gram.get_file_chunk", "params": {"id": id, "offset": bytes.len(), "caller_pane_id": pane}}),
            );
            let data = chunk["result"]["data_base64"]
                .as_str()
                .unwrap_or_else(|| panic!("chunk: {chunk}"));
            let data = base64::engine::general_purpose::STANDARD
                .decode(data)
                .unwrap();
            if data.is_empty() {
                return bytes;
            }
            bytes.extend(data);
        }
    }

    #[test]
    fn on_a_gram_relay_remote_a_guests_post_reaches_the_agent_where_it_reads() {
        let (_config, harness, coordinator) = relay_remote("relay-post");
        let guest = harness.admit_with(0, true);
        let staged = harness.call(
            &guest,
            json!({"id": "u", "method": "gram.upload_chunk", "params": {"upload_id": "g-up", "offset": 0, "data_base64": "aGVsbG8="}}),
        );
        assert_eq!(staged[0]["result"]["type"], "ok", "{staged:?}");
        let posted = harness.call(
            &guest,
            json!({"id": "p", "method": "gram.post", "params": {"text": "see file", "file": {"upload_id": "g-up", "name": "a.txt", "mime": "text/plain"}}}),
        );
        let id = posted[0]["result"]["message"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("posted: {posted:?}"))
            .to_string();
        // The guest sees the agent under the name it knows.
        assert_eq!(posted[0]["result"]["message"]["to"], "llm-opt");
        assert!(
            crate::persist::gram::load().is_empty(),
            "nothing stays local"
        );
        let relayed = coordinator.state.lock().unwrap().posts.clone();
        assert_eq!(relayed.len(), 1);
        assert_eq!(relayed[0]["to"], "llm-opt");
        assert_eq!(relayed[0]["guest"], "plotarmordev");

        // The agent finds the attachment where it reads its Gram.
        assert_eq!(
            agent_download(&harness, &harness.pane_ids[0], &id),
            b"hello"
        );

        // The guest still sees its own post and file.
        let listed = guest_list(&harness, &guest, json!({}));
        assert_eq!(texts(&listed), ["see file"], "{listed}");
        assert_eq!(listed["messages"][0]["from"], "plotarmordev (via HerdrUp)");
        let whole = harness.call(
            &guest,
            json!({"id": "f", "method": "gram.get_file", "params": {"id": id}}),
        );
        assert_eq!(whole[0]["result"]["data_base64"], "aGVsbG8=", "{whole:?}");
        // A text file has no preview: the guest is told to fetch the file.
        let preview = harness.call(
            &guest,
            json!({"id": "t", "method": "gram.get_file", "params": {"id": id, "thumbnail": {"max_px": 64}}}),
        );
        assert_eq!(
            preview[0]["error"]["code"], "thumbnail_unavailable",
            "{preview:?}"
        );
    }

    #[test]
    fn on_a_gram_relay_remote_a_guest_discards_where_it_staged() {
        let (_config, harness, coordinator) = relay_remote("relay-discard");
        let guest = harness.admit_with(0, true);
        let staged = harness.call(
            &guest,
            json!({"id": "u", "method": "gram.upload_chunk", "params": {"upload_id": "g-up", "offset": 0, "data_base64": "aGVsbG8="}}),
        );
        assert_eq!(staged[0]["result"]["type"], "ok", "{staged:?}");
        let namespaced = guest_upload_id(&guest, "g-up");
        assert!(coordinator
            .state
            .lock()
            .unwrap()
            .uploads
            .contains_key(&namespaced));

        let discarded = harness.call(
            &guest,
            json!({"id": "d", "method": "gram.upload.discard", "params": {"upload_id": "g-up"}}),
        );
        assert_eq!(
            discarded[0],
            json!({"id": "d", "result": {"type": "gram_upload_discarded", "discarded": true}})
        );
        assert!(coordinator.state.lock().unwrap().uploads.is_empty());
    }

    pub(in crate::api::server) fn copy_ids(guest: &GuestPrincipal) -> Vec<String> {
        crate::guest::mirror::load(&guest.dir)
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect()
    }

    pub(in crate::api::server) fn agent_sends(
        harness: &Harness,
        pane: usize,
        text: &str,
    ) -> String {
        let sent = local_call(
            harness,
            json!({"id": "s", "method": "gram.send", "params": {"text": text, "caller_pane_id": harness.pane_ids[pane]}}),
        );
        sent["result"]["message"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("sent: {sent}"))
            .to_string()
    }

    #[test]
    fn an_agents_relayed_delete_drops_the_guest_copy() {
        let (_config, harness, _coordinator) = relay_remote("relay-delete");
        let guest = harness.admit_with(0, true);
        let kept = agent_sends(&harness, 0, "kept");
        let deleted = agent_sends(&harness, 0, "deleted");
        assert_eq!(copy_ids(&guest), [kept.clone(), deleted.clone()]);

        let answer = local_call(
            &harness,
            json!({"id": "d", "method": "gram.delete", "params": {"id": deleted, "caller_pane_id": harness.pane_ids[0]}}),
        );
        assert_eq!(answer["result"]["type"], "ok", "{answer}");
        assert_eq!(copy_ids(&guest), std::slice::from_ref(&kept));

        // A delete the coordinator refuses keeps the copy.
        let refused = local_call(
            &harness,
            json!({"id": "d", "method": "gram.delete", "params": {"id": kept, "caller_pane_id": harness.pane_ids[1]}}),
        );
        assert_eq!(refused["error"]["code"], "not_found", "{refused}");
        assert_eq!(copy_ids(&guest), [kept]);
    }

    #[test]
    fn copies_of_grams_the_owner_deleted_on_the_coordinator_are_dropped() {
        let (_config, harness, coordinator) = relay_remote("relay-owner-delete");
        let guest = harness.admit_with(0, true);
        let kept = agent_sends(&harness, 0, "kept");
        let gone = agent_sends(&harness, 0, "gone");
        let own = harness.call(
            &guest,
            json!({"id": "p", "method": "gram.post", "params": {"text": "mine"}}),
        );
        let own = own[0]["result"]["message"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        coordinator.owner_deletes(&gone);
        coordinator.owner_deletes(&own);

        let listed = guest_list(&harness, &guest, json!({}));
        assert_eq!(texts(&listed), ["kept"], "{listed}");
        assert_eq!(copy_ids(&guest), std::slice::from_ref(&kept));
        let fetch = harness.call(
            &guest,
            json!({"id": "m", "method": "gram.mark_read", "params": {"ids": [gone]}}),
        );
        assert_eq!(code(&fetch), "guest_forbidden");

        // Checked at most once per interval, not on every poll.
        guest_list(&harness, &guest, json!({}));
        assert_eq!(coordinator.state.lock().unwrap().lists, 1);
    }

    #[test]
    fn an_unreachable_view_drops_no_copy() {
        let (_config, harness, _coordinator) = relay_remote("relay-paused");
        let guest = harness.admit_with(0, true);
        agent_sends(&harness, 0, "kept");
        // The agent is not running: its coordinator view cannot be read.
        harness.agent_exits();
        let listed = guest_list(&harness, &guest, json!({}));
        assert_eq!(texts(&listed), ["kept"], "{listed}");
    }

    #[test]
    fn the_relay_fixture_leaves_no_relay_behind() {
        let previous = std::env::var_os(crate::api::gram_relay::SOCKET_ENV);
        let (config, harness, coordinator) = relay_remote("relay-scope");
        drop(coordinator);
        drop(harness);
        drop(config);
        assert_eq!(
            std::env::var_os(crate::api::gram_relay::SOCKET_ENV),
            previous
        );
        assert_eq!(
            crate::api::gram_relay::policy().remote_socket().is_some(),
            previous.is_some()
        );
    }

    fn agent_sends_file(harness: &Harness, text: &str, name: &str) -> String {
        let upload = format!("up-{name}");
        let staged = local_call(
            harness,
            json!({"id": "u", "method": "gram.upload_chunk", "params": {"upload_id": upload, "offset": 0, "data_base64": "aGVsbG8gd29ybGQ="}}),
        );
        assert_eq!(staged["result"]["type"], "ok", "{staged}");
        let sent = local_call(
            harness,
            json!({"id": "s", "method": "gram.send", "params": {"text": text, "caller_pane_id": harness.pane_ids[0], "file": {"upload_id": upload, "name": name, "mime": "text/plain"}}}),
        );
        sent["result"]["message"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("sent: {sent}"))
            .to_string()
    }

    fn guest_file(harness: &Harness, guest: &GuestPrincipal, id: &str) -> Value {
        harness.call(
            guest,
            json!({"id": "f", "method": "gram.get_file", "params": {"id": id}}),
        )[0]["result"]["data_base64"]
            .clone()
    }

    #[test]
    fn turning_sharing_on_brings_back_what_was_relayed_meanwhile() {
        let (_config, harness, coordinator) = relay_remote("relay-backfill");
        let guest = harness.admit_with(0, false);
        let sent = agent_sends_file(&harness, "while off", "report.txt");
        let staged = harness.call(
            &guest,
            json!({"id": "u", "method": "gram.upload_chunk", "params": {"upload_id": "g-up", "offset": 0, "data_base64": "aGVsbG8="}}),
        );
        assert_eq!(staged[0]["result"]["type"], "ok", "{staged:?}");
        let posted = harness.call(
            &guest,
            json!({"id": "p", "method": "gram.post", "params": {"text": "my post", "file": {"upload_id": "g-up", "name": "a.txt", "mime": "text/plain"}}}),
        );
        let own = posted[0]["result"]["message"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("posted: {posted:?}"))
            .to_string();
        // Named like the shared agent, but never relayed from its pane here.
        coordinator.foreign_gram("impostor");
        assert!(copy_ids(&guest).is_empty(), "no copy while not sharing");

        crate::guest::update_at(&guest.dir, &guest.guest_id, true)
            .unwrap()
            .unwrap();
        let listed = guest_list(&harness, &guest, json!({}));
        assert_eq!(texts(&listed), ["my post", "while off"], "{listed}");
        assert_eq!(guest_file(&harness, &guest, &sent), "aGVsbG8gd29ybGQ=");
        assert_eq!(guest_file(&harness, &guest, &own), "aGVsbG8=");
    }

    #[test]
    fn copies_dropped_by_turning_sharing_off_come_back_when_it_is_on_again() {
        let (_config, harness, _coordinator) = relay_remote("relay-reshare");
        let guest = harness.admit_with(0, true);
        let sent = agent_sends_file(&harness, "shared", "report.txt");
        assert_eq!(copy_ids(&guest), std::slice::from_ref(&sent));
        crate::guest::update_at(&guest.dir, &guest.guest_id, false)
            .unwrap()
            .unwrap();
        assert!(copy_ids(&guest).is_empty());

        crate::guest::update_at(&guest.dir, &guest.guest_id, true)
            .unwrap()
            .unwrap();
        let listed = guest_list(&harness, &guest, json!({}));
        assert_eq!(texts(&listed), ["shared"], "{listed}");
        assert_eq!(guest_file(&harness, &guest, &sent), "aGVsbG8gd29ybGQ=");
    }

    #[test]
    fn a_copy_whose_file_went_missing_is_fetched_again() {
        let (_config, harness, _coordinator) = relay_remote("relay-repair");
        let guest = harness.admit_with(0, true);
        let sent = agent_sends_file(&harness, "report", "report.txt");
        let file = crate::guest::mirror::file_of(&guest.dir, &sent).expect("a kept file");
        std::fs::remove_file(&file).unwrap();

        let listed = guest_list(&harness, &guest, json!({}));
        assert_eq!(texts(&listed), ["report"], "{listed}");
        assert_eq!(guest_file(&harness, &guest, &sent), "aGVsbG8gd29ybGQ=");
    }

    #[test]
    fn a_copy_whose_file_expired_on_the_coordinator_comes_back_without_bytes() {
        // The coordinator's attachment budget expires old files but keeps their messages
        // (herdr#298). A guest copy dropped meanwhile must come back as the same message,
        // with the file's metadata as `expired_file`, not be lost for want of bytes.
        let (_config, harness, coordinator) = relay_remote("relay-expired");
        let guest = harness.admit_with(0, true);
        let sent = agent_sends_file(&harness, "old report", "report.txt");
        crate::guest::update_at(&guest.dir, &guest.guest_id, false)
            .unwrap()
            .unwrap();
        assert!(copy_ids(&guest).is_empty());
        coordinator.expires_file(&sent);

        crate::guest::update_at(&guest.dir, &guest.guest_id, true)
            .unwrap()
            .unwrap();
        let listed = guest_list(&harness, &guest, json!({}));
        assert_eq!(texts(&listed), ["old report"], "{listed}");
        let message = &listed["messages"][0];
        assert!(message.get("file").is_none(), "{message}");
        assert_eq!(message["expired_file"]["name"], "report.txt", "{message}");
    }

    #[test]
    fn prepare_relayed_gram_request_requires_running_probe_to_stamp_caller_occupant() {
        fn spawn_probe_responder(running: bool) -> (ApiRequestSender, std::thread::JoinHandle<()>) {
            let (tx, mut rx) =
                tokio::sync::mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
            let handle = std::thread::spawn(move || {
                while let Some(msg) = rx.blocking_recv() {
                    let agent: AgentInfo = serde_json::from_value(json!({
                        "pane_id": "p1",
                        "terminal_id": "term-1",
                        "workspace_id": "w1",
                        "tab_id": "t1",
                        "name": "alpha",
                        "agent": "claude",
                        "agent_session": {
                            "source": "herdr",
                            "agent": "claude",
                            "kind": "id",
                            "value": "sess-1",
                        },
                        "agent_incarnation": "boot-1:term-1:1",
                        "agent_status": "idle",
                        "focused": true,
                        "revision": 1,
                    }))
                    .unwrap();
                    let reply = serde_json::to_string(&SuccessResponse {
                        id: msg.request.id,
                        result: ResponseResult::GuestAgentProbed {
                            pane_id: "p1".into(),
                            agent: Some(agent),
                            running,
                            avatar: None,
                            folder_denied: false,
                        },
                    })
                    .unwrap();
                    let _ = msg.respond_to.send(reply);
                }
            });
            (tx, handle)
        }

        let forged = Some(crate::api::schema::OccupantIdentity {
            terminal_id: "forged-term".into(),
            agent: Some("claude".into()),
            session: None,
            agent_incarnation: Some("forged-boot:forged-term:9".into()),
        });

        let (stopped_tx, stopped_handle) = spawn_probe_responder(false);
        let send_req = Request {
            id: "r-send".into(),
            method: Method::GramSend(crate::api::schema::GramSendParams {
                text: "hi".into(),
                caller_pane_id: Some("p1".into()),
                from: None,
                file: None,
                caller_occupant: forged.clone(),
            }),
        };
        let (forwarded_send, _) = prepare_relayed_gram_request(&send_req, &stopped_tx);
        match forwarded_send.method {
            Method::GramSend(params) => assert!(
                params.caller_occupant.is_none(),
                "non-running probe must clear forged caller_occupant on gram.send"
            ),
            other => panic!("unexpected method: {other:?}"),
        }
        let list_req = Request {
            id: "r-list".into(),
            method: Method::GramList(crate::api::schema::GramListParams {
                caller_pane_id: Some("p1".into()),
                caller_occupant: forged.clone(),
                ..Default::default()
            }),
        };
        let (forwarded_list, _) = prepare_relayed_gram_request(&list_req, &stopped_tx);
        match forwarded_list.method {
            Method::GramList(params) => assert!(
                params.caller_occupant.is_none(),
                "non-running probe must clear forged caller_occupant on gram.list"
            ),
            other => panic!("unexpected method: {other:?}"),
        }
        let chunk_req = Request {
            id: "r-chunk".into(),
            method: Method::GramGetFileChunk(crate::api::schema::GramGetFileChunkParams {
                id: "gram-1".into(),
                offset: 0,
                caller_pane_id: Some("p1".into()),
                caller_occupant: forged.clone(),
            }),
        };
        let (forwarded_chunk, _) = prepare_relayed_gram_request(&chunk_req, &stopped_tx);
        match forwarded_chunk.method {
            Method::GramGetFileChunk(params) => assert!(
                params.caller_occupant.is_none(),
                "non-running probe must clear forged caller_occupant on gram.get_file_chunk"
            ),
            other => panic!("unexpected method: {other:?}"),
        }
        let delete_req = Request {
            id: "r-del".into(),
            method: Method::GramDelete(crate::api::schema::GramDeleteParams {
                id: "gram-1".into(),
                caller_pane_id: Some("p1".into()),
                caller_occupant: forged,
            }),
        };
        let (forwarded_del, _) = prepare_relayed_gram_request(&delete_req, &stopped_tx);
        match forwarded_del.method {
            Method::GramDelete(params) => assert!(
                params.caller_occupant.is_none(),
                "non-running probe must clear forged caller_occupant on gram.delete"
            ),
            other => panic!("unexpected method: {other:?}"),
        }
        drop(stopped_tx);
        stopped_handle.join().unwrap();

        let (running_tx, running_handle) = spawn_probe_responder(true);
        let (forwarded_live, _) = prepare_relayed_gram_request(&list_req, &running_tx);
        match forwarded_live.method {
            Method::GramList(params) => {
                let occ = params
                    .caller_occupant
                    .expect("running probe must stamp live caller_occupant");
                assert_eq!(occ.terminal_id, "term-1");
                assert_eq!(occ.agent.as_deref(), Some("claude"));
                assert_eq!(
                    occ.session.as_ref().map(|s| s.value.as_str()),
                    Some("sess-1")
                );
            }
            other => panic!("unexpected method: {other:?}"),
        }
        drop(running_tx);
        running_handle.join().unwrap();
    }

    #[test]
    fn guest_sees_hibernated_fields_and_can_wake_only_granted_pane() {
        let harness = start("hibernate-guest");
        let guest = harness.admit();
        let since = 1_797_660_686_821u64;
        let granted_pane_id = harness.pane_ids[0].clone();
        let other_pane_id = harness.pane_ids[1].clone();
        let (done_tx, done_rx) = std_mpsc::channel();
        harness
            .control
            .send(Box::new(move |app: &mut App| {
                let pane = app.state.workspaces[0].tabs[0].root_pane;
                let terminal_id = app.state.workspaces[0]
                    .pane_state(pane)
                    .unwrap()
                    .attached_terminal_id
                    .clone();
                let session_ref = crate::agent_resume::AgentSessionRef::id("session-0").unwrap();
                let plan = crate::agent_resume::plan("herdr:pi", "pi", &session_ref).unwrap();
                let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
                terminal.hibernation = Some(crate::terminal::Hibernation::new(
                    since,
                    Some("sleeping screen line\r\n".into()),
                    plan,
                    crate::terminal::HibernationPhase::Hibernated,
                ));
                app.state.workspaces[0].test_runtimes.remove(&pane);
                app.terminal_runtimes.remove(&terminal_id);
                let _ = done_tx.send(());
            }))
            .unwrap();
        done_rx.recv().unwrap();

        // 1. agent.list & agent.get expose hibernated + hibernated_since_unix_ms.
        let list = harness.call(
            &guest,
            json!({"id": "l1", "method": "agent.list", "params": {}}),
        );
        let listed = &list[0]["result"]["agents"][0];
        assert_eq!(listed["hibernated"], true, "{list:?}");
        assert_eq!(listed["hibernated_since_unix_ms"], since, "{list:?}");

        let got = harness.call(
            &guest,
            json!({"id": "g1", "method": "agent.get", "params": {"target": granted_pane_id}}),
        );
        assert_eq!(got[0]["result"]["agent"]["hibernated"], true, "{got:?}");
        assert_eq!(
            got[0]["result"]["agent"]["hibernated_since_unix_ms"], since,
            "{got:?}"
        );

        // 2. agent.read returns saved history with hibernated markers.
        let read = harness.call(
            &guest,
            json!({
                "id": "r1",
                "method": "agent.read",
                "params": {"target": granted_pane_id, "source": "recent"}
            }),
        );
        assert_eq!(
            read[0]["result"]["read"]["text"], "sleeping screen line\n",
            "{read:?}"
        );
        assert_eq!(read[0]["result"]["read"]["hibernated"], true, "{read:?}");
        assert_eq!(
            read[0]["result"]["read"]["hibernated_since_unix_ms"], since,
            "{read:?}"
        );

        // 3. pane.wake on another pane is forbidden.
        let denied = harness.call(
            &guest,
            json!({"id": "w-other", "method": "pane.wake", "params": {"pane_id": other_pane_id}}),
        );
        assert_eq!(denied[0]["error"]["code"], "guest_forbidden", "{denied:?}");

        // 4. pane.wake on the granted pane is allowed: it starts waking the
        //    pane, and once the agent finishes waking the guest gets a
        //    guest-safe pane_info reply without owner-private fields.
        let (mut wake_reader, wake_handle) = harness.open(
            &guest,
            json!({"id": "w-own", "method": "pane.wake", "params": {"pane_id": granted_pane_id}}),
        );
        // Wait until the wake attempt begins, then mark the agent awake.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let (tx, rx) = std_mpsc::channel();
            harness
                .control
                .send(Box::new(move |app: &mut App| {
                    let pane = app.state.workspaces[0].tabs[0].root_pane;
                    let terminal_id = app.state.workspaces[0]
                        .pane_state(pane)
                        .unwrap()
                        .attached_terminal_id
                        .clone();
                    let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
                    let waking = terminal.hibernation.as_ref().is_some_and(|h| h.is_waking());
                    if waking {
                        terminal.hibernation = None;
                    }
                    let _ = tx.send(waking);
                }))
                .unwrap();
            if rx.recv().unwrap() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "pane.wake did not transition the granted pane to waking"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let woke = read_reply(&mut wake_reader).expect("pane.wake reply");
        hang_up_after_reply(wake_reader.get_ref());
        wake_handle.join().unwrap();
        assert_eq!(woke["result"]["type"], "pane_info", "{woke}");
        assert_eq!(woke["result"]["pane"]["pane_id"], granted_pane_id, "{woke}");
        assert!(woke["result"]["pane"].get("hibernated").is_none(), "{woke}");
        assert!(
            woke["result"]["pane"].get("workspace_id").is_none(),
            "pane.wake must not leak owner workspace_id to guests: {woke}"
        );
        assert!(
            woke["result"]["pane"].get("cwd").is_none(),
            "pane.wake must not leak owner cwd to guests: {woke}"
        );
    }

    #[test]
    fn attack_guest_fs_range_dispatch_times_out_finitely() {
        FS_RANGE_DISPATCH_TIMEOUT_OVERRIDE_MS.store(200, std::sync::atomic::Ordering::Release);
        let harness = start("guest-fs-timeout");
        let work_dir = harness.dir.0.join("work");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::write(work_dir.join("hello.txt"), b"hello").unwrap();
        harness.with_granted_terminal(move |terminal| terminal.cwd = work_dir);
        let guest = harness.admit();

        // The app answers everything except the range read, whose reply channel
        // stays open: a stalled worker.
        let (api_tx, mut api_rx) = tokio::sync::mpsc::unbounded_channel::<ApiRequestMessage>();
        let app_tx = harness.api_tx.clone();
        let forward = std::thread::spawn(move || {
            let mut stalled = Vec::new();
            while let Some(message) = api_rx.blocking_recv() {
                if matches!(message.request.method, Method::FsReadRange(_)) {
                    stalled.push(message);
                } else {
                    let _ = app_tx.send(message);
                }
            }
            stalled.len()
        });

        let (mut client, server) = UnixStream::pair().unwrap();
        let (event_hub, running) = (harness.event_hub.clone(), Arc::clone(&harness.running));
        let handle = std::thread::spawn(move || {
            let _ = serve_guest_with(&api_tx, &event_hub, &running, guest, server);
        });
        let request = json!({
            "id": "r1",
            "method": "fs.read_range",
            "params": {"path": "hello.txt", "offset": 0, "length": 16}
        });
        writeln!(client, "{request}").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut line = String::new();
        let mut reader = BufReader::new(client);
        reader
            .read_line(&mut line)
            .expect("a stalled fs.read_range must end by itself");
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["error"]["code"], "server_unavailable", "{reply}");

        drop(reader);
        handle.join().unwrap();
        assert_eq!(forward.join().unwrap(), 1, "the range read reached the app");
    }

    #[test]
    fn attack_guest_with_share_sites_cannot_close_site() {
        let harness = start("guest-site-close");
        let guest = harness.admit();
        let pane_id = harness.pane_ids[0].clone();
        crate::guest::store::update_share_sites(&harness.dir.0, &guest.guest_id, true).unwrap();

        let listener = crate::api::server::site_proxy::test_site_listener();
        let port = listener.local_addr().unwrap().port();
        let open_resp: Value =
            serde_json::from_str(&crate::api::server::site_proxy::handle_site_open_port(
                "open-port".into(),
                crate::api::schema::SiteOpenPortParams {
                    pane_id: pane_id.clone(),
                    port,
                },
                &harness.api_tx,
                &harness.event_hub,
            ))
            .unwrap();
        let site_id = open_resp["result"]["site"]["id"]
            .as_str()
            .expect("site_id")
            .to_string();

        // Guest with share_sites=true must still receive guest_forbidden on site.close.
        let lines = harness.call(
            &guest,
            json!({
                "id": "sc1",
                "method": "site.close",
                "params": {"pane_id": pane_id, "site_id": site_id}
            }),
        );
        assert_eq!(code(&lines), "guest_forbidden", "{lines:?}");

        // The owner's port must still be registered.
        let list_resp: Value =
            serde_json::from_str(&crate::api::server::site_proxy::handle_site_list(
                "list".into(),
                crate::api::schema::SiteListParams {
                    target: Some(pane_id.clone()),
                },
                &harness.api_tx,
            ))
            .unwrap();
        let still_present = list_resp["result"]["sites"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"].as_str() == Some(site_id.as_str()));
        assert!(
            still_present,
            "guest must not remove owner port: {list_resp}"
        );

        let _ = crate::api::server::site_proxy::handle_site_close(
            "cleanup".into(),
            crate::api::schema::SiteCloseParams { pane_id, site_id },
            &harness.event_hub,
        );
        drop(listener);
    }

    #[test]
    fn attack_folder_guest_site_http_stream_closes_on_folder_removal() {
        use std::io::Write as _;
        use std::sync::atomic::Ordering;

        let harness = start("folder-site-stream-remove");
        let pane_id = harness.pane_ids[0].clone();

        // Put agent 0 into a shared folder.
        let rev1 = owner(
            &harness,
            json!({
                "id": "g1",
                "method": "agent.groups.set",
                "params": {
                    "revision": 0,
                    "folders": [{"id": "f1", "name": "Team", "order": 0, "members": ["llm-opt"]}],
                    "stars": []
                }
            }),
        )["result"]["revision"]
            .as_u64()
            .unwrap();

        let snapshot =
            crate::api::server::remote_gate::load_agent_groups_snapshot(&harness.api_tx).unwrap();
        let incarnation = snapshot.incarnation("f1").unwrap().to_string();
        let invite = crate::guest::store::create_invite_with_incarnation(
            &harness.dir.0,
            "folder-guest",
            GuestGrantInfo::folder("f1".into(), "Team".into()),
            Some(incarnation),
            "Owner",
            "Host",
            0,
            3600,
            false,
            now_ms(),
        )
        .unwrap();
        let hello = json!({
            "v": 1,
            "invite_id": invite.record.invite_id,
            "secret": invite.secret,
            "device": "iPhone"
        });
        let guest = match crate::guest::admit_with_groups(
            harness.dir.0.clone(),
            &crate::guest::account::Env::PRODUCTION,
            [9u8; 32],
            &hello,
            Some(&snapshot),
        ) {
            Admission::Admitted { principal, .. } => principal,
            Admission::Refused(err) => panic!("refused: {err}"),
        };
        crate::guest::store::update_share_sites(&harness.dir.0, &guest.guest_id, true).unwrap();

        let listener = crate::api::server::site_proxy::test_site_listener();
        let port = listener.local_addr().unwrap().port();
        let stop_site = Arc::new(AtomicBool::new(false));
        let stop_site_bg = Arc::clone(&stop_site);
        let site_thread = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut req_buf = [0u8; 1024];
                let _ = conn.set_read_timeout(Some(Duration::from_millis(500)));
                let _ = std::io::Read::read(&mut conn, &mut req_buf);
                let _ = conn.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: start\n\n",
                );
                let _ = conn.flush();
                while !stop_site_bg.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(80));
                    if conn.write_all(b"data: tick\n\n").is_err() || conn.flush().is_err() {
                        break;
                    }
                }
            }
        });

        let open_resp: Value =
            serde_json::from_str(&crate::api::server::site_proxy::handle_site_open_port(
                "open-port".into(),
                crate::api::schema::SiteOpenPortParams {
                    pane_id: pane_id.clone(),
                    port,
                },
                &harness.api_tx,
                &harness.event_hub,
            ))
            .unwrap();
        let site_id = open_resp["result"]["site"]["id"]
            .as_str()
            .expect("site_id")
            .to_string();

        let (mut reader, handle) = harness.open(
            &guest,
            json!({
                "id": "fs1",
                "method": "site.http.stream",
                "params": {
                    "pane_id": pane_id,
                    "site_id": site_id,
                    "method": "GET",
                    "path": "/events"
                }
            }),
        );
        reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut ack_line = String::new();
        reader.read_line(&mut ack_line).unwrap();
        let ack: Value = serde_json::from_str(&ack_line).unwrap();
        assert_eq!(ack["result"]["type"], "site_http_stream_opened", "{ack}");

        // Remove the agent from the shared folder while the stream is active.
        let _ = owner(
            &harness,
            json!({
                "id": "g2",
                "method": "agent.groups.set",
                "params": {
                    "revision": rev1,
                    "folders": [{"id": "f1", "name": "Team", "order": 0, "members": []}],
                    "stars": []
                }
            }),
        );

        let mut terminal_error = None;
        for _ in 0..30 {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let frame: Value = serde_json::from_str(&line).unwrap();
                    if frame.get("type").and_then(Value::as_str) == Some("error") {
                        terminal_error = Some(frame);
                        break;
                    }
                }
                Err(err) => panic!("timed out waiting for folder-removal close: {err}"),
            }
        }
        let err = terminal_error.expect("site.http.stream must close after folder removal");
        assert_eq!(err["error"]["code"], "guest_forbidden", "{err}");

        stop_site.store(true, Ordering::Release);
        let _ = crate::api::server::site_proxy::handle_site_close(
            "cleanup".into(),
            crate::api::schema::SiteCloseParams { pane_id, site_id },
            &harness.event_hub,
        );
        drop(reader);
        handle.join().unwrap();
        let _ = site_thread.join();
    }

    #[test]
    fn attack_single_guest_site_ws_closes_on_agent_pause() {
        use base64::Engine as _;
        use std::io::Write as _;
        use std::sync::atomic::Ordering;

        fn test_sha1(data: &[u8]) -> [u8; 20] {
            let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
            let bit_len = (data.len() as u64) * 8;
            let mut msg = data.to_vec();
            msg.push(0x80);
            while (msg.len() % 64) != 56 {
                msg.push(0);
            }
            msg.extend_from_slice(&bit_len.to_be_bytes());
            for chunk in msg.chunks_exact(64) {
                let mut w = [0u32; 80];
                for i in 0..16 {
                    w[i] = u32::from_be_bytes([
                        chunk[i * 4],
                        chunk[i * 4 + 1],
                        chunk[i * 4 + 2],
                        chunk[i * 4 + 3],
                    ]);
                }
                for i in 16..80 {
                    w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
                }
                let [mut a, mut b, mut c, mut d, mut e] = h;
                for (i, &wi) in w.iter().enumerate() {
                    let (f, k) = match i {
                        0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                        20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                        40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                        _ => (b ^ c ^ d, 0xCA62C1D6),
                    };
                    let temp = a
                        .rotate_left(5)
                        .wrapping_add(f)
                        .wrapping_add(e)
                        .wrapping_add(k)
                        .wrapping_add(wi);
                    e = d;
                    d = c;
                    c = b.rotate_left(30);
                    b = a;
                    a = temp;
                }
                h[0] = h[0].wrapping_add(a);
                h[1] = h[1].wrapping_add(b);
                h[2] = h[2].wrapping_add(c);
                h[3] = h[3].wrapping_add(d);
                h[4] = h[4].wrapping_add(e);
            }
            let mut out = [0u8; 20];
            for (i, word) in h.iter().enumerate() {
                out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
            }
            out
        }

        let harness = start("single-guest-site-ws-pause");
        let guest = harness.admit();
        let pane_id = harness.pane_ids[0].clone();
        crate::guest::store::update_share_sites(&harness.dir.0, &guest.guest_id, true).unwrap();

        let listener = crate::api::server::site_proxy::test_site_listener();
        let port = listener.local_addr().unwrap().port();
        let stop_ws = Arc::new(AtomicBool::new(false));
        let stop_ws_bg = Arc::clone(&stop_ws);
        let ws_thread = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut req_buf = [0u8; 2048];
                let _ = conn.set_read_timeout(Some(Duration::from_secs(1)));
                let n = std::io::Read::read(&mut conn, &mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let key = req_str
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("sec-websocket-key")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap_or_default();
                let mut accept_in = key.into_bytes();
                accept_in.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                let accept =
                    base64::engine::general_purpose::STANDARD.encode(test_sha1(&accept_in));
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                let _ = conn.write_all(resp.as_bytes());
                let _ = conn.flush();
                while !stop_ws_bg.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        });

        let open_resp: Value =
            serde_json::from_str(&crate::api::server::site_proxy::handle_site_open_port(
                "open-port".into(),
                crate::api::schema::SiteOpenPortParams {
                    pane_id: pane_id.clone(),
                    port,
                },
                &harness.api_tx,
                &harness.event_hub,
            ))
            .unwrap();
        let site_id = open_resp["result"]["site"]["id"]
            .as_str()
            .expect("site_id")
            .to_string();

        let (mut reader, handle) = harness.open(
            &guest,
            json!({
                "id": "ws1",
                "method": "site.ws.open",
                "params": {
                    "pane_id": pane_id,
                    "site_id": site_id,
                    "path": "/ws"
                }
            }),
        );
        reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut ack_line = String::new();
        reader.read_line(&mut ack_line).unwrap();
        let ack: Value = serde_json::from_str(&ack_line).unwrap();
        assert_eq!(ack["result"]["type"], "site_ws_opened", "{ack}");

        // Agent exits/pauses while the WebSocket tunnel is open.
        harness.with_granted_terminal(|terminal| {
            terminal.set_detected_state(None, crate::detect::AgentState::Idle);
        });

        let mut terminal_error = None;
        for _ in 0..30 {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let frame: Value = serde_json::from_str(&line).unwrap();
                    if frame.get("op").and_then(Value::as_str) == Some("error") {
                        terminal_error = Some(frame);
                        break;
                    }
                }
                Err(err) => panic!("timed out waiting for agent-pause WS close: {err}"),
            }
        }
        let err = terminal_error.expect("site.ws.open must emit error frame after agent pause");
        assert_eq!(err["error"]["code"], "guest_paused", "{err}");

        stop_ws.store(true, Ordering::Release);
        let _ = crate::api::server::site_proxy::handle_site_close(
            "cleanup".into(),
            crate::api::schema::SiteCloseParams { pane_id, site_id },
            &harness.event_hub,
        );
        drop(reader);
        handle.join().unwrap();
        let _ = ws_thread.join();
    }

    mod background_work;
    mod error_texts;
    mod folder_share;
    mod mcp_grants;
    mod menu_keys;
    mod recreate;
}
