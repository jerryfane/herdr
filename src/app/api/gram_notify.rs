//! Async delivery of owner-to-agent Gram notifications (replies and direct
//! `@agent` posts).
//!
//! Delivery runs off the single-threaded app loop on a bounded worker pool:
//! 1. For authenticated owner posts targeting a local agent/role, check whether
//!    the target maps to a registered Gitmoot org role (`gitmoot org chart --json`,
//!    short-TTL cached). If so, deliver durably via
//!    `gitmoot message send <role> <msg> --role owner --json`.
//! 2. Otherwise (non-fleet panes, hosts without gitmoot, standalone agent panes,
//!    federated remote panes, or gitmoot failure), fall back to Herdr's
//!    `agent.prompt` path (local or federated).
//! 3. Persist the final delivery status back onto the `GramItem` in `gram.json`.

use std::collections::VecDeque;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::Deserialize;
use tracing::warn;

use crate::api::federation_manager::FederationPeerManager;
use crate::api::schema::OccupantIdentity;
use crate::api::ApiRequestSender;
use crate::persist::gram::{
    GramItem, GramNotificationState as StoredNotificationState,
    GramNotificationStatus as StoredNotificationStatus, GramReplyPreview as StoredReplyPreview,
};

const MAX_REPLY_PREVIEW_CHARS: usize = 160;
const MAX_NOTIFICATION_TEXT_CHARS: usize = 4000;
const MAX_NOTIFICATION_DETAIL_CHARS: usize = 240;

const GITMOOT_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const GITMOOT_ORG_CACHE_TTL: Duration = Duration::from_secs(30);
const GITMOOT_NOT_FOUND_TTL: Duration = Duration::from_secs(60);
const GITMOOT_MAX_OUTPUT_BYTES: u64 = 2 * 1024 * 1024;

const MAX_CONCURRENT_GRAM_NOTIFICATIONS: usize = 4;
const MAX_QUEUED_GRAM_NOTIFICATIONS: usize = 64;

/// Explicit notification delivery route: locality and authority are encoded in
/// the variant rather than duplicated across booleans and slash-qualified names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NotifyRoute {
    /// Live local agent pane: may try local Gitmoot inbox (only when
    /// `allow_gitmoot` is true), then falls back to local `agent.prompt`
    /// pinned to `expected_occupant`.
    Local {
        agent_name: Option<String>,
        pane_id: Option<String>,
        expected_occupant: Option<OccupantIdentity>,
        missing_pane_detail: String,
    },
    /// Reachable federated remote agent pane: NEVER invokes local Gitmoot,
    /// dispatches `agent.prompt` to `peer_alias` targeting `remote_target`
    /// pinned to `expected_occupant`.
    Federated {
        peer_alias: String,
        remote_target: String,
        expected_occupant: Option<OccupantIdentity>,
    },
    /// Local Gitmoot-role-only target (no live pane): tries Gitmoot inbox
    /// only, then settles with `missing_pane_state` / `missing_pane_detail`.
    InboxOnly {
        role: String,
        missing_pane_state: StoredNotificationState,
        missing_pane_detail: String,
    },
}

/// Resolved delivery target embedded inside [`GramNotifyJob`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingNotifyTarget {
    /// Display target name reported in `notification.target`.
    pub display_target: String,
    pub route: NotifyRoute,
}

pub(crate) use crate::api::PromptDestination;

/// One persisted owner Gram post waiting for asynchronous agent notification.
#[derive(Debug, Clone)]
pub(crate) struct GramNotifyJob {
    /// Directory containing `gram.json` (captured at post time so background
    /// updates always land in the exact store that accepted the message).
    pub store_dir: PathBuf,
    pub message_id: String,
    pub reply_to: Option<String>,
    pub text: String,
    pub file_name: Option<String>,
    /// Security boundary: ONLY true for authenticated local-socket owner posts
    /// (`params.from.is_none() && !params.local_only`). Guests and owner
    /// browsers must never trigger `gitmoot --role owner`.
    pub allow_gitmoot: bool,
    pub target: PendingNotifyTarget,
}

/// Entry from `gitmoot org chart --json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct GitmootOrgEntry {
    pub role: String,
    #[serde(default)]
    pub pane: Option<String>,
}

/// Error classification for `gitmoot message send`.
///
/// Only [`Self::DefiniteNotSent`] may fall back to `agent.prompt`;
/// [`Self::Ambiguous`] means `gitmoot` may already have committed the inbox
/// message, so falling back would risk duplicate delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GitmootSendError {
    DefiniteNotSent(String),
    Ambiguous(String),
}

/// Abstraction over Gitmoot CLI invocations for deterministic testing.
pub(crate) trait GitmootClient: Send + Sync {
    /// Registered org roles, or `None` when the org chart cannot be read.
    fn org_chart(&self) -> Option<Vec<GitmootOrgEntry>>;
    fn send_message(&self, role: &str, text: &str) -> Result<Option<String>, GitmootSendError>;
}

/// Abstraction over `herdr` `agent.prompt` dispatch for deterministic testing.
pub(crate) trait AgentPromptClient: Send + Sync {
    fn prompt(
        &self,
        destination: PromptDestination<'_>,
        text: &str,
        expected_occupant: Option<&OccupantIdentity>,
    ) -> String;
}

/// Dispatcher for background Gram notifications. Production startup wires
/// [`ProductionGramNotifyRunner`]; tests may inject a recording runner.
pub(crate) trait GramNotifyRunner: Send + Sync {
    /// Whether the daemon is still accepting new notification jobs (returns
    /// `false` once shutdown has begun so post-shutdown posts do not enqueue
    /// doomed jobs).
    fn is_running(&self) -> bool {
        true
    }
    fn submit(&self, job: GramNotifyJob);
}

/// Production [`GramNotifyRunner`] backed by the bounded background worker pool.
pub(crate) struct ProductionGramNotifyRunner {
    api_tx: ApiRequestSender,
    federation_manager: Option<Arc<FederationPeerManager>>,
    running: Arc<AtomicBool>,
    shutting_down: Arc<AtomicBool>,
}

impl ProductionGramNotifyRunner {
    pub(crate) fn new(
        api_tx: ApiRequestSender,
        federation_manager: Option<Arc<FederationPeerManager>>,
        running: Arc<AtomicBool>,
        shutting_down: Arc<AtomicBool>,
    ) -> Self {
        Self {
            api_tx,
            federation_manager,
            running,
            shutting_down,
        }
    }

    fn is_active(&self) -> bool {
        self.running.load(Ordering::Acquire) && !self.shutting_down.load(Ordering::Acquire)
    }
}

impl GramNotifyRunner for ProductionGramNotifyRunner {
    fn is_running(&self) -> bool {
        self.is_active()
    }

    fn submit(&self, job: GramNotifyJob) {
        submit_production_notification(
            job,
            self.api_tx.clone(),
            self.federation_manager.clone(),
            Arc::clone(&self.running),
            Arc::clone(&self.shutting_down),
        );
    }
}

/// Validate a wire `reply_to` message id: non-empty printable ASCII, bounded
/// length, no whitespace or control characters.
pub(crate) fn is_valid_reply_to_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Whether `name` looks like a candidate Gitmoot role name (excludes `"owner"`,
/// `"agent"`, qualified remote `<alias>/...`, and non-identifier strings).
pub(crate) fn is_valid_gitmoot_role_candidate(name: &str) -> bool {
    if name.is_empty() || name.len() > 64 || name == "owner" || name == "agent" {
        return false;
    }
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Truncate `text` cleanly at a UTF-8 character boundary to at most `max_chars`
/// Unicode scalar values, appending `'…'` when truncated.
fn truncate_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut chars = text.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        let mut out: String = prefix.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    } else {
        prefix
    }
}

/// Single-line sanitized excerpt for `GramReplyPreview::text_excerpt`.
pub(crate) fn truncate_reply_excerpt(text: &str) -> String {
    let mut collapsed = String::with_capacity(text.len().min(MAX_REPLY_PREVIEW_CHARS * 2));
    let mut prev_space = true;
    for ch in text.chars() {
        if ch == '\0' || (ch.is_control() && !ch.is_whitespace()) {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space {
                collapsed.push(' ');
                prev_space = true;
            }
        } else {
            collapsed.push(ch);
            prev_space = false;
        }
    }
    let trimmed = collapsed.trim_end();
    truncate_chars(trimmed, MAX_REPLY_PREVIEW_CHARS)
}

/// Snapshot a parent `GramItem` into a bounded `GramReplyPreview`.
///
/// Applies default CLI credential redaction BEFORE whitespace normalization and
/// truncation so persisted/wire reply previews never leak API keys or private
/// keys and truncation can never slice a secret mid-token so it escapes
/// redaction.
pub(crate) fn build_reply_preview(parent: &GramItem) -> StoredReplyPreview {
    let redacted = crate::gram_redact::redact_credentials(&parent.text);
    StoredReplyPreview {
        id: parent.id.clone(),
        from: parent.from.clone(),
        text_excerpt: truncate_reply_excerpt(&redacted),
        has_file: parent.file.is_some() || parent.expired_file.is_some(),
    }
}

/// Sanitize free-form notification body text: normalize CRLF/CR to LF, strip
/// NUL and non-newline control characters, trim, and bound length.
pub(crate) fn sanitize_notification_body(text: &str, max_chars: usize) -> String {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut cleaned = String::with_capacity(normalized.len());
    for ch in normalized.chars() {
        if ch == '\0' {
            continue;
        }
        if ch == '\t' {
            cleaned.push(' ');
        } else if ch == '\n' || !ch.is_control() {
            cleaned.push(ch);
        }
    }
    truncate_chars(cleaned.trim(), max_chars)
}

/// Sanitize an attachment filename for safe inclusion in a CLI download hint.
pub(crate) fn sanitize_attachment_filename(name: &str) -> String {
    let sanitized: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_start_matches('.');
    let bounded = truncate_chars(trimmed, 64);
    if bounded.is_empty() {
        "file".to_string()
    } else {
        bounded
    }
}

fn append_attachment_hint(msg: &mut String, message_id: &str, file_name: Option<&str>) {
    if let Some(file_name) = file_name {
        let safe_name = sanitize_attachment_filename(file_name);
        msg.push_str(&format!(
            "\nAttachment: {safe_name} — download with: herdr gram get-file {message_id} --no-clobber"
        ));
    }
}

/// Format a metadata-only notification for `gitmoot message send` so private
/// Gram body text is never exposed in process command-line arguments (`argv`).
pub(crate) fn format_gitmoot_notification_text(job: &GramNotifyJob) -> String {
    let mut msg = match &job.reply_to {
        Some(parent_id) => format!(
            "Owner replied to Gram {parent_id} (new msg {}). Read with: herdr gram list",
            job.message_id
        ),
        None => format!(
            "New owner Gram ({}). Read with: herdr gram list",
            job.message_id
        ),
    };
    append_attachment_hint(&mut msg, &job.message_id, job.file_name.as_deref());
    msg
}

/// Format the concise notification message sent via in-process `agent.prompt`
/// (never passed on process `argv`).
pub(crate) fn format_prompt_notification_text(job: &GramNotifyJob) -> String {
    let body = sanitize_notification_body(&job.text, MAX_NOTIFICATION_TEXT_CHARS);
    let mut msg = match (&job.reply_to, body.is_empty()) {
        (Some(parent_id), false) => format!(
            "Owner replied to Gram {parent_id} (new msg {}): {body}",
            job.message_id
        ),
        (Some(parent_id), true) => format!(
            "Owner replied to Gram {parent_id} (new msg {}) with an attachment.",
            job.message_id
        ),
        (None, false) => format!("Owner Gram ({}): {body}", job.message_id),
        (None, true) => format!("Owner Gram ({}) with an attachment.", job.message_id),
    };
    append_attachment_hint(&mut msg, &job.message_id, job.file_name.as_deref());
    msg
}

/// Whether an org entry's `pane` binding explicitly points to a different
/// agent name or different live pane than the reply target.
fn pane_binding_conflicts(
    entry_pane: Option<&str>,
    local_agent_name: &str,
    local_pane_id: Option<&str>,
) -> bool {
    let Some(bound) = entry_pane.map(str::trim).filter(|value| !value.is_empty()) else {
        return false;
    };
    if let Some(bound_agent) = bound.strip_prefix("agent:") {
        let bound_agent = bound_agent.trim();
        return !bound_agent.is_empty() && bound_agent != local_agent_name;
    }
    // Concrete pane id (e.g. `ws2:p3`): conflicts when targeting a different
    // live pane, so a role bound to another pane never hijacks this pane's reply.
    local_pane_id.is_some_and(|pane_id| bound != pane_id)
}

/// Resolve a local agent name / pane id to a registered Gitmoot org role
/// (excluding `"owner"` itself).
///
/// Priority:
/// 1. Exact `pane == format!("agent:{local_agent_name}")`
/// 2. Exact `pane == local_pane_id`
/// 3. Exact `role == local_agent_name` (only when the entry has no conflicting
///    pane/agent binding)
pub(crate) fn match_gitmoot_role(
    entries: &[GitmootOrgEntry],
    local_agent_name: Option<&str>,
    local_pane_id: Option<&str>,
) -> Option<String> {
    if let Some(name) = local_agent_name {
        let expected_pane = format!("agent:{name}");
        if let Some(entry) = entries
            .iter()
            .find(|entry| entry.role != "owner" && entry.pane.as_deref() == Some(&expected_pane))
        {
            return Some(entry.role.clone());
        }
    }
    if let Some(pane_id) = local_pane_id {
        if let Some(entry) = entries
            .iter()
            .find(|entry| entry.role != "owner" && entry.pane.as_deref() == Some(pane_id))
        {
            return Some(entry.role.clone());
        }
    }
    if let Some(name) = local_agent_name {
        if name != "owner" {
            if let Some(entry) = entries.iter().find(|entry| {
                entry.role != "owner"
                    && entry.role == name
                    && !pane_binding_conflicts(entry.pane.as_deref(), name, local_pane_id)
            }) {
                return Some(entry.role.clone());
            }
        }
    }
    None
}

/// Resolve a target without a live pane to a registered Gitmoot org role
/// (excluding `"owner"` itself). The target names a role, so an exact role wins
/// whichever pane or agent it is bound to; otherwise the target may be the name
/// of the agent a role is bound to.
fn match_inbox_role(entries: &[GitmootOrgEntry], target: &str) -> Option<String> {
    entries
        .iter()
        .find(|entry| entry.role != "owner" && entry.role == target)
        .map(|entry| entry.role.clone())
        .or_else(|| match_gitmoot_role(entries, Some(target), None))
}

fn truncate_detail(detail: &str) -> String {
    let cleaned = sanitize_notification_body(detail, MAX_NOTIFICATION_DETAIL_CHARS);
    cleaned.replace('\n', " ")
}

fn settled_status(
    status: StoredNotificationState,
    target: Option<String>,
    via: Option<&str>,
    detail: Option<String>,
    now_ms: u64,
) -> StoredNotificationStatus {
    StoredNotificationStatus {
        status,
        target,
        via: via.map(str::to_string),
        detail,
        updated_unix_ms: now_ms,
        owner_pid: None,
        owner_socket: None,
        owner_instance_id: None,
    }
}

/// Map a raw `agent.prompt` JSON response line to a `GramNotificationStatus`.
pub(crate) fn map_agent_prompt_response(
    raw: &str,
    display_target: &str,
    now_ms: u64,
) -> StoredNotificationStatus {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) else {
        return settled_status(
            StoredNotificationState::Uncertain,
            Some(display_target.to_string()),
            Some("pane_prompt"),
            Some("unexpected response from agent.prompt; delivery uncertain".to_string()),
            now_ms,
        );
    };
    if value
        .get("result")
        .and_then(|res| res.get("type"))
        .and_then(serde_json::Value::as_str)
        == Some("agent_prompted")
    {
        return settled_status(
            StoredNotificationState::DeliveredPrompt,
            Some(display_target.to_string()),
            Some("pane_prompt"),
            None,
            now_ms,
        );
    }
    if let Some(error) = value.get("error") {
        let code = error
            .get("code")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let message = error
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let status = match code {
            "agent_blocked" | "agent_input_pending" => StoredNotificationState::AgentBlocked,
            "agent_not_found" | "agent_not_ready" | "pane_not_found" | "peer_unreachable" => {
                StoredNotificationState::AgentOffline
            }
            "delivery_unknown" | "stale_peer_generation" => StoredNotificationState::Uncertain,
            _ => StoredNotificationState::Failed,
        };
        let detail = truncate_detail(message);
        return settled_status(
            status,
            Some(display_target.to_string()),
            Some("pane_prompt"),
            (!detail.is_empty()).then_some(detail),
            now_ms,
        );
    }
    settled_status(
        StoredNotificationState::Uncertain,
        Some(display_target.to_string()),
        Some("pane_prompt"),
        Some("unexpected response from agent.prompt; delivery uncertain".to_string()),
        now_ms,
    )
}

/// Try delivering via Gitmoot inbox for a local role. Returns `Some(status)`
/// when delivery succeeded, outcome was ambiguous, or shutdown began before
/// send (must NOT fall back to PTY prompt), or `None` when no role matched or
/// `gitmoot` definitely did not run.
fn try_gitmoot_delivery(
    job: &GramNotifyJob,
    gitmoot: &dyn GitmootClient,
    match_role: impl FnOnce(&[GitmootOrgEntry]) -> Option<String>,
    is_shutting_down: &dyn Fn() -> bool,
) -> Option<StoredNotificationStatus> {
    if !job.allow_gitmoot {
        return None;
    }
    if is_shutting_down() {
        return Some(settled_status(
            StoredNotificationState::Failed,
            Some(job.target.display_target.clone()),
            None,
            Some("server shutting down before notification dispatch".to_string()),
            super::unix_millis_now(),
        ));
    }
    let role = match_role(&gitmoot.org_chart()?)?;
    // Re-check shutdown right at the actual Gitmoot send boundary AFTER role
    // lookup (which can block for seconds) so shutdown never spawns `gitmoot`.
    if is_shutting_down() {
        return Some(settled_status(
            StoredNotificationState::Failed,
            Some(role),
            Some("gitmoot"),
            Some("server shutting down before gitmoot send; notification not sent".to_string()),
            super::unix_millis_now(),
        ));
    }
    let gitmoot_text = format_gitmoot_notification_text(job);
    match gitmoot.send_message(&role, &gitmoot_text) {
        Ok(msg_id) => Some(settled_status(
            StoredNotificationState::DeliveredInbox,
            Some(role),
            Some("gitmoot"),
            msg_id.map(|id| format!("message {id}")),
            super::unix_millis_now(),
        )),
        Err(GitmootSendError::DefiniteNotSent(err)) => {
            warn!(
                role = %role,
                message_id = %job.message_id,
                err = %err,
                "gitmoot message send could not start; falling back to agent.prompt"
            );
            None
        }
        Err(GitmootSendError::Ambiguous(err)) => {
            warn!(
                role = %role,
                message_id = %job.message_id,
                err = %err,
                "gitmoot message send outcome uncertain; skipping agent.prompt fallback"
            );
            Some(settled_status(
                StoredNotificationState::Uncertain,
                Some(role),
                Some("gitmoot"),
                Some(truncate_detail(&err)),
                super::unix_millis_now(),
            ))
        }
    }
}

/// Execute the full notification delivery pipeline (Gitmoot inbox first for
/// registered local fleet roles on owner posts, falling back to `agent.prompt`
/// only when Gitmoot is not matched or definitely did not execute).
#[cfg(test)]
pub(crate) fn execute_notification(
    job: &GramNotifyJob,
    gitmoot: &dyn GitmootClient,
    prompt: &dyn AgentPromptClient,
) -> StoredNotificationStatus {
    execute_notification_with_shutdown(job, gitmoot, prompt, &|| false)
}

pub(crate) fn execute_notification_with_shutdown(
    job: &GramNotifyJob,
    gitmoot: &dyn GitmootClient,
    prompt: &dyn AgentPromptClient,
    is_shutting_down: &dyn Fn() -> bool,
) -> StoredNotificationStatus {
    let now_ms = super::unix_millis_now();
    if is_shutting_down() {
        return settled_status(
            StoredNotificationState::Failed,
            Some(job.target.display_target.clone()),
            None,
            Some("server shutting down before notification dispatch".to_string()),
            now_ms,
        );
    }
    match &job.target.route {
        NotifyRoute::Local {
            agent_name,
            pane_id,
            expected_occupant,
            missing_pane_detail,
        } => {
            if agent_name.is_some() || pane_id.is_some() {
                if let Some(status) = try_gitmoot_delivery(
                    job,
                    gitmoot,
                    |entries| {
                        match_gitmoot_role(entries, agent_name.as_deref(), pane_id.as_deref())
                    },
                    is_shutting_down,
                ) {
                    return status;
                }
            }
            if is_shutting_down() {
                return settled_status(
                    StoredNotificationState::Failed,
                    Some(job.target.display_target.clone()),
                    None,
                    Some("server shutting down before prompt dispatch".to_string()),
                    super::unix_millis_now(),
                );
            }
            if let Some(target) = pane_id.as_deref() {
                let prompt_text = format_prompt_notification_text(job);
                let raw = prompt.prompt(
                    PromptDestination::Local { target },
                    &prompt_text,
                    expected_occupant.as_ref(),
                );
                return map_agent_prompt_response(
                    &raw,
                    &job.target.display_target,
                    super::unix_millis_now(),
                );
            }
            settled_status(
                StoredNotificationState::AgentOffline,
                Some(job.target.display_target.clone()),
                None,
                (!missing_pane_detail.is_empty()).then(|| missing_pane_detail.clone()),
                now_ms,
            )
        }
        NotifyRoute::Federated {
            peer_alias,
            remote_target,
            expected_occupant,
        } => {
            if is_shutting_down() {
                return settled_status(
                    StoredNotificationState::Failed,
                    Some(job.target.display_target.clone()),
                    None,
                    Some("server shutting down before prompt dispatch".to_string()),
                    super::unix_millis_now(),
                );
            }
            if job.reply_to.is_some()
                && expected_occupant
                    .as_ref()
                    .is_none_or(|expected| !expected.has_verifiable_identity())
            {
                return settled_status(
                    StoredNotificationState::Failed,
                    Some(job.target.display_target.clone()),
                    None,
                    Some(
                        "remote peer did not provide a verifiable agent identity for pinned reply delivery; nothing was sent"
                            .to_string(),
                    ),
                    super::unix_millis_now(),
                );
            }
            let prompt_text = format_prompt_notification_text(job);
            let raw = prompt.prompt(
                PromptDestination::Federated {
                    peer_alias,
                    remote_target,
                },
                &prompt_text,
                expected_occupant.as_ref(),
            );
            map_agent_prompt_response(&raw, &job.target.display_target, super::unix_millis_now())
        }
        NotifyRoute::InboxOnly {
            role,
            missing_pane_state,
            missing_pane_detail,
        } => {
            if let Some(status) = try_gitmoot_delivery(
                job,
                gitmoot,
                |entries| match_inbox_role(entries, role),
                is_shutting_down,
            ) {
                return status;
            }
            let target = if *missing_pane_state == StoredNotificationState::NoTarget {
                None
            } else {
                Some(job.target.display_target.clone())
            };
            settled_status(
                *missing_pane_state,
                target,
                None,
                (!missing_pane_detail.is_empty()).then(|| missing_pane_detail.clone()),
                now_ms,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Production Gitmoot CLI client (argv-only, bounded timeout, short-TTL cache)
// ---------------------------------------------------------------------------

enum OrgChartCacheEntry {
    Entries {
        fetched_at: Instant,
        entries: Vec<GitmootOrgEntry>,
    },
    NotFound {
        checked_at: Instant,
    },
}

static GITMOOT_ORG_CACHE: LazyLock<Mutex<Option<OrgChartCacheEntry>>> =
    LazyLock::new(|| Mutex::new(None));

/// Production Gitmoot client invoking `gitmoot` directly without a shell.
pub(crate) struct CliGitmootClient {
    binary: PathBuf,
}

impl Default for CliGitmootClient {
    fn default() -> Self {
        Self {
            binary: PathBuf::from("gitmoot"),
        }
    }
}

impl GitmootClient for CliGitmootClient {
    fn org_chart(&self) -> Option<Vec<GitmootOrgEntry>> {
        {
            let guard = GITMOOT_ORG_CACHE
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match guard.as_ref() {
                Some(OrgChartCacheEntry::Entries {
                    fetched_at,
                    entries,
                }) if fetched_at.elapsed() < GITMOOT_ORG_CACHE_TTL => {
                    return Some(entries.clone());
                }
                Some(OrgChartCacheEntry::NotFound { checked_at })
                    if checked_at.elapsed() < GITMOOT_NOT_FOUND_TTL =>
                {
                    return None;
                }
                _ => {}
            }
        }

        match run_gitmoot_command(
            &self.binary,
            &["org", "chart", "--json"],
            GITMOOT_COMMAND_TIMEOUT,
        ) {
            Ok(stdout) => match serde_json::from_slice::<Vec<GitmootOrgEntry>>(&stdout) {
                Ok(entries) => {
                    let mut guard = GITMOOT_ORG_CACHE
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    *guard = Some(OrgChartCacheEntry::Entries {
                        fetched_at: Instant::now(),
                        entries: entries.clone(),
                    });
                    Some(entries)
                }
                Err(err) => {
                    warn!(err = %err, "failed to parse gitmoot org chart JSON");
                    None
                }
            },
            Err(GitmootCommandError::NotFound(_)) => {
                let mut guard = GITMOOT_ORG_CACHE
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                *guard = Some(OrgChartCacheEntry::NotFound {
                    checked_at: Instant::now(),
                });
                None
            }
            Err(
                GitmootCommandError::DefiniteNotSent(err) | GitmootCommandError::Ambiguous(err),
            ) => {
                warn!(err = %err, "gitmoot org chart lookup failed");
                None
            }
        }
    }

    fn send_message(&self, role: &str, text: &str) -> Result<Option<String>, GitmootSendError> {
        // `gitmoot message send` only accepts positional `ROLE TEXT` arguments,
        // so `text` is strictly metadata-only (message IDs + CLI hints, never
        // private Gram body text) and is invoked directly in argv without a shell.
        let stdout = run_gitmoot_command(
            &self.binary,
            &["message", "send", role, text, "--role", "owner", "--json"],
            GITMOOT_COMMAND_TIMEOUT,
        )
        .map_err(|err| match err {
            GitmootCommandError::NotFound(msg) | GitmootCommandError::DefiniteNotSent(msg) => {
                GitmootSendError::DefiniteNotSent(msg)
            }
            GitmootCommandError::Ambiguous(msg) => GitmootSendError::Ambiguous(msg),
        })?;
        Ok(parse_gitmoot_message_id(&stdout))
    }
}

/// Extract `"id"` (integer or string) from `gitmoot message send --json` output.
pub(crate) fn parse_gitmoot_message_id(stdout: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(stdout).ok()?;
    let id = value.get("id")?;
    if let Some(num) = id.as_u64() {
        Some(num.to_string())
    } else if let Some(num) = id.as_i64() {
        Some(num.to_string())
    } else {
        id.as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }
}

fn drain_bounded(
    pipe: impl Read + Send + 'static,
) -> io::Result<std::sync::mpsc::Receiver<io::Result<Vec<u8>>>> {
    let (tx, rx) = std::sync::mpsc::channel();
    crate::thread_spawn::spawn_named("herdr-gram-gitmoot-io", move || {
        let mut out = Vec::new();
        let res = pipe
            .take(GITMOOT_MAX_OUTPUT_BYTES)
            .read_to_end(&mut out)
            .map(|_| out);
        let _ = tx.send(res);
    })?;
    Ok(rx)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GitmootCommandError {
    NotFound(String),
    DefiniteNotSent(String),
    Ambiguous(String),
}

const GITMOOT_TIMEOUT_UNCERTAIN_DETAIL: &str =
    "gitmoot inbox delivery timed out; delivery uncertain";

/// Run `gitmoot <args>` directly (never through a shell) with a bounded timeout
/// and bounded stdout/stderr capture.
fn run_gitmoot_command(
    binary: &PathBuf,
    args: &[&str],
    timeout: Duration,
) -> Result<Vec<u8>, GitmootCommandError> {
    let mut command = Command::new(binary);
    command
        .args(args)
        .env_remove("HERDR_PANE_ID")
        .env_remove("GITMOOT_ORG_ROLE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::platform::configure_status_command(&mut command);
    let mut child = command.spawn().map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            GitmootCommandError::NotFound(err.to_string())
        } else {
            GitmootCommandError::DefiniteNotSent(err.to_string())
        }
    })?;
    let mut group = match crate::platform::StatusCommandGuard::from_std(&child) {
        Ok(group) => group,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(GitmootCommandError::Ambiguous(format!(
                "gitmoot process tracking failed; delivery uncertain: {err}"
            )));
        }
    };
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(GitmootCommandError::Ambiguous(
            "gitmoot pipes were not captured; delivery uncertain".to_string(),
        ));
    };
    let (stdout_rx, stderr_rx) =
        match drain_bounded(stdout).and_then(|o| Ok((o, drain_bounded(stderr)?))) {
            Ok(pipes) => pipes,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(GitmootCommandError::Ambiguous(format!(
                    "gitmoot output capture failed; delivery uncertain: {err}"
                )));
            }
        };

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                group.terminate();
                return Err(GitmootCommandError::Ambiguous(format!(
                    "failed waiting for gitmoot; delivery uncertain: {err}"
                )));
            }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            group.terminate();
            return Err(GitmootCommandError::Ambiguous(
                GITMOOT_TIMEOUT_UNCERTAIN_DETAIL.to_string(),
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    group.terminate();

    let remaining = || deadline.saturating_duration_since(Instant::now());
    if !status.success() {
        let stderr_bytes = stderr_rx
            .recv_timeout(remaining())
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();
        let detail = String::from_utf8_lossy(&stderr_bytes);
        let detail = detail.trim();
        let msg = if detail.is_empty() {
            format!("gitmoot exited with {status}")
        } else {
            format!("gitmoot exited with {status}: {}", truncate_detail(detail))
        };
        // Once `gitmoot` has spawned and executed, a nonzero exit is NOT proof
        // that the message was not already persisted before an error/wake
        // failure. Treat any post-spawn nonzero exit as ambiguous so callers
        // never double-deliver via PTY prompt.
        return Err(GitmootCommandError::Ambiguous(format!(
            "{msg}; delivery uncertain"
        )));
    }
    match stdout_rx.recv_timeout(remaining()) {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(err)) => Err(GitmootCommandError::Ambiguous(format!(
            "gitmoot output read failed; delivery uncertain: {err}"
        ))),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(GitmootCommandError::Ambiguous(
            GITMOOT_TIMEOUT_UNCERTAIN_DETAIL.to_string(),
        )),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err(GitmootCommandError::Ambiguous(
                "gitmoot stdout reader panicked; delivery uncertain".to_string(),
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// Production `agent.prompt` client (local + federated)
// ---------------------------------------------------------------------------

pub(crate) struct HerdrPromptClient {
    api_tx: ApiRequestSender,
    federation_manager: Option<Arc<FederationPeerManager>>,
    running: Arc<AtomicBool>,
}

impl HerdrPromptClient {
    pub(crate) fn new(
        api_tx: ApiRequestSender,
        federation_manager: Option<Arc<FederationPeerManager>>,
        running: Arc<AtomicBool>,
    ) -> Self {
        Self {
            api_tx,
            federation_manager,
            running,
        }
    }
}

impl AgentPromptClient for HerdrPromptClient {
    fn prompt(
        &self,
        destination: PromptDestination<'_>,
        text: &str,
        expected_occupant: Option<&OccupantIdentity>,
    ) -> String {
        crate::api::dispatch_internal_agent_prompt(
            &self.api_tx,
            self.federation_manager.as_deref(),
            &self.running,
            destination,
            text,
            expected_occupant.cloned(),
        )
    }
}

// ---------------------------------------------------------------------------
// Bounded background worker pool
// ---------------------------------------------------------------------------

struct NotifyWorkItem {
    job: GramNotifyJob,
    work: Box<dyn FnOnce(&GramNotifyJob) -> StoredNotificationStatus + Send + 'static>,
}

struct NotifyPoolState {
    active_workers: usize,
    queue: VecDeque<NotifyWorkItem>,
}

struct GramNotifyPool {
    max_workers: usize,
    max_queued: usize,
    state: Mutex<NotifyPoolState>,
}

struct NotifyWorkerGuard {
    pool: Arc<GramNotifyPool>,
    finished_normally: bool,
}

impl Drop for NotifyWorkerGuard {
    fn drop(&mut self) {
        if self.finished_normally {
            return;
        }
        let should_spawn = {
            let mut state = self
                .pool
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.active_workers = state.active_workers.saturating_sub(1);
            if !state.queue.is_empty() && state.active_workers < self.pool.max_workers {
                state.active_workers += 1;
                true
            } else {
                false
            }
        };
        if should_spawn {
            if let Err(err) = self.pool.spawn_worker() {
                let stranded = {
                    let mut state = self
                        .pool
                        .state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    state.active_workers = state.active_workers.saturating_sub(1);
                    if state.active_workers == 0 {
                        std::mem::take(&mut state.queue)
                    } else {
                        VecDeque::new()
                    }
                };
                for item in stranded {
                    persist_failed_notification(
                        &item.job,
                        format!("could not start notification worker: {err}"),
                    );
                }
            }
        }
    }
}

impl GramNotifyPool {
    fn new(max_workers: usize, max_queued: usize) -> Arc<Self> {
        Arc::new(Self {
            max_workers: max_workers.max(1),
            max_queued: max_queued.max(1),
            state: Mutex::new(NotifyPoolState {
                active_workers: 0,
                queue: VecDeque::new(),
            }),
        })
    }

    fn submit(self: &Arc<Self>, item: NotifyWorkItem) {
        let should_spawn = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.queue.len() >= self.max_queued {
                drop(state);
                persist_failed_notification(&item.job, "notification queue is busy".to_string());
                return;
            }
            state.queue.push_back(item);
            if state.active_workers < self.max_workers {
                state.active_workers += 1;
                true
            } else {
                false
            }
        };
        if should_spawn {
            if let Err(err) = self.spawn_worker() {
                let stranded = {
                    let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    state.active_workers = state.active_workers.saturating_sub(1);
                    if state.active_workers == 0 {
                        std::mem::take(&mut state.queue)
                    } else {
                        VecDeque::new()
                    }
                };
                for item in stranded {
                    persist_failed_notification(
                        &item.job,
                        format!("could not start notification worker: {err}"),
                    );
                }
            }
        }
    }

    fn spawn_worker(self: &Arc<Self>) -> io::Result<()> {
        let pool = Arc::clone(self);
        crate::thread_spawn::spawn_named("herdr-gram-notify", move || {
            let mut guard = NotifyWorkerGuard {
                pool: Arc::clone(&pool),
                finished_normally: false,
            };
            loop {
                let next = {
                    let mut state = pool.state.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(item) = state.queue.pop_front() {
                        Some(item)
                    } else {
                        state.active_workers = state.active_workers.saturating_sub(1);
                        guard.finished_normally = true;
                        None
                    }
                };
                let Some(item) = next else {
                    break;
                };
                let NotifyWorkItem { job, work } = item;
                let status = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    work(&job)
                })) {
                    Ok(status) => status,
                    Err(_) => {
                        warn!(
                            message_id = %job.message_id,
                            "gram notification worker job panicked"
                        );
                        settled_status(
                            StoredNotificationState::Uncertain,
                            Some(job.target.display_target.clone()),
                            None,
                            Some("notification worker panicked; delivery uncertain".to_string()),
                            super::unix_millis_now(),
                        )
                    }
                };
                if let Err(err) = crate::persist::gram::update_notification_in(
                    &job.store_dir,
                    &job.message_id,
                    status,
                ) {
                    warn!(
                        message_id = %job.message_id,
                        err = %err,
                        "failed to persist gram notification status"
                    );
                }
            }
        })
        .map(|_| ())
    }
}

fn persist_failed_notification(job: &GramNotifyJob, detail: String) {
    let status = settled_status(
        StoredNotificationState::Failed,
        Some(job.target.display_target.clone()),
        None,
        Some(truncate_detail(&detail)),
        super::unix_millis_now(),
    );
    if let Err(err) =
        crate::persist::gram::update_notification_in(&job.store_dir, &job.message_id, status)
    {
        warn!(
            message_id = %job.message_id,
            err = %err,
            "failed to persist failed gram notification status"
        );
    }
}

static GRAM_NOTIFY_POOL: LazyLock<Arc<GramNotifyPool>> = LazyLock::new(|| {
    GramNotifyPool::new(
        MAX_CONCURRENT_GRAM_NOTIFICATIONS,
        MAX_QUEUED_GRAM_NOTIFICATIONS,
    )
});

/// Submit a production notification job to the bounded background worker pool.
pub(crate) fn submit_production_notification(
    job: GramNotifyJob,
    api_tx: ApiRequestSender,
    federation_manager: Option<Arc<FederationPeerManager>>,
    running: Arc<AtomicBool>,
    shutting_down: Arc<AtomicBool>,
) {
    if !running.load(Ordering::Acquire) || shutting_down.load(Ordering::Acquire) {
        persist_failed_notification(
            &job,
            "server is shutting down; notification not sent".to_string(),
        );
        return;
    }
    GRAM_NOTIFY_POOL.submit(NotifyWorkItem {
        job,
        work: Box::new(move |job| {
            let check_shutdown =
                || !running.load(Ordering::Acquire) || shutting_down.load(Ordering::Acquire);
            if check_shutdown() {
                return settled_status(
                    StoredNotificationState::Failed,
                    Some(job.target.display_target.clone()),
                    None,
                    Some("server shutting down before notification dispatch".to_string()),
                    super::unix_millis_now(),
                );
            }
            let gitmoot = CliGitmootClient::default();
            let prompt = HerdrPromptClient::new(api_tx, federation_manager, Arc::clone(&running));
            execute_notification_with_shutdown(job, &gitmoot, &prompt, &check_shutdown)
        }),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct FakeGitmoot {
        entries: Vec<GitmootOrgEntry>,
        send_result: Result<Option<String>, GitmootSendError>,
        calls: Mutex<Vec<(String, String)>>,
    }

    impl FakeGitmoot {
        fn ok(entries: Vec<GitmootOrgEntry>, msg_id: Option<&str>) -> Self {
            Self {
                entries,
                send_result: Ok(msg_id.map(str::to_string)),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn err(entries: Vec<GitmootOrgEntry>, err: GitmootSendError) -> Self {
            Self {
                entries,
                send_result: Err(err),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<(String, String)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl GitmootClient for FakeGitmoot {
        fn org_chart(&self) -> Option<Vec<GitmootOrgEntry>> {
            Some(self.entries.clone())
        }

        fn send_message(&self, role: &str, text: &str) -> Result<Option<String>, GitmootSendError> {
            self.calls
                .lock()
                .unwrap()
                .push((role.to_string(), text.to_string()));
            self.send_result.clone()
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum RecordedDestination {
        Local(String),
        Federated { peer: String, target: String },
    }

    type PromptCall = (RecordedDestination, String, Option<OccupantIdentity>);

    struct FakePrompt {
        response: String,
        calls: Mutex<Vec<PromptCall>>,
    }

    impl FakePrompt {
        fn returning(response: String) -> Self {
            Self {
                response,
                calls: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<PromptCall> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl AgentPromptClient for FakePrompt {
        fn prompt(
            &self,
            destination: PromptDestination<'_>,
            text: &str,
            expected_occupant: Option<&OccupantIdentity>,
        ) -> String {
            let dest = match destination {
                PromptDestination::Local { target } => {
                    RecordedDestination::Local(target.to_string())
                }
                PromptDestination::Federated {
                    peer_alias,
                    remote_target,
                } => RecordedDestination::Federated {
                    peer: peer_alias.to_string(),
                    target: remote_target.to_string(),
                },
            };
            self.calls
                .lock()
                .unwrap()
                .push((dest, text.to_string(), expected_occupant.cloned()));
            self.response.clone()
        }
    }

    fn sample_occupant() -> OccupantIdentity {
        OccupantIdentity {
            terminal_id: "t_1".into(),
            agent: Some("claude".into()),
            session: None,
            agent_incarnation: Some("boot-1:1".into()),
        }
    }

    fn sample_job() -> GramNotifyJob {
        GramNotifyJob {
            store_dir: PathBuf::from("/tmp/unused"),
            message_id: "gram-new".into(),
            reply_to: Some("gram-parent".into()),
            text: "looks good, ship it".into(),
            file_name: None,
            allow_gitmoot: true,
            target: PendingNotifyTarget {
                display_target: "enyo".into(),
                route: NotifyRoute::Local {
                    agent_name: Some("enyo".into()),
                    pane_id: Some("ws1:p2".into()),
                    expected_occupant: Some(sample_occupant()),
                    missing_pane_detail: "agent is offline".into(),
                },
            },
        }
    }

    fn prompted_ok_json() -> String {
        serde_json::json!({
            "id": "gram-notify",
            "result": {
                "type": "agent_prompted",
                "agent": {
                    "terminal_id": "t_1",
                    "pane_id": "ws1:p2",
                    "workspace_id": "ws1",
                    "tab_id": "tab1",
                    "agent_status": "idle",
                    "name": "enyo",
                    "focused": false,
                    "revision": 1
                },
                "delivery": "written_to_pty"
            }
        })
        .to_string()
    }

    #[test]
    fn match_gitmoot_role_prefers_pane_binding_and_excludes_owner() {
        let entries = vec![
            GitmootOrgEntry {
                role: "owner".into(),
                pane: None,
            },
            GitmootOrgEntry {
                role: "coord-seat".into(),
                pane: Some("agent:my-pane-name".into()),
            },
            GitmootOrgEntry {
                role: "direct-pane".into(),
                pane: Some("ws2:p3".into()),
            },
            GitmootOrgEntry {
                role: "enyo".into(),
                pane: None,
            },
        ];
        // Matches by `agent:<name>` pane binding even when role name differs.
        assert_eq!(
            match_gitmoot_role(&entries, Some("my-pane-name"), Some("ws1:p1")).as_deref(),
            Some("coord-seat")
        );
        // Matches by exact pane id.
        assert_eq!(
            match_gitmoot_role(&entries, None, Some("ws2:p3")).as_deref(),
            Some("direct-pane")
        );
        // Matches by exact role name.
        assert_eq!(
            match_gitmoot_role(&entries, Some("enyo"), None).as_deref(),
            Some("enyo")
        );
        // Never matches "owner" itself.
        assert_eq!(match_gitmoot_role(&entries, Some("owner"), None), None);
        // Unknown agent returns None.
        assert_eq!(
            match_gitmoot_role(&entries, Some("standalone"), Some("ws9:p9")),
            None
        );
    }

    #[test]
    fn match_gitmoot_role_does_not_hijack_live_pane_when_role_bound_to_different_pane() {
        let entries = vec![
            GitmootOrgEntry {
                role: "worker".into(),
                pane: Some("ws2:p3".into()),
            },
            GitmootOrgEntry {
                role: "reviewer".into(),
                pane: Some("agent:real-reviewer".into()),
            },
            GitmootOrgEntry {
                role: "unbound".into(),
                pane: None,
            },
        ];

        // A live pane `ws1:p1` named `worker` must NOT be hijacked into the
        // `worker` role that is explicitly bound to a different pane `ws2:p3`.
        assert_eq!(
            match_gitmoot_role(&entries, Some("worker"), Some("ws1:p1")),
            None
        );
        // The actual bound pane `ws2:p3` still matches.
        assert_eq!(
            match_gitmoot_role(&entries, Some("worker"), Some("ws2:p3")).as_deref(),
            Some("worker")
        );
        // An offline role lookup (no live pane) can still reach `worker`'s inbox.
        assert_eq!(
            match_gitmoot_role(&entries, Some("worker"), None).as_deref(),
            Some("worker")
        );
        // A role explicitly bound to `agent:real-reviewer` must NOT match a
        // pane named `reviewer` (whether live or offline).
        assert_eq!(
            match_gitmoot_role(&entries, Some("reviewer"), Some("ws1:p4")),
            None
        );
        assert_eq!(match_gitmoot_role(&entries, Some("reviewer"), None), None);
        // An unbound role (`pane: None`) matches by role name.
        assert_eq!(
            match_gitmoot_role(&entries, Some("unbound"), Some("ws1:p5")).as_deref(),
            Some("unbound")
        );
    }

    #[test]
    fn execute_notification_delivers_metadata_only_via_gitmoot_for_fleet_role() {
        let gitmoot = FakeGitmoot::ok(
            vec![GitmootOrgEntry {
                role: "enyo".into(),
                pane: Some("agent:enyo".into()),
            }],
            Some("42"),
        );
        let prompt = FakePrompt::returning(prompted_ok_json());

        let mut job = sample_job();
        job.text = "TOP_SECRET_PRIVATE_BODY_DO_NOT_PUT_IN_ARGV".into();
        job.file_name = Some("report.pdf".into());
        let status = execute_notification(&job, &gitmoot, &prompt);
        assert_eq!(status.status, StoredNotificationState::DeliveredInbox);
        assert_eq!(status.target.as_deref(), Some("enyo"));
        assert_eq!(status.via.as_deref(), Some("gitmoot"));
        assert_eq!(status.detail.as_deref(), Some("message 42"));
        assert_eq!(gitmoot.calls().len(), 1);
        let argv_text = &gitmoot.calls()[0].1;
        assert!(
            argv_text.contains(
                "Owner replied to Gram gram-parent (new msg gram-new). Read with: herdr gram list"
            ),
            "{argv_text}"
        );
        assert!(
            argv_text.contains("herdr gram get-file gram-new --no-clobber"),
            "{argv_text}"
        );
        assert!(
            !argv_text.contains("-o report.pdf"),
            "attachment hint must not suggest overwriting cwd file by sender name: {argv_text}"
        );
        assert!(
            !argv_text.contains("/tmp/"),
            "attachment hint must be cross-platform: {argv_text}"
        );
        assert!(
            !argv_text.contains("TOP_SECRET_PRIVATE_BODY_DO_NOT_PUT_IN_ARGV"),
            "private Gram body must never be passed on gitmoot argv: {argv_text}"
        );
        assert!(
            prompt.calls().is_empty(),
            "prompt must not run when gitmoot succeeded"
        );
    }

    #[test]
    fn a_message_to_a_role_reaches_its_inbox_when_its_agent_has_another_name() {
        let entry = |role: &str, pane: &str| GitmootOrgEntry {
            role: role.into(),
            pane: Some(pane.into()),
        };
        let gitmoot = FakeGitmoot::ok(
            vec![
                entry("triage", "agent:reviewer"),
                entry("reviewer", "agent:code-review"),
            ],
            Some("42"),
        );
        let prompt = FakePrompt::returning(prompted_ok_json());
        // The exact role wins over a role bound to an agent of that name; a
        // target that is no role still reaches the role its agent holds.
        for (target, role) in [("reviewer", "reviewer"), ("code-review", "reviewer")] {
            let mut job = sample_job();
            job.target = PendingNotifyTarget {
                display_target: target.into(),
                route: NotifyRoute::InboxOnly {
                    role: target.into(),
                    missing_pane_state: StoredNotificationState::AgentOffline,
                    missing_pane_detail: "target agent is offline".into(),
                },
            };
            let status = execute_notification(&job, &gitmoot, &prompt);
            assert_eq!(status.status, StoredNotificationState::DeliveredInbox);
            assert_eq!(status.target.as_deref(), Some(role), "target {target}");
            assert_eq!(gitmoot.calls().last().unwrap().0, role, "target {target}");
        }
    }

    #[test]
    fn execute_notification_falls_back_only_on_definite_not_sent_and_not_on_ambiguous() {
        // Case 1: target not in gitmoot org chart (e.g. standalone claude pane).
        let gitmoot_empty = FakeGitmoot::ok(Vec::new(), None);
        let prompt_ok = FakePrompt::returning(prompted_ok_json());
        let job = sample_job();
        let status = execute_notification(&job, &gitmoot_empty, &prompt_ok);
        assert_eq!(status.status, StoredNotificationState::DeliveredPrompt);
        assert_eq!(status.via.as_deref(), Some("pane_prompt"));
        assert_eq!(prompt_ok.calls().len(), 1);
        assert_eq!(
            prompt_ok.calls()[0].0,
            RecordedDestination::Local("ws1:p2".into())
        );
        assert!(prompt_ok.calls()[0].1.contains("looks good, ship it"));
        assert_eq!(
            prompt_ok.calls()[0].2,
            Some(sample_occupant()),
            "local prompt fallback must carry expected_occupant"
        );

        // Case 2: gitmoot matches role, but send definitely failed before delivery -> fallback.
        let gitmoot_fail = FakeGitmoot::err(
            vec![GitmootOrgEntry {
                role: "enyo".into(),
                pane: Some("agent:enyo".into()),
            }],
            GitmootSendError::DefiniteNotSent("spawn failed".into()),
        );
        let prompt_ok2 = FakePrompt::returning(prompted_ok_json());
        let status = execute_notification(&job, &gitmoot_fail, &prompt_ok2);
        assert_eq!(status.status, StoredNotificationState::DeliveredPrompt);
        assert_eq!(status.via.as_deref(), Some("pane_prompt"));
        assert_eq!(gitmoot_fail.calls().len(), 1);
        assert_eq!(prompt_ok2.calls().len(), 1);

        // Case 3: gitmoot timed out / nonzero exit / outcome ambiguous -> settle as Uncertain and do NOT double-deliver.
        let gitmoot_ambiguous = FakeGitmoot::err(
            vec![GitmootOrgEntry {
                role: "enyo".into(),
                pane: Some("agent:enyo".into()),
            }],
            GitmootSendError::Ambiguous(GITMOOT_TIMEOUT_UNCERTAIN_DETAIL.into()),
        );
        let prompt_unused = FakePrompt::returning(prompted_ok_json());
        let status = execute_notification(&job, &gitmoot_ambiguous, &prompt_unused);
        assert_eq!(status.status, StoredNotificationState::Uncertain);
        assert_eq!(status.target.as_deref(), Some("enyo"));
        assert_eq!(status.via.as_deref(), Some("gitmoot"));
        assert_eq!(
            status.detail.as_deref(),
            Some(GITMOOT_TIMEOUT_UNCERTAIN_DETAIL)
        );
        assert_eq!(gitmoot_ambiguous.calls().len(), 1);
        assert!(
            prompt_unused.calls().is_empty(),
            "ambiguous gitmoot error must NOT trigger duplicate agent.prompt fallback"
        );
    }

    #[test]
    fn execute_notification_maps_blocked_offline_uncertain_and_failed_prompt_outcomes() {
        let gitmoot = FakeGitmoot::ok(Vec::new(), None);
        for (code, expected) in [
            ("agent_blocked", StoredNotificationState::AgentBlocked),
            ("agent_input_pending", StoredNotificationState::AgentBlocked),
            ("agent_not_found", StoredNotificationState::AgentOffline),
            ("agent_not_ready", StoredNotificationState::AgentOffline),
            ("peer_unreachable", StoredNotificationState::AgentOffline),
            ("delivery_unknown", StoredNotificationState::Uncertain),
            ("stale_peer_generation", StoredNotificationState::Uncertain),
            ("precondition_unsupported", StoredNotificationState::Failed),
            ("timeout", StoredNotificationState::Failed),
        ] {
            let err_json = serde_json::json!({
                "id": "gram-notify",
                "error": {"code": code, "message": format!("reason {code}")}
            })
            .to_string();
            let prompt = FakePrompt::returning(err_json);
            let status = execute_notification(&sample_job(), &gitmoot, &prompt);
            assert_eq!(status.status, expected, "code={code}");
            assert_eq!(status.via.as_deref(), Some("pane_prompt"));
            assert_eq!(
                status.detail.as_deref(),
                Some(format!("reason {code}").as_str())
            );
        }
    }

    #[test]
    fn execute_notification_never_invokes_gitmoot_when_disallowed_or_remote() {
        let gitmoot = FakeGitmoot::ok(
            vec![GitmootOrgEntry {
                role: "enyo".into(),
                pane: Some("agent:enyo".into()),
            }],
            Some("99"),
        );

        let mut disallowed = sample_job();
        disallowed.allow_gitmoot = false;
        let prompt = FakePrompt::returning(prompted_ok_json());
        let status = execute_notification(&disallowed, &gitmoot, &prompt);
        assert_eq!(status.status, StoredNotificationState::DeliveredPrompt);
        assert!(gitmoot.calls().is_empty());

        let mut remote = sample_job();
        let remote_occupant = OccupantIdentity {
            terminal_id: "studio/t_99".into(),
            agent: Some("claude".into()),
            session: None,
            agent_incarnation: Some("boot-studio:1".into()),
        };
        remote.target = PendingNotifyTarget {
            display_target: "studio/enyo".into(),
            route: NotifyRoute::Federated {
                peer_alias: "studio".into(),
                remote_target: "ws1:p2".into(),
                expected_occupant: Some(remote_occupant.clone()),
            },
        };
        let prompt2 = FakePrompt::returning(prompted_ok_json());
        let status = execute_notification(&remote, &gitmoot, &prompt2);
        assert_eq!(status.status, StoredNotificationState::DeliveredPrompt);
        assert!(gitmoot.calls().is_empty());
        assert_eq!(
            prompt2.calls()[0].0,
            RecordedDestination::Federated {
                peer: "studio".into(),
                target: "ws1:p2".into(),
            }
        );
        assert_eq!(prompt2.calls()[0].2, Some(remote_occupant));
    }

    #[test]
    fn build_reply_preview_redacts_credentials_before_truncation_and_normalization() {
        let token = "sk-proj-abcdefghijklmnopqrstuvwxyz1234567890";
        let make_parent = |text: String| GramItem {
            id: "gram-secret".into(),
            direction: crate::persist::gram::GramDirection::AgentToOwner,
            from: "alpha".into(),
            to: None,
            text,
            grabbed_by: None,
            grabbed_unix_ms: None,
            created_unix_ms: 1,
            read_by_owner: false,
            file: None,
            expired_file: None,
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
        };

        // 1. Direct token in short parent text is redacted.
        let preview = build_reply_preview(&make_parent(format!("use key {token} please")));
        assert!(
            preview.text_excerpt.contains("[redacted credential,"),
            "{preview:?}"
        );
        assert!(!preview.text_excerpt.contains("sk-proj-"), "{preview:?}");

        // 2. Token straddling the 120-char and 160-char truncation boundaries
        //    is redacted BEFORE truncation so no partial prefix/body leaks.
        for pad_len in [110usize, 118, 150, 156] {
            let prefix = "a".repeat(pad_len);
            let parent = make_parent(format!("{prefix} {token} trailing"));
            let preview = build_reply_preview(&parent);
            assert!(
                !preview.text_excerpt.contains("sk-proj"),
                "pad={pad_len} leaked token prefix: {}",
                preview.text_excerpt
            );
            assert!(
                !preview.text_excerpt.contains("abcdefgh"),
                "pad={pad_len} leaked token body: {}",
                preview.text_excerpt
            );
            assert!(
                preview.text_excerpt.chars().count() <= MAX_REPLY_PREVIEW_CHARS,
                "pad={pad_len} exceeded excerpt cap"
            );
        }

        // 3. Multi-line PEM private key is redacted before whitespace collapsing.
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----";
        let pem_preview = build_reply_preview(&make_parent(pem.to_string()));
        assert!(
            pem_preview.text_excerpt.contains("[redacted private key,"),
            "{pem_preview:?}"
        );
        assert!(
            !pem_preview.text_excerpt.contains("b3BlbnNzaC1rZXktdjE"),
            "{pem_preview:?}"
        );
    }

    #[test]
    fn reply_excerpt_and_notification_formatting_handle_utf8_control_chars_and_attachments() {
        // Multi-byte UTF-8 truncation never panics or splits code points.
        let long_utf8 = "🎉".repeat(200);
        let excerpt = truncate_reply_excerpt(&long_utf8);
        assert_eq!(excerpt.chars().count(), MAX_REPLY_PREVIEW_CHARS);
        assert!(excerpt.ends_with('…'));

        // NUL and control characters are stripped; attachment hint uses
        // `--no-clobber` without embedding the sender-chosen filename as `-o`.
        let mut job = sample_job();
        job.text = "hello\0\x07world\r\nline2".into();
        job.file_name = Some("../weird name;rm -rf.png".into());
        let formatted = format_prompt_notification_text(&job);
        assert!(!formatted.contains('\0'));
        assert!(!formatted.contains('\x07'));
        assert!(formatted.contains("helloworld\nline2"), "{formatted}");
        assert!(
            formatted.contains("Attachment: _weird_name_rm_-rf.png — download with: herdr gram get-file gram-new --no-clobber"),
            "{formatted}"
        );
        assert!(!formatted.contains(" -o "), "{formatted}");
        assert!(!formatted.contains("/tmp/"), "{formatted}");
        assert!(!formatted.contains(";rm"), "{formatted}");
    }

    #[cfg(unix)]
    #[test]
    fn run_gitmoot_command_classifies_not_found_nonzero_and_timeout() {
        let missing = run_gitmoot_command(
            &PathBuf::from("/nonexistent/herdr-gitmoot-binary-xyz"),
            &[],
            Duration::from_secs(1),
        );
        assert!(matches!(missing, Err(GitmootCommandError::NotFound(_))));

        // A post-spawn nonzero exit is NOT proof that no message was written,
        // so it must classify as Ambiguous (never DefiniteNotSent).
        let nonzero = run_gitmoot_command(
            &PathBuf::from("/bin/sh"),
            &["-c", "echo post-write wake failed >&2; exit 1"],
            Duration::from_secs(2),
        );
        assert!(
            matches!(
                nonzero,
                Err(GitmootCommandError::Ambiguous(ref msg))
                    if msg.contains("post-write wake failed") && msg.contains("delivery uncertain")
            ),
            "{nonzero:?}"
        );

        let timed_out = run_gitmoot_command(
            &PathBuf::from("/bin/sh"),
            &["-c", "sleep 2"],
            Duration::from_millis(60),
        );
        assert_eq!(
            timed_out,
            Err(GitmootCommandError::Ambiguous(
                GITMOOT_TIMEOUT_UNCERTAIN_DETAIL.to_string()
            ))
        );
    }

    #[test]
    fn parse_gitmoot_message_id_handles_int_and_string() {
        assert_eq!(
            parse_gitmoot_message_id(br#"{"id": 123, "from": "owner"}"#).as_deref(),
            Some("123")
        );
        assert_eq!(
            parse_gitmoot_message_id(br#"{"id": "msg-7"}"#).as_deref(),
            Some("msg-7")
        );
        assert_eq!(parse_gitmoot_message_id(b"not json"), None);
    }

    #[test]
    fn shutdown_during_gitmoot_role_lookup_aborts_before_send_without_prompt_fallback() {
        struct ShutdownDuringLookupGitmoot {
            shutting_down: Arc<AtomicBool>,
            send_calls: Mutex<Vec<(String, String)>>,
        }
        impl GitmootClient for ShutdownDuringLookupGitmoot {
            fn org_chart(&self) -> Option<Vec<GitmootOrgEntry>> {
                // Simulate daemon shutdown starting while `gitmoot org chart`
                // was running!
                self.shutting_down.store(true, Ordering::Release);
                Some(vec![GitmootOrgEntry {
                    role: "enyo".into(),
                    pane: None,
                }])
            }
            fn send_message(
                &self,
                role: &str,
                text: &str,
            ) -> Result<Option<String>, GitmootSendError> {
                self.send_calls
                    .lock()
                    .unwrap()
                    .push((role.to_string(), text.to_string()));
                Ok(Some("999".to_string()))
            }
        }

        let shutting_down = Arc::new(AtomicBool::new(false));
        let gitmoot = ShutdownDuringLookupGitmoot {
            shutting_down: Arc::clone(&shutting_down),
            send_calls: Mutex::new(Vec::new()),
        };
        let prompt = FakePrompt::returning(prompted_ok_json());
        let job = sample_job();
        let status = execute_notification_with_shutdown(&job, &gitmoot, &prompt, &|| {
            shutting_down.load(Ordering::Acquire)
        });
        assert_eq!(status.status, StoredNotificationState::Failed);
        assert!(
            gitmoot.send_calls.lock().unwrap().is_empty(),
            "must NEVER spawn gitmoot send once shutdown began during role lookup"
        );
        assert!(
            prompt.calls().is_empty(),
            "must NEVER fall back to agent.prompt when aborted for shutdown"
        );
    }

    #[test]
    fn explicit_remote_reply_without_verifiable_occupant_never_dispatches_unpinned_prompt() {
        let gitmoot = FakeGitmoot::ok(Vec::new(), None);
        let prompt = FakePrompt::returning(prompted_ok_json());
        let mut job = sample_job();
        job.reply_to = Some("gram-parent-legacy-peer".into());
        job.target = PendingNotifyTarget {
            display_target: "legacy/alpha".into(),
            route: NotifyRoute::Federated {
                peer_alias: "legacy".into(),
                remote_target: "p1".into(),
                expected_occupant: None,
            },
        };
        let status = execute_notification(&job, &gitmoot, &prompt);
        assert_eq!(status.status, StoredNotificationState::Failed);
        assert!(
            status
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("verifiable agent identity")),
            "{status:?}"
        );
        assert!(
            prompt.calls().is_empty(),
            "explicit remote reply without pinnable occupant must NEVER dispatch unpinned agent.prompt"
        );
    }
}
