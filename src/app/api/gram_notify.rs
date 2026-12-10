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
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::Deserialize;
use tracing::warn;

use crate::api::federation_manager::FederationPeerManager;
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

/// Resolved delivery target embedded inside [`GramNotifyJob`].
#[derive(Debug, Clone)]
pub(crate) struct PendingNotifyTarget {
    /// Display target name reported in `notification.target`.
    pub display_target: String,
    /// Whether the target lives on a federated remote peer (`<alias>/...`).
    pub is_remote: bool,
    /// Local agent name for Gitmoot org-chart matching.
    pub local_agent_name: Option<String>,
    /// Local public pane id (`wsN:pM`) for Gitmoot org-chart `pane` matching.
    pub local_pane_id: Option<String>,
    /// Concrete `agent.prompt` target (`pane_id` for local, `<alias>/<pane>`
    /// for federated remote), or `None` when no live pane was found at post time.
    pub prompt_target: Option<String>,
    /// Terminal state recorded if Gitmoot does not match and `prompt_target` is `None`.
    pub missing_pane_state: StoredNotificationState,
    pub missing_pane_detail: String,
}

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

/// Abstraction over Gitmoot CLI invocations for deterministic testing.
pub(crate) trait GitmootClient: Send + Sync {
    fn lookup_role(
        &self,
        local_agent_name: Option<&str>,
        local_pane_id: Option<&str>,
    ) -> Option<String>;
    fn send_message(&self, role: &str, text: &str) -> Result<Option<String>, String>;
}

/// Abstraction over `herdr` `agent.prompt` dispatch for deterministic testing.
pub(crate) trait AgentPromptClient: Send + Sync {
    fn prompt(&self, target: &str, text: &str) -> String;
}

/// Dispatcher for background Gram notifications. Production startup wires
/// [`ProductionGramNotifyRunner`]; tests may inject a recording runner.
pub(crate) trait GramNotifyRunner: Send + Sync {
    fn submit(&self, job: GramNotifyJob);
}

/// Production [`GramNotifyRunner`] backed by the bounded background worker pool.
pub(crate) struct ProductionGramNotifyRunner {
    api_tx: ApiRequestSender,
    federation_manager: Option<Arc<FederationPeerManager>>,
    running: Arc<AtomicBool>,
}

impl ProductionGramNotifyRunner {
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

impl GramNotifyRunner for ProductionGramNotifyRunner {
    fn submit(&self, job: GramNotifyJob) {
        submit_production_notification(
            job,
            self.api_tx.clone(),
            self.federation_manager.clone(),
            Arc::clone(&self.running),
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
pub(crate) fn build_reply_preview(parent: &GramItem) -> StoredReplyPreview {
    StoredReplyPreview {
        id: parent.id.clone(),
        from: parent.from.clone(),
        text_excerpt: truncate_reply_excerpt(&parent.text),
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

/// Format the concise notification message sent to Gitmoot or `agent.prompt`.
pub(crate) fn format_notification_text(job: &GramNotifyJob) -> String {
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
    if let Some(file_name) = &job.file_name {
        let safe_name = sanitize_attachment_filename(file_name);
        msg.push_str(&format!(
            "\nAttachment: {safe_name} — download with: herdr gram get-file {} -o /tmp/herdr-gram-{}-{safe_name}",
            job.message_id, job.message_id
        ));
    }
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

fn truncate_detail(detail: &str) -> String {
    let cleaned = sanitize_notification_body(detail, MAX_NOTIFICATION_DETAIL_CHARS);
    cleaned.replace('\n', " ")
}

/// Map a raw `agent.prompt` JSON response line to a `GramNotificationStatus`.
pub(crate) fn map_agent_prompt_response(
    raw: &str,
    display_target: &str,
    now_ms: u64,
) -> StoredNotificationStatus {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) else {
        return StoredNotificationStatus {
            status: StoredNotificationState::Failed,
            target: Some(display_target.to_string()),
            via: Some("pane_prompt".to_string()),
            detail: Some("unexpected response from agent.prompt".to_string()),
            updated_unix_ms: now_ms,
        };
    };
    if value
        .get("result")
        .and_then(|res| res.get("type"))
        .and_then(serde_json::Value::as_str)
        == Some("agent_prompted")
    {
        return StoredNotificationStatus {
            status: StoredNotificationState::DeliveredPrompt,
            target: Some(display_target.to_string()),
            via: Some("pane_prompt".to_string()),
            detail: None,
            updated_unix_ms: now_ms,
        };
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
            "agent_not_found"
            | "agent_not_ready"
            | "pane_not_found"
            | "peer_unreachable"
            | "stale_peer_generation" => StoredNotificationState::AgentOffline,
            _ => StoredNotificationState::Failed,
        };
        let detail = truncate_detail(message);
        return StoredNotificationStatus {
            status,
            target: Some(display_target.to_string()),
            via: Some("pane_prompt".to_string()),
            detail: (!detail.is_empty()).then_some(detail),
            updated_unix_ms: now_ms,
        };
    }
    StoredNotificationStatus {
        status: StoredNotificationState::Failed,
        target: Some(display_target.to_string()),
        via: Some("pane_prompt".to_string()),
        detail: Some("unexpected response from agent.prompt".to_string()),
        updated_unix_ms: now_ms,
    }
}

/// Execute the full notification delivery pipeline (Gitmoot inbox first for
/// registered local fleet roles on owner posts, falling back to `agent.prompt`).
pub(crate) fn execute_notification(
    job: &GramNotifyJob,
    gitmoot: &dyn GitmootClient,
    prompt: &dyn AgentPromptClient,
) -> StoredNotificationStatus {
    let formatted = format_notification_text(job);
    let now_ms = super::unix_millis_now();

    // Step 1: Gitmoot inbox (authenticated owner posts targeting local fleet roles only).
    if job.allow_gitmoot
        && !job.target.is_remote
        && (job.target.local_agent_name.is_some() || job.target.local_pane_id.is_some())
    {
        if let Some(role) = gitmoot.lookup_role(
            job.target.local_agent_name.as_deref(),
            job.target.local_pane_id.as_deref(),
        ) {
            if role != "owner" {
                match gitmoot.send_message(&role, &formatted) {
                    Ok(msg_id) => {
                        return StoredNotificationStatus {
                            status: StoredNotificationState::DeliveredInbox,
                            target: Some(role),
                            via: Some("gitmoot".to_string()),
                            detail: msg_id.map(|id| format!("message {id}")),
                            updated_unix_ms: super::unix_millis_now(),
                        };
                    }
                    Err(err) => {
                        warn!(
                            role = %role,
                            message_id = %job.message_id,
                            err = %err,
                            "gitmoot message send failed; falling back to agent.prompt"
                        );
                    }
                }
            }
        }
    }

    // Step 2: Fallback to Herdr `agent.prompt` (local or federated).
    if let Some(target) = job.target.prompt_target.as_deref() {
        let raw = prompt.prompt(target, &formatted);
        return map_agent_prompt_response(
            &raw,
            &job.target.display_target,
            super::unix_millis_now(),
        );
    }

    // No Gitmoot role matched and no live pane existed at post time.
    let target = if job.target.missing_pane_state == StoredNotificationState::NoTarget {
        None
    } else {
        Some(job.target.display_target.clone())
    };
    StoredNotificationStatus {
        status: job.target.missing_pane_state,
        target,
        via: None,
        detail: (!job.target.missing_pane_detail.is_empty())
            .then(|| job.target.missing_pane_detail.clone()),
        updated_unix_ms: now_ms,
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

impl CliGitmootClient {
    fn fetch_org_chart(&self) -> Option<Vec<GitmootOrgEntry>> {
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
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let mut guard = GITMOOT_ORG_CACHE
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                *guard = Some(OrgChartCacheEntry::NotFound {
                    checked_at: Instant::now(),
                });
                None
            }
            Err(err) => {
                warn!(err = %err, "gitmoot org chart lookup failed");
                None
            }
        }
    }
}

impl GitmootClient for CliGitmootClient {
    fn lookup_role(
        &self,
        local_agent_name: Option<&str>,
        local_pane_id: Option<&str>,
    ) -> Option<String> {
        let entries = self.fetch_org_chart()?;
        match_gitmoot_role(&entries, local_agent_name, local_pane_id)
    }

    fn send_message(&self, role: &str, text: &str) -> Result<Option<String>, String> {
        // `gitmoot message send` currently only accepts positional `ROLE TEXT`
        // arguments (no stdin or file input flag), so the message is passed
        // directly in argv without a shell.
        let stdout = run_gitmoot_command(
            &self.binary,
            &["message", "send", role, text, "--role", "owner", "--json"],
            GITMOOT_COMMAND_TIMEOUT,
        )
        .map_err(|err| err.to_string())?;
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

/// Run `gitmoot <args>` directly (never through a shell) with a bounded timeout
/// and bounded stdout/stderr capture.
fn run_gitmoot_command(binary: &PathBuf, args: &[&str], timeout: Duration) -> io::Result<Vec<u8>> {
    let mut command = Command::new(binary);
    command
        .args(args)
        .env_remove("HERDR_PANE_ID")
        .env_remove("GITMOOT_ORG_ROLE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::platform::configure_status_command(&mut command);
    let mut child = command.spawn()?;
    let mut group = match crate::platform::StatusCommandGuard::from_std(&child) {
        Ok(group) => group,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other("gitmoot pipes were not captured"));
    };
    let (stdout_rx, stderr_rx) =
        match drain_bounded(stdout).and_then(|o| Ok((o, drain_bounded(stderr)?))) {
            Ok(pipes) => pipes,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
        };

    let deadline = Instant::now() + timeout;
    let timed_out = || {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("gitmoot did not exit within {}s", timeout.as_secs()),
        )
    };
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            group.terminate();
            return Err(timed_out());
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
        return Err(io::Error::other(msg));
    }
    match stdout_rx.recv_timeout(remaining()) {
        Ok(res) => res,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(timed_out()),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err(io::Error::other("gitmoot stdout reader panicked"))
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
    fn prompt(&self, target: &str, text: &str) -> String {
        crate::api::dispatch_internal_agent_prompt(
            &self.api_tx,
            self.federation_manager.as_deref(),
            &self.running,
            target,
            text,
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
                let status =
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&job))) {
                        Ok(status) => status,
                        Err(_) => {
                            warn!(
                                message_id = %job.message_id,
                                "gram notification worker job panicked"
                            );
                            StoredNotificationStatus {
                                status: StoredNotificationState::Failed,
                                target: Some(job.target.display_target.clone()),
                                via: None,
                                detail: Some("notification worker panicked".to_string()),
                                updated_unix_ms: super::unix_millis_now(),
                            }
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
    let status = StoredNotificationStatus {
        status: StoredNotificationState::Failed,
        target: Some(job.target.display_target.clone()),
        via: None,
        detail: Some(truncate_detail(&detail)),
        updated_unix_ms: super::unix_millis_now(),
    };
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
) {
    GRAM_NOTIFY_POOL.submit(NotifyWorkItem {
        job,
        work: Box::new(move |job| {
            let gitmoot = CliGitmootClient::default();
            let prompt = HerdrPromptClient::new(api_tx, federation_manager, running);
            execute_notification(job, &gitmoot, &prompt)
        }),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct FakeGitmoot {
        entries: Vec<GitmootOrgEntry>,
        send_result: Result<Option<String>, String>,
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

        fn err(entries: Vec<GitmootOrgEntry>, message: &str) -> Self {
            Self {
                entries,
                send_result: Err(message.to_string()),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<(String, String)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl GitmootClient for FakeGitmoot {
        fn lookup_role(
            &self,
            local_agent_name: Option<&str>,
            local_pane_id: Option<&str>,
        ) -> Option<String> {
            match_gitmoot_role(&self.entries, local_agent_name, local_pane_id)
        }

        fn send_message(&self, role: &str, text: &str) -> Result<Option<String>, String> {
            self.calls
                .lock()
                .unwrap()
                .push((role.to_string(), text.to_string()));
            self.send_result.clone()
        }
    }

    struct FakePrompt {
        response: String,
        calls: Mutex<Vec<(String, String)>>,
    }

    impl FakePrompt {
        fn returning(response: String) -> Self {
            Self {
                response,
                calls: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<(String, String)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl AgentPromptClient for FakePrompt {
        fn prompt(&self, target: &str, text: &str) -> String {
            self.calls
                .lock()
                .unwrap()
                .push((target.to_string(), text.to_string()));
            self.response.clone()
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
                is_remote: false,
                local_agent_name: Some("enyo".into()),
                local_pane_id: Some("ws1:p2".into()),
                prompt_target: Some("ws1:p2".into()),
                missing_pane_state: StoredNotificationState::AgentOffline,
                missing_pane_detail: "agent is offline".into(),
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
    fn execute_notification_delivers_via_gitmoot_for_fleet_role() {
        let gitmoot = FakeGitmoot::ok(
            vec![GitmootOrgEntry {
                role: "enyo".into(),
                pane: Some("agent:enyo".into()),
            }],
            Some("42"),
        );
        let prompt = FakePrompt::returning(prompted_ok_json());

        let status = execute_notification(&sample_job(), &gitmoot, &prompt);
        assert_eq!(status.status, StoredNotificationState::DeliveredInbox);
        assert_eq!(status.target.as_deref(), Some("enyo"));
        assert_eq!(status.via.as_deref(), Some("gitmoot"));
        assert_eq!(status.detail.as_deref(), Some("message 42"));
        assert_eq!(gitmoot.calls().len(), 1);
        assert!(gitmoot.calls()[0]
            .1
            .contains("Owner replied to Gram gram-parent (new msg gram-new): looks good, ship it"));
        assert!(
            prompt.calls().is_empty(),
            "prompt must not run when gitmoot succeeded"
        );
    }

    #[test]
    fn execute_notification_falls_back_to_agent_prompt_when_not_in_gitmoot_or_on_failure() {
        // Case 1: target not in gitmoot org chart (e.g. standalone claude pane).
        let gitmoot_empty = FakeGitmoot::ok(Vec::new(), None);
        let prompt_ok = FakePrompt::returning(prompted_ok_json());
        let status = execute_notification(&sample_job(), &gitmoot_empty, &prompt_ok);
        assert_eq!(status.status, StoredNotificationState::DeliveredPrompt);
        assert_eq!(status.via.as_deref(), Some("pane_prompt"));
        assert_eq!(prompt_ok.calls().len(), 1);
        assert_eq!(prompt_ok.calls()[0].0, "ws1:p2");

        // Case 2: gitmoot matches role, but send fails -> fallback to agent.prompt.
        let gitmoot_fail = FakeGitmoot::err(
            vec![GitmootOrgEntry {
                role: "enyo".into(),
                pane: Some("agent:enyo".into()),
            }],
            "database locked",
        );
        let prompt_ok2 = FakePrompt::returning(prompted_ok_json());
        let status = execute_notification(&sample_job(), &gitmoot_fail, &prompt_ok2);
        assert_eq!(status.status, StoredNotificationState::DeliveredPrompt);
        assert_eq!(status.via.as_deref(), Some("pane_prompt"));
        assert_eq!(gitmoot_fail.calls().len(), 1);
        assert_eq!(prompt_ok2.calls().len(), 1);
    }

    #[test]
    fn execute_notification_maps_blocked_offline_and_failed_prompt_outcomes() {
        let gitmoot = FakeGitmoot::ok(Vec::new(), None);
        for (code, expected) in [
            ("agent_blocked", StoredNotificationState::AgentBlocked),
            ("agent_input_pending", StoredNotificationState::AgentBlocked),
            ("agent_not_found", StoredNotificationState::AgentOffline),
            ("agent_not_ready", StoredNotificationState::AgentOffline),
            ("peer_unreachable", StoredNotificationState::AgentOffline),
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
        remote.target.is_remote = true;
        remote.target.prompt_target = Some("studio/ws1:p2".into());
        remote.target.display_target = "studio/enyo".into();
        let prompt2 = FakePrompt::returning(prompted_ok_json());
        let status = execute_notification(&remote, &gitmoot, &prompt2);
        assert_eq!(status.status, StoredNotificationState::DeliveredPrompt);
        assert!(gitmoot.calls().is_empty());
        assert_eq!(prompt2.calls()[0].0, "studio/ws1:p2");
    }

    #[test]
    fn reply_excerpt_and_notification_formatting_handle_utf8_control_chars_and_attachments() {
        // Multi-byte UTF-8 truncation never panics or splits code points.
        let long_utf8 = "🎉".repeat(200);
        let excerpt = truncate_reply_excerpt(&long_utf8);
        assert_eq!(excerpt.chars().count(), MAX_REPLY_PREVIEW_CHARS);
        assert!(excerpt.ends_with('…'));

        // NUL and control characters are stripped; attachment name is sanitized.
        let mut job = sample_job();
        job.text = "hello\0\x07world\r\nline2".into();
        job.file_name = Some("../weird name;rm -rf.png".into());
        let formatted = format_notification_text(&job);
        assert!(!formatted.contains('\0'));
        assert!(!formatted.contains('\x07'));
        assert!(formatted.contains("helloworld\nline2"), "{formatted}");
        assert!(
            formatted.contains("herdr gram get-file gram-new -o /tmp/herdr-gram-gram-new-"),
            "{formatted}"
        );
        assert!(!formatted.contains(";rm"), "{formatted}");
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
}
