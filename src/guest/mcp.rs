//! Scoped MCP grants (`mcp.grant.*`): explicit multi-agent allowlists for AI
//! app connections (Claude, ChatGPT, omp, Claude Code, Codex), persisted in
//! `mcp_grants.json` beside `guests.json` and `folder_guests.json`.
//!
//! An AI app connects through the HerdrUp guest relay with `"mode": "mcp"` in
//! its Noise IK hello payload. Admission checks `mcp_grants.json` ONLY — never
//! `guests.json`, `folder_guests.json`, or `owners`. The per-request gate in
//! `crate::api::server::guest_gate` re-reads the grant on every request so
//! `mcp.grant.update` takes effect live and `mcp.grant.revoke` closes active
//! sessions with `guest_revoked`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::api::schema::{
    AgentInfo, GuestAuditEntry, GuestAuditEvent, GuestLinkInfo, McpAgentTarget,
    McpGrantCreateParams, McpGrantInfo, McpGrantUpdateParams,
};

use super::{audit, io_error, notify_changes, store, OwnerError};

pub(crate) const MCP_GRANTS_FILE: &str = "mcp_grants.json";
/// Live connections one MCP grant may hold at once.
pub(crate) const SESSION_CAP: usize = 8;
/// Shortest optional TTL: 60 seconds.
pub(crate) const MIN_TTL_SECS: u64 = 60;
/// Live (not revoked, not expired) MCP grants per machine.
pub(crate) const MAX_LIVE_GRANTS: usize = 32;
/// Revoked and expired grants are pruned after 30 days.
pub(crate) const ENDED_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Maximum stored grants (live + ended) before oldest ended grants are pruned.
pub(crate) const MAX_STORED_GRANTS: usize = 100;
const MAX_LABEL_CHARS: usize = 64;
const MAX_AGENTS_PER_GRANT: usize = 256;
const CONNECTED_AUDIT_WINDOW_MS: u64 = 10 * 60 * 1000;

/// Refusal codes for `"mode": "mcp"` relay handshakes.
pub(crate) mod refusals {
    /// Grant was revoked.
    pub(crate) const REVOKED: &str = "guest_revoked";
    /// No MCP grant matches this key.
    pub(crate) const NOT_FOUND: &str = "guest_not_found";
    /// Grant expired.
    pub(crate) const EXPIRED: &str = "mcp_expired";
    /// Grant already holds [`super::SESSION_CAP`] live connections.
    pub(crate) const BUSY: &str = "mcp_busy";
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct McpGrantStore {
    #[serde(default)]
    pub grants: Vec<McpGrantRecord>,
}

/// One persisted MCP grant in `mcp_grants.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct McpGrantRecord {
    pub grant_id: String,
    pub label: String,
    /// Unpadded base64url of the client's 32-byte X25519 Noise public key.
    pub device_pub: String,
    pub fingerprint: String,
    pub machine_label: String,
    #[serde(default)]
    pub agents: Vec<McpAgentTarget>,
    pub created_ms: u64,
    #[serde(default)]
    pub updated_ms: Option<u64>,
    #[serde(default)]
    pub expires_ms: Option<u64>,
    #[serde(default)]
    pub last_seen_ms: Option<u64>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub revoked_ms: Option<u64>,
    #[serde(default)]
    pub last_connected_ms: Option<u64>,
}

impl McpGrantRecord {
    /// Not revoked and not expired at `now`.
    pub(crate) fn live(&self, now: u64) -> bool {
        !self.revoked && self.expires_ms.is_none_or(|exp| now < exp)
    }

    /// When the grant stopped being usable, once it has.
    fn ended_ms(&self, now: u64) -> Option<u64> {
        if self.revoked {
            Some(self.revoked_ms.or(self.expires_ms).unwrap_or(now))
        } else {
            self.expires_ms.filter(|&exp| now >= exp)
        }
    }

    /// Live, or ended within [`store::REVOKED_LINK_GRACE_MS`]: keeps the relay
    /// link up so revoked clients receive `guest_revoked` instead of a timeout.
    pub(crate) fn wants_link(&self, now: u64) -> bool {
        self.ended_ms(now)
            .is_none_or(|at| now < at.saturating_add(store::REVOKED_LINK_GRACE_MS))
    }

    /// Kept in `mcp_grants.json`: live, or ended within [`ENDED_RETENTION_MS`].
    fn retained(&self, now: u64) -> bool {
        self.ended_ms(now)
            .is_none_or(|at| now < at.saturating_add(ENDED_RETENTION_MS))
    }

    pub(crate) fn info(&self) -> McpGrantInfo {
        McpGrantInfo {
            grant_id: self.grant_id.clone(),
            label: self.label.clone(),
            device_pub: self.device_pub.clone(),
            fingerprint: self.fingerprint.clone(),
            machine_label: self.machine_label.clone(),
            agents: self.agents.clone(),
            created_ms: self.created_ms,
            updated_ms: self.updated_ms,
            expires_ms: self.expires_ms,
            last_seen_ms: self.last_seen_ms,
            revoked: self.revoked,
        }
    }
}

/// Live-session registry key for an MCP grant (namespaced away from guest ids
/// and owner browser grants).
fn live_key(grant_id: &str) -> String {
    format!("mcp\n{grant_id}")
}

fn check_label(field: &str, value: &str) -> Result<String, OwnerError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_LABEL_CHARS
        || trimmed.chars().any(char::is_control)
    {
        return Err((
            "invalid_params",
            format!("{field} must be 1 to {MAX_LABEL_CHARS} printable characters"),
        ));
    }
    Ok(trimmed.to_string())
}

fn decode_key(field: &str, text: &str) -> Result<[u8; 32], OwnerError> {
    store::b64url_decode(text)
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| {
            (
                "invalid_params",
                format!("{field} must be 32 bytes as unpadded base64url"),
            )
        })
}

fn normalize_agents(raw: &[McpAgentTarget]) -> Result<Vec<McpAgentTarget>, OwnerError> {
    if raw.len() > MAX_AGENTS_PER_GRANT {
        return Err((
            "invalid_params",
            format!("agents may list at most {MAX_AGENTS_PER_GRANT} targets"),
        ));
    }
    let mut out: Vec<McpAgentTarget> = Vec::with_capacity(raw.len());
    for entry in raw {
        let terminal_id = entry.terminal_id.trim();
        if terminal_id.is_empty()
            || terminal_id.contains('/')
            || terminal_id.chars().any(char::is_control)
        {
            return Err((
                "invalid_params",
                "each agent terminal_id must be a non-empty local terminal id".into(),
            ));
        }
        let agent_session = match entry.agent_session.as_deref() {
            None => None,
            Some(raw_session) => {
                let trimmed = raw_session.trim();
                if trimmed.is_empty() {
                    None
                } else if trimmed.chars().any(char::is_control) {
                    return Err((
                        "invalid_params",
                        "agent_session must not contain control characters".into(),
                    ));
                } else {
                    Some(trimmed.to_string())
                }
            }
        };
        let normalized = McpAgentTarget {
            terminal_id: terminal_id.to_string(),
            agent_session,
        };
        if let Some(existing) = out
            .iter_mut()
            .find(|item| item.terminal_id == normalized.terminal_id)
        {
            *existing = normalized;
        } else {
            out.push(normalized);
        }
    }
    Ok(out)
}

fn prune(grants: &mut Vec<McpGrantRecord>, now: u64) -> bool {
    let before = grants.len();
    grants.retain(|grant| grant.retained(now));
    let excess = grants.len().saturating_sub(MAX_STORED_GRANTS);
    if excess > 0 {
        let mut ended: Vec<(u64, usize)> = grants
            .iter()
            .enumerate()
            .filter_map(|(index, grant)| grant.ended_ms(now).map(|at| (at, index)))
            .collect();
        ended.sort_unstable();
        let dropped: std::collections::HashSet<usize> = ended
            .into_iter()
            .take(excess)
            .map(|(_, index)| index)
            .collect();
        let mut index = 0;
        grants.retain(|_| {
            let keep = !dropped.contains(&index);
            index += 1;
            keep
        });
    }
    grants.len() != before
}

fn audit_mcp(
    dir: &Path,
    [grant_id, label, fingerprint]: [&str; 3],
    event: GuestAuditEvent,
    method: Option<&str>,
    text: Option<String>,
    pane: &str,
    agent_name: Option<&str>,
    now: u64,
) {
    let entry = GuestAuditEntry {
        ts_ms: now,
        guest_id: grant_id.to_owned(),
        name: label.to_owned(),
        fingerprint: fingerprint.to_owned(),
        event,
        pane: pane.to_owned(),
        folder_id: None,
        agent_name: agent_name.map(str::to_owned),
        method: method.map(str::to_owned),
        text,
        file: None,
    };
    if let Err(err) = audit::append(dir, &entry) {
        tracing::warn!(err = %err, "mcp grant audit log write failed");
    }
}

/// Result of `mcp.grant.create`.
pub(crate) struct McpCreated {
    pub grant_id: String,
    pub fingerprint: String,
    pub host_id: String,
    pub node_pub: String,
    pub relay_url: String,
    pub agents: Vec<McpAgentTarget>,
}

/// Result of `mcp.grant.list`.
pub(crate) struct McpList {
    pub grants: Vec<McpGrantInfo>,
    pub relay_url: String,
    pub link: GuestLinkInfo,
}

/// `mcp.grant.create`: persist a new MCP grant in `mcp_grants.json`.
pub(crate) fn create_in(
    dir: &Path,
    params: &McpGrantCreateParams,
    relay_url: String,
    now: u64,
) -> Result<McpCreated, OwnerError> {
    let label = check_label("label", &params.label)?;
    let machine_label = check_label("machine_label", &params.machine_label)?;
    let pub_bytes = decode_key("device_pub", &params.device_pub)?;
    let device_pub = store::b64url(&pub_bytes);
    let fingerprint = store::fingerprint(&pub_bytes);
    let agents = normalize_agents(&params.agents)?;
    let expires_ms = match params.ttl_secs {
        None => None,
        Some(ttl) if ttl >= MIN_TTL_SECS => Some(now.saturating_add(ttl.saturating_mul(1000))),
        Some(_) => {
            return Err((
                "invalid_params",
                format!("ttl_secs must be at least {MIN_TTL_SECS}"),
            ));
        }
    };

    let (host, node_secret) = store::load_host(dir).map_err(io_error)?;
    let node_pub = store::b64url(&store::x25519_public(&node_secret));
    let grant_id = store::b64url(&store::random_bytes::<16>().map_err(io_error)?);

    let record = McpGrantRecord {
        grant_id: grant_id.clone(),
        label: label.clone(),
        device_pub: device_pub.clone(),
        fingerprint: fingerprint.clone(),
        machine_label,
        agents: agents.clone(),
        created_ms: now,
        updated_ms: None,
        expires_ms,
        last_seen_ms: None,
        revoked: false,
        revoked_ms: None,
        last_connected_ms: None,
    };

    let replaced = store::update_side::<McpGrantStore, Result<Vec<String>, OwnerError>>(
        dir,
        MCP_GRANTS_FILE,
        |store| {
            let _ = prune(&mut store.grants, now);
            let mut replaced = Vec::new();
            for existing in &mut store.grants {
                if existing.device_pub == device_pub && existing.live(now) {
                    existing.revoked = true;
                    existing.revoked_ms = Some(now);
                    replaced.push(existing.grant_id.clone());
                }
            }
            let live_count = store.grants.iter().filter(|g| g.live(now)).count();
            if live_count >= MAX_LIVE_GRANTS {
                return (
                    Err((
                        "mcp_grant_limit",
                        format!(
                            "this machine already allows {MAX_LIVE_GRANTS} MCP grants; revoke one first"
                        ),
                    )),
                    false,
                );
            }
            store.grants.push(record);
            (Ok(replaced), true)
        },
    )
    .map_err(io_error)??;

    for old_id in &replaced {
        super::revoke_live(&live_key(old_id));
    }
    notify_changes();

    Ok(McpCreated {
        grant_id,
        fingerprint,
        host_id: host.host_id,
        node_pub,
        relay_url,
        agents,
    })
}

/// `mcp.grant.update`: update label and/or agent allowlist in place.
pub(crate) fn update_in(
    dir: &Path,
    params: &McpGrantUpdateParams,
    now: u64,
) -> Result<McpGrantInfo, OwnerError> {
    let grant_id = params.grant_id.trim();
    if grant_id.is_empty() {
        return Err(("invalid_params", "grant_id must not be empty".into()));
    }
    let new_label = params
        .label
        .as_deref()
        .map(|value| check_label("label", value))
        .transpose()?;
    let new_agents = params.agents.as_deref().map(normalize_agents).transpose()?;

    store::update_side::<McpGrantStore, Result<McpGrantInfo, OwnerError>>(
        dir,
        MCP_GRANTS_FILE,
        |store| {
            let mut changed = prune(&mut store.grants, now);
            let Some(grant) = store.grants.iter_mut().find(|g| g.grant_id == grant_id) else {
                return (
                    Err(("mcp_grant_not_found", format!("no MCP grant {grant_id:?}"))),
                    changed,
                );
            };
            if !grant.live(now) {
                return (
                    Err(("guest_revoked", "MCP grant is revoked or expired".into())),
                    changed,
                );
            }
            if let Some(label) = new_label {
                grant.label = label;
                changed = true;
            }
            if let Some(agents) = new_agents {
                grant.agents = agents;
                changed = true;
            }
            if changed {
                grant.updated_ms = Some(now);
            }
            (Ok(grant.info()), changed)
        },
    )
    .map_err(io_error)?
}

/// `mcp.grant.list`: list stored MCP grants and relay link state.
pub(crate) fn list_in(dir: &Path, relay_url: String, now: u64) -> Result<McpList, OwnerError> {
    let grants =
        store::update_side::<McpGrantStore, Vec<McpGrantInfo>>(dir, MCP_GRANTS_FILE, |store| {
            let changed = prune(&mut store.grants, now);
            let list = store.grants.iter().map(McpGrantRecord::info).collect();
            (list, changed)
        })
        .map_err(io_error)?;
    Ok(McpList {
        grants,
        relay_url,
        link: super::link_info(),
    })
}

/// `mcp.grant.revoke`: revoke one MCP grant and immediately close its live
/// sessions.
pub(crate) fn revoke_in(
    dir: &Path,
    grant_id: &str,
    now: u64,
) -> Result<(String, usize), OwnerError> {
    let grant_id = grant_id.trim();
    if grant_id.is_empty() {
        return Err(("invalid_params", "grant_id must not be empty".into()));
    }
    let outcome = store::update_side::<
        McpGrantStore,
        Result<(String, String, String, bool), OwnerError>,
    >(dir, MCP_GRANTS_FILE, |store| {
        let mut changed = prune(&mut store.grants, now);
        let Some(grant) = store.grants.iter_mut().find(|g| g.grant_id == grant_id) else {
            return (
                Err(("mcp_grant_not_found", format!("no MCP grant {grant_id:?}"))),
                changed,
            );
        };
        let newly_revoked = !grant.revoked;
        if newly_revoked {
            grant.revoked = true;
            grant.revoked_ms = Some(now);
            changed = true;
        }
        (
            Ok((
                grant.grant_id.clone(),
                grant.label.clone(),
                grant.fingerprint.clone(),
                newly_revoked,
            )),
            changed,
        )
    })
    .map_err(io_error)??;

    let (id, label, fingerprint, newly_revoked) = outcome;
    let closed_streams = super::revoke_live(&live_key(&id));
    if newly_revoked {
        audit_mcp(
            dir,
            [&id, &label, &fingerprint],
            GuestAuditEvent::Revoked,
            None,
            None,
            "",
            None,
            now,
        );
        notify_changes();
    }
    Ok((id, closed_streams))
}

/// Whether `mcp_grants.json` has any live grant or recently-ended grant
/// within [`store::REVOKED_LINK_GRACE_MS`]. Fails closed (`false`) on I/O or
/// parse errors so a corrupt `mcp_grants.json` never disables other grants.
pub(crate) fn wants_link_in(dir: &Path, now: u64) -> bool {
    store::load_side::<McpGrantStore>(dir, MCP_GRANTS_FILE)
        .is_ok_and(|store| store.grants.iter().any(|grant| grant.wants_link(now)))
}

pub(crate) fn mcp_label(label: &str) -> String {
    format!("{label}{}", crate::api::schema::MCP_PROMPT_MARKER)
}

/// Fresh snapshot of a live MCP grant, loaded per request in `guest_gate.rs`.
#[derive(Debug, Clone)]
pub(crate) struct McpGrantSnapshot {
    pub label: String,
    pub agents: Vec<McpAgentTarget>,
}

impl McpGrantSnapshot {
    /// Prompt prefix: `<label> (via MCP): `.
    pub(crate) fn label_prefix(&self) -> String {
        mcp_label(&self.label)
    }

    /// Whether `agent` is currently allowed by this grant's `agents` allowlist.
    pub(crate) fn allows_agent(&self, agent: &AgentInfo) -> bool {
        if agent.archived.is_some() || agent.agent.is_none() {
            return false;
        }
        self.agents.iter().any(|allowed| {
            if allowed.terminal_id != agent.terminal_id {
                return false;
            }
            match allowed.agent_session.as_deref() {
                None => true,
                Some(expected) => {
                    agent.agent_session.as_ref().map(|s| s.value.as_str()) == Some(expected)
                }
            }
        })
    }
}

/// An admitted MCP client, for one relay connection. The grant is re-read on
/// every request ([`McpPrincipal::current`]) so `mcp.grant.update` removes
/// agents live and `mcp.grant.revoke` ends the session immediately.
pub struct McpPrincipal {
    pub(crate) grant_id: String,
    pub(crate) fingerprint: String,
    pub(crate) dir: PathBuf,
    live: super::LiveSession,
}

impl McpPrincipal {
    /// Re-read this grant from `mcp_grants.json`. Returns `None` once revoked,
    /// expired, removed, or mismatched.
    pub(crate) fn current(&self, now: u64) -> Option<McpGrantSnapshot> {
        if self.live.revoked() {
            return None;
        }
        let store = store::load_side::<McpGrantStore>(&self.dir, MCP_GRANTS_FILE).ok()?;
        let grant = store.grants.iter().find(|grant| {
            grant.grant_id == self.grant_id
                && grant.fingerprint == self.fingerprint
                && grant.live(now)
        })?;
        Some(McpGrantSnapshot {
            label: grant.label.clone(),
            agents: grant.agents.clone(),
        })
    }

    pub(crate) fn live(&self) -> &super::LiveSession {
        &self.live
    }

    /// Record one audit line for this MCP grant.
    pub(crate) fn audit(
        &self,
        label: &str,
        event: GuestAuditEvent,
        method: Option<&str>,
        text: Option<String>,
        pane: &str,
        agent_name: Option<&str>,
    ) {
        audit_mcp(
            &self.dir,
            [&self.grant_id, label, &self.fingerprint],
            event,
            method,
            text,
            pane,
            agent_name,
            store::now_ms(),
        );
    }
}

/// Check `mcp_grants.json` directly for whether `grant_id` is revoked or
/// expired (used by `GuestPromptContext` revocation checks).
pub(crate) fn is_revoked_in_store(dir: &Path, grant_id: &str, fingerprint: &str, now: u64) -> bool {
    let Ok(store) = store::load_side::<McpGrantStore>(dir, MCP_GRANTS_FILE) else {
        return true;
    };
    !store.grants.iter().any(|grant| {
        grant.grant_id == grant_id && grant.fingerprint == fingerprint && grant.live(now)
    })
}

/// Check `mcp_grants.json` directly for whether `grant_id` is still live AND
/// still includes `terminal_id`.
pub(crate) fn allows_terminal_in_store(
    dir: &Path,
    grant_id: &str,
    fingerprint: &str,
    terminal_id: &str,
    now: u64,
) -> bool {
    let Ok(store) = store::load_side::<McpGrantStore>(dir, MCP_GRANTS_FILE) else {
        return false;
    };
    store.grants.iter().any(|grant| {
        grant.grant_id == grant_id
            && grant.fingerprint == fingerprint
            && grant.live(now)
            && grant
                .agents
                .iter()
                .any(|target| target.terminal_id == terminal_id)
    })
}

/// An admitted `"mode": "mcp"` relay hello.
pub(crate) struct McpAdmission {
    pub principal: McpPrincipal,
    pub reply: serde_json::Value,
}

/// Admit a `"mode": "mcp"` hello strictly against `mcp_grants.json`.
pub(crate) fn admit_in(
    dir: &Path,
    device_pub: [u8; 32],
    now: u64,
) -> Result<McpAdmission, &'static str> {
    let device_pub_b64 = store::b64url(&device_pub);
    let fingerprint = store::fingerprint(&device_pub);

    let outcome = store::update_side::<
        McpGrantStore,
        Result<(String, String, String, super::LiveSession, bool), &'static str>,
    >(dir, MCP_GRANTS_FILE, |store| {
        if let Some(grant) = store
            .grants
            .iter_mut()
            .find(|g| g.device_pub == device_pub_b64 && g.live(now))
        {
            let Some(live) = super::register_live_capped(&live_key(&grant.grant_id), SESSION_CAP)
            else {
                return (Err(refusals::BUSY), false);
            };
            grant.last_seen_ms = Some(now);
            let should_audit = grant
                .last_connected_ms
                .is_none_or(|at| now.saturating_sub(at) >= CONNECTED_AUDIT_WINDOW_MS);
            if should_audit {
                grant.last_connected_ms = Some(now);
            }
            return (
                Ok((
                    grant.grant_id.clone(),
                    grant.label.clone(),
                    grant.machine_label.clone(),
                    live,
                    should_audit,
                )),
                true,
            );
        }
        let saw_revoked = store
            .grants
            .iter()
            .any(|g| g.device_pub == device_pub_b64 && g.revoked);
        if saw_revoked {
            return (Err(refusals::REVOKED), false);
        }
        let saw_expired = store
            .grants
            .iter()
            .any(|g| g.device_pub == device_pub_b64 && !g.revoked);
        if saw_expired {
            return (Err(refusals::EXPIRED), false);
        }
        (Err(refusals::NOT_FOUND), false)
    })
    .map_err(|_| refusals::NOT_FOUND)?;

    let (grant_id, label, machine_label, live, should_audit) = outcome?;
    if should_audit {
        audit_mcp(
            dir,
            [&grant_id, &label, &fingerprint],
            GuestAuditEvent::Connected,
            None,
            None,
            "",
            None,
            now,
        );
    }

    let reply = serde_json::json!({
        "mode": "mcp",
        "grant_id": grant_id,
        "label": label,
        "machine_label": machine_label,
        "features": {
            "multi_request": true,
        },
    });
    Ok(McpAdmission {
        principal: McpPrincipal {
            grant_id,
            fingerprint,
            dir: dir.to_path_buf(),
            live,
        },
        reply,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::guest::link::host::Admission as LinkAdmission;
    use crate::guest::{admit_principal_in, Principal};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "herdr-mcp-test-{tag}-{}-{}",
                std::process::id(),
                store::now_ms()
            );
            let dir = std::env::temp_dir().join(unique);
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn key(byte: u8) -> ([u8; 32], String) {
        let bytes = [byte; 32];
        (bytes, store::b64url(&bytes))
    }

    fn create_params(label: &str, device_pub: String, terminals: &[&str]) -> McpGrantCreateParams {
        McpGrantCreateParams {
            label: label.to_string(),
            device_pub,
            agents: terminals
                .iter()
                .map(|id| McpAgentTarget {
                    terminal_id: (*id).to_string(),
                    agent_session: None,
                })
                .collect(),
            machine_label: "Studio".to_string(),
            ttl_secs: None,
            machine: None,
        }
    }

    #[test]
    fn mcp_grant_store_crud_atomic_permissions_and_link_wanted() {
        let dir = TestDir::new("crud");
        let now = 1_700_000_000_000;
        let (_pub_bytes, pub_b64) = key(0x11);

        assert!(!store::link_wanted_in(&dir.0, now));

        let created = create_in(
            &dir.0,
            &create_params("Claude", pub_b64.clone(), &["term-a", "term-b"]),
            "https://relay.example".to_string(),
            now,
        )
        .expect("create mcp grant");
        assert_eq!(created.agents.len(), 2);
        assert!(!created.host_id.is_empty());
        assert!(!created.node_pub.is_empty());

        // Stored in mcp_grants.json with 0600 permissions; guests.json untouched.
        let mcp_path = dir.0.join(MCP_GRANTS_FILE);
        assert!(mcp_path.exists());
        assert!(!dir.0.join("guests.json").exists());
        assert!(!dir.0.join("folder_guests.json").exists());
        let mode = std::fs::metadata(&mcp_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(store::link_wanted_in(&dir.0, now));

        // Update label and agents in place.
        let updated = update_in(
            &dir.0,
            &McpGrantUpdateParams {
                grant_id: created.grant_id.clone(),
                label: Some("Claude Desktop".to_string()),
                agents: Some(vec![McpAgentTarget {
                    terminal_id: "term-a".to_string(),
                    agent_session: Some("sess-1".to_string()),
                }]),
                machine: None,
            },
            now + 5_000,
        )
        .expect("update mcp grant");
        assert_eq!(updated.label, "Claude Desktop");
        assert_eq!(updated.agents.len(), 1);
        assert_eq!(updated.agents[0].terminal_id, "term-a");
        assert_eq!(updated.agents[0].agent_session.as_deref(), Some("sess-1"));
        assert_eq!(updated.updated_ms, Some(now + 5_000));

        // List returns the updated grant.
        let listed = list_in(&dir.0, "https://relay.example".to_string(), now + 6_000)
            .expect("list mcp grants");
        assert_eq!(listed.grants.len(), 1);
        assert_eq!(listed.grants[0], updated);

        // Revoke marks revoked and keeps link wanted only within grace window.
        let (revoked_id, closed) =
            revoke_in(&dir.0, &created.grant_id, now + 10_000).expect("revoke");
        assert_eq!(revoked_id, created.grant_id);
        assert_eq!(closed, 0);
        assert!(store::link_wanted_in(&dir.0, now + 10_000 + 1_000));
        assert!(!store::link_wanted_in(
            &dir.0,
            now + 10_000 + store::REVOKED_LINK_GRACE_MS + 1
        ));

        // Unknown grant_id returns mcp_grant_not_found.
        let err = revoke_in(&dir.0, "missing-id", now + 11_000).unwrap_err();
        assert_eq!(err.0, "mcp_grant_not_found");
    }

    #[test]
    fn mcp_mode_admission_is_isolated_from_guests_and_enforces_revoke_and_expiry() {
        let dir = TestDir::new("admit");
        let now = store::now_ms();
        let (pub_bytes, pub_b64) = key(0x22);

        let mut params = create_params("omp", pub_b64, &["term-1"]);
        params.ttl_secs = Some(300);
        let created = create_in(&dir.0, &params, "https://relay.example".to_string(), now)
            .expect("create mcp grant");

        // Plain guest hello MUST NOT match mcp_grants.json.
        let plain = admit_principal_in(
            dir.0.clone(),
            &crate::guest::account::Env::PRODUCTION,
            pub_bytes,
            &serde_json::json!({}),
        );
        assert!(matches!(plain, LinkAdmission::Refused(_)));

        // `"mode": "mcp"` admits as Principal::Mcp.
        let admitted = admit_principal_in(
            dir.0.clone(),
            &crate::guest::account::Env::PRODUCTION,
            pub_bytes,
            &serde_json::json!({ "mode": "mcp" }),
        );
        let principal = match admitted {
            LinkAdmission::Admitted {
                principal: Principal::Mcp(mcp),
                reply,
                account,
            } => {
                assert!(account.is_none());
                assert_eq!(reply["mode"], "mcp");
                assert_eq!(reply["grant_id"], created.grant_id);
                assert_eq!(reply["label"], "omp");
                mcp
            }
            _ => panic!("expected Principal::Mcp admission"),
        };
        assert!(principal.current(now + 1000).is_some());

        // Expired grant refuses admission with mcp_expired.
        let expired = admit_in(&dir.0, pub_bytes, now + 300_000 + 1);
        assert!(matches!(expired, Err(refusals::EXPIRED)));

        // Revoking trips the live session and refuses subsequent handshakes with guest_revoked.
        let (_id, closed) = revoke_in(&dir.0, &created.grant_id, now + 2000).expect("revoke");
        assert_eq!(closed, 1);
        assert!(principal.live().revoked());
        assert!(principal.current(now + 2001).is_none());

        let after_revoke = admit_principal_in(
            dir.0.clone(),
            &crate::guest::account::Env::PRODUCTION,
            pub_bytes,
            &serde_json::json!({ "mode": "mcp" }),
        );
        assert!(matches!(
            after_revoke,
            LinkAdmission::Refused("guest_revoked")
        ));
    }

    #[test]
    fn mcp_create_replaces_existing_live_grant_for_same_key() {
        let dir = TestDir::new("replace");
        let now = store::now_ms();
        let (pub_bytes, pub_b64) = key(0x33);

        let first = create_in(
            &dir.0,
            &create_params("Claude-1", pub_b64.clone(), &["term-1"]),
            "https://relay.example".to_string(),
            now,
        )
        .unwrap();
        let admitted = admit_in(&dir.0, pub_bytes, now + 10).unwrap();
        assert_eq!(admitted.principal.grant_id, first.grant_id);

        let second = create_in(
            &dir.0,
            &create_params("Claude-2", pub_b64, &["term-2"]),
            "https://relay.example".to_string(),
            now + 20,
        )
        .unwrap();
        assert_ne!(first.grant_id, second.grant_id);
        assert!(admitted.principal.live().revoked());
        assert!(admitted.principal.current(now + 21).is_none());
    }
}
