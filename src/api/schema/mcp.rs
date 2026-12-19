//! Scoped MCP grants (`mcp.grant.*`): owner-only RPCs for granting AI apps
//! (Claude, ChatGPT, omp, Claude Code, Codex) READ + SEND access to an
//! explicit allowlist of local agents on this machine.
//!
//! Never reachable by guests, MCP principals, owner browsers, federation
//! peers, or fenced callers. A `machine` alias routes the call to that saved
//! SSH machine, like `guest.*`.

use serde::{Deserialize, Serialize};

/// One agent allowed by an MCP grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct McpAgentTarget {
    /// Stable terminal id of the granted agent pane.
    pub terminal_id: String,
    /// Optional harness session id to pin the grant to a specific session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_session: Option<String>,
}

/// `mcp.grant.create`: create a named MCP grant bound to an X25519 `device_pub`
/// and an explicit allowlist of agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct McpGrantCreateParams {
    /// Human-readable app/connection label (e.g. `"Claude"`, `"omp"`), 1 to 64
    /// printable characters. Prompts arrive labeled `<label> (via MCP): `.
    pub label: String,
    /// The client's X25519 Noise public key, unpadded base64url of 32 bytes.
    pub device_pub: String,
    /// Explicit allowlist of agents this connection may list, read, and send to.
    pub agents: Vec<McpAgentTarget>,
    /// Display label for this machine, 1 to 64 printable characters.
    pub machine_label: String,
    /// Optional grant lifetime in seconds (minimum 60). Absent means no expiry
    /// until revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    /// Saved SSH machine alias to route this call to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
}

/// `mcp.grant.update`: update an existing MCP grant's label and/or agent
/// allowlist in place. Live sessions immediately reflect removed or added
/// agents without re-handshaking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct McpGrantUpdateParams {
    pub grant_id: String,
    /// New connection label; unchanged when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Replacement agent allowlist; unchanged when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agents: Option<Vec<McpAgentTarget>>,
    /// Saved SSH machine alias to route this call to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
}

/// `mcp.grant.list`: list MCP grants on this machine and its relay link state.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct McpGrantListParams {
    /// Saved SSH machine alias to route this call to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
}

/// `mcp.grant.revoke`: revoke one MCP grant and immediately close its live
/// sessions with `guest_revoked`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct McpGrantRevokeParams {
    pub grant_id: String,
    /// Saved SSH machine alias to route this call to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
}

/// One MCP grant as returned by `mcp.grant.list` and `mcp.grant.update`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct McpGrantInfo {
    pub grant_id: String,
    pub label: String,
    /// The client's X25519 Noise public key, unpadded base64url.
    pub device_pub: String,
    /// `SHA256:` plus the first 8 bytes of SHA-256(device key), as for guests.
    pub fingerprint: String,
    pub machine_label: String,
    pub agents: Vec<McpAgentTarget>,
    pub created_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_ms: Option<u64>,
    pub revoked: bool,
}
