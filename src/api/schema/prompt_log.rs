//! Prompt log wire types and RPC parameters (`prompt_log.list`,
//! `prompt_log.mark_read`).

use serde::{Deserialize, Serialize};

/// Who authored a logged prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PromptLogAuthor {
    Owner,
    Guest,
}

/// Guest attribution on a `guest`-authored prompt log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PromptLogGuest {
    pub id: String,
    pub name: String,
}

/// How a prompt reached the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PromptLogVia {
    Chat,
    Terminal,
}

/// Lifecycle state of a prompt log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PromptLogState {
    Queued,
    Working,
    Replied,
    Stopped,
    Gone,
}

impl PromptLogState {
    pub fn is_open(self) -> bool {
        matches!(self, Self::Queued | Self::Working)
    }
}

/// One persisted prompt log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PromptLogEntry {
    /// Server-unique id (`pl-<unix_ms hex>-<seq hex>`).
    pub id: String,
    pub created_unix_ms: u64,
    /// Public pane id at creation.
    pub pane_id: String,
    /// Stable terminal identity (survives restore and live handoff).
    pub terminal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_name: Option<String>,
    pub author: PromptLogAuthor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest: Option<PromptLogGuest>,
    pub via: PromptLogVia,
    /// Prompt text (`None` until resolved from transcript for terminal prompts);
    /// truncated to at most 4 KiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default)]
    pub text_truncated: bool,
    pub state: PromptLogState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replied_unix_ms: Option<u64>,
    /// Turn message preview (at most 512 bytes) when the agent reports one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<String>,
    /// Owner marked this finished entry read.
    #[serde(default)]
    pub read: bool,
}

/// One entry in `prompt_log.list`, adding the live non-persisted `needs_you`
/// flag (true when the pane is blocked or has input pending and this is the
/// pane's oldest open entry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PromptLogListEntry {
    #[serde(flatten)]
    pub entry: PromptLogEntry,
    pub needs_you: bool,
}

/// `prompt_log.list`: list recorded prompts newest first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PromptLogListParams {
    /// Include guest-authored prompts. Default: false.
    #[serde(default)]
    pub include_guests: bool,
    /// Maximum entries to return (1 to 500). Default: 200.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Return only entries strictly older than this entry id. It must be an
    /// entry in the same listed set, else the call answers `invalid_params`
    /// (restart from the newest page).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_id: Option<String>,
    /// Saved SSH machine alias to route this call to (coordinator only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
}

/// `prompt_log.mark_read`: mark finished prompt log entries as read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PromptLogMarkReadParams {
    /// Specific entry ids to mark read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ids: Option<Vec<String>>,
    /// Mark all finished entries read.
    #[serde(default)]
    pub all: bool,
    /// Saved SSH machine alias to route this call to (coordinator only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
}

/// Internal server-only guest attribution attached by `guest_gate` before
/// submitting a guest prompt. Never serialized on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GuestPromptContext {
    pub id: String,
    pub name: String,
    /// Original prompt text before the `<name> (via HerdrUp): ` label was prepended.
    pub raw_text: String,
}
