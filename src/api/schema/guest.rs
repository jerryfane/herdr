//! Guest access (owner RPCs and audit log shapes). Secrets and keys never
//! appear here: invites expose only their links, guests only fingerprints.

use serde::{Deserialize, Serialize};

use super::agents::AgentSessionInfo;

fn guest_invite_selector_one_of(schema: &mut schemars::Schema) {
    schema.insert(
        "oneOf".into(),
        serde_json::json!([
            {
                "required": ["target"],
                "properties": {
                    "target": { "type": "string" },
                    "folder_id": { "type": "null" }
                }
            },
            {
                "required": ["folder_id"],
                "properties": {
                    "folder_id": { "type": "string" },
                    "target": { "type": "null" }
                }
            }
        ]),
    );
}

/// `guest.invite.create`: invite one named guest to one live local agent
/// (`target`) or dynamically to one owner folder (`folder_id`). Pass either
/// `target` or `folder_id`, never both or neither. With `machine`, the
/// coordinator routes the call to that saved SSH machine and `target` /
/// `folder_id` names the agent or folder there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(transform = guest_invite_selector_one_of)]
pub struct GuestInviteCreateParams {
    /// Agent pane id or agent name. The agent must be named, running and have a
    /// stable harness session. Mutually exclusive with `folder_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Owner folder id (`AgentGroupFolder::id`) to share dynamically (or folder
    /// display name when `resolve_folder_name` is `true`). Live folder
    /// membership in `agent_groups` decides which agents the guest may use;
    /// adding or removing agents takes effect immediately. Mutually exclusive
    /// with `target`. Served where ping reports `guest_folder_share`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    /// When `true` (valid only with `folder_id`), atomically resolve `folder_id`
    /// on the destination host by exact `folder.id` first, then unique exact
    /// `folder.name`, and bind its live incarnation in one call. Default:
    /// `false` (verbatim `folder.id` match only).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub resolve_folder_name: bool,
    /// Guest name, `^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`. Prompts arrive labeled
    /// `<name> (via HerdrUp): `.
    pub name: String,
    pub owner_name: String,
    pub machine_label: String,
    /// Revision of `machine_label` (see `guest.update`). The guest who
    /// accepts the invite inherits it. Default: 0. Served where ping reports
    /// `guest_relabel_rev`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_label_rev: Option<u64>,
    /// Invite lifetime in seconds (60 to 604800). Default: 86400.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    /// Share the agent's Gram with the guest: every Gram the agent sends from
    /// the moment the guest accepts, with its files and push notifications.
    /// Default: false.
    #[serde(default)]
    pub share_gram: bool,
    /// Allow the guest to browse local loopback sites owned by the granted
    /// agent (`site.*` and `browser` tool requests). Default: false.
    #[serde(default)]
    pub share_sites: bool,
    /// Saved SSH machine alias to route this call to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
}

/// `guest.update`: change shares on this machine, either `share_gram` or
/// `machine_label`, never both. `share_gram` needs `guest_id`.
/// `machine_label` (1 to 64 printable characters, as for
/// `guest.invite.create`) relabels the machine for the guest picked by
/// `guest_id`, the pending invite picked by `invite_id`, or, with neither,
/// every active guest and pending invite. Guests see the new label in their
/// next hello reply; a pending invite's links keep showing the old label
/// until it is accepted. Served where ping reports `guest_relabel`.
///
/// With `machine_label_rev` (where ping reports `guest_relabel_rev`) the
/// label reaches only records whose stored revision is lower, which then
/// store this one; an equal or lower revision leaves the record as it is
/// and still succeeds, the reply showing each record's current label and
/// revision, so a relabel held across a reconnect never reverts a newer
/// one. Without it the label overwrites unconditionally and the stored
/// revisions stay as they are.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GuestUpdateParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_id: Option<String>,
    /// Share the agent's Gram with this guest (see `guest.invite.create`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_gram: Option<bool>,
    /// Allow this guest to access the granted agent's local loopback sites.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_sites: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_label: Option<String>,
    /// Revision of `machine_label`, for example the unix-ms it was chosen.
    /// Needs `machine_label`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_label_rev: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    /// Include dynamic folder shares and folder invites in `GuestRelabeled`
    /// when relabeling host-wide (`machine_label` with neither `guest_id` nor
    /// `invite_id`). The relabel mutation itself always updates both legacy
    /// and folder shares; omitting or passing `false` omits folder rows from
    /// the response so base-version typed owner clients keep decoding without
    /// breaking when folder shares exist.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_folders: bool,
}

/// `guest.list`: guests, invites and relay link state.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GuestListParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    /// Include dynamic folder shares and folder invites in `guests` and
    /// `invites`. Omitted or `false` returns only legacy single-agent shares
    /// (every grant carries `agent_session`) so older typed owner clients keep
    /// decoding `guest.list` without breaking when a folder share exists.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_folders: bool,
}

/// `guest.revoke`: exactly one of `guest_id`, `invite_id` or `person`.
/// Revoking a guest closes its live sessions immediately; `person` revokes
/// every share of one person at once (a `person` from `guest.list`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GuestRevokeParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
}

/// `guest.remove_device`: drop one device from an account-bound share for
/// good, closing its live sessions. The person's other devices keep the
/// share, and no statement brings the removed device back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GuestRemoveDeviceParams {
    pub guest_id: String,
    /// The device's fingerprint, from `guest.list` (`fingerprint` or a
    /// `devices[].fingerprint`).
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
}

/// `guest.audit`: activity log entries, newest first.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GuestAuditParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_id: Option<String>,
    /// Maximum entries (1 to 500). Default: 100.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// Only entries strictly older than this timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
}

/// Internal probe: `terminal_id` wins over `target`. When `folder_id` is set,
/// the app loop checks folder membership and `folder_incarnation` atomically in
/// the same turn as target resolution.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GuestAgentProbeParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_incarnation: Option<String>,
}

/// Internal: fetch `agent_groups` with server-maintained folder incarnations.
/// When `ensure_folder_id` is set, ensures that folder exists and has a
/// persisted incarnation (for `guest.invite.create`).
#[cfg(unix)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GuestAgentGroupsGetParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ensure_folder_id: Option<String>,
    /// When `true` alongside `ensure_folder_id`, match exact `folder.id` first,
    /// else unique exact `folder.name`.
    #[serde(default)]
    pub resolve_folder_name: bool,
}

/// Internal: atomically verify `(folder_id, folder_incarnation)` and return
/// eligible live local agents with their foreground running flags.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GuestFolderAgentsParams {
    pub folder_id: String,
    pub folder_incarnation: String,
}

/// Target check enforced atomically inside the app loop by `GuestFolderScoped`.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub enum GuestFolderTarget {
    /// Specific terminal must exist, host an eligible local non-archived agent
    /// in the folder, and (when `require_running`) pass the live-agent check.
    Terminal {
        terminal_id: String,
        require_running: bool,
    },
    /// Folder must exist with matching incarnation and have at least one
    /// running eligible local member (e.g. `gram.upload_chunk`).
    AnyRunningMember,
    /// Folder must exist with matching incarnation and host a live eligible
    /// local agent matching `occupant` (terminal id, agent kind, and
    /// session/incarnation), allowing ordinary member renames while rejecting
    /// another terminal reusing a former name.
    MemberOccupant { occupant: super::OccupantIdentity },
    /// Folder must exist with matching incarnation for a guest's own post
    /// attachment fetch: if `terminal_id` is live, it must still be an eligible
    /// folder member (allowing rename); if `terminal_id` has exited,
    /// `agent_name` must still be in `folder.members` and not claimed by a
    /// different live terminal.
    PostRecipient {
        terminal_id: Option<String>,
        agent_name: String,
    },
}

/// Internal: execute `method` atomically in the app loop ONLY IF
/// `(folder_id, folder_incarnation)` still matches and `target` is authorized.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GuestFolderScopedParams {
    pub folder_id: String,
    pub folder_incarnation: String,
    pub target: GuestFolderTarget,
    pub method: Box<super::Method>,
}

/// What a guest may use: either one agent (the agent with this name and kind
/// in this terminal; a restarted agent keeps the grant and `agent_session`
/// follows its latest harness session) or an owner folder (`folder_id`, whose
/// live membership in `agent_groups` decides which agents the guest may use).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GuestGrantInfo {
    /// For a single-agent grant: the terminal id. Empty for a folder grant.
    #[serde(default)]
    pub terminal_id: String,
    /// For a single-agent grant: the agent name. Absent (`null`) for a folder grant.
    #[serde(default)]
    pub agent_name: Option<String>,
    /// Agent kind at invite time, for example `claude`. Grants from before
    /// this field use `agent_session.agent`. Absent for a folder grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_kind: Option<String>,
    /// For a single-agent grant: its latest harness session. Absent for a
    /// folder grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_session: Option<AgentSessionInfo>,
    /// For a dynamic folder grant: the owner folder id (`AgentGroupFolder::id`).
    /// Absent for a single-agent grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    /// For a dynamic folder grant: the folder display name (live from
    /// `agent_groups` when available, falling back to the stored name if the
    /// folder was deleted). Absent for a single-agent grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_name: Option<String>,
    /// For a dynamic folder grant in owner responses (`guest.list`, etc.): the
    /// folder's current live member names from `agent_groups` (empty if the
    /// folder is empty or deleted). Never persisted in `guests.json` and absent
    /// for single-agent grants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_members: Option<Vec<String>>,
    /// For a dynamic folder grant in owner responses: `true` when `folder_id`
    /// no longer exists in `agent_groups`. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_deleted: Option<bool>,
}

#[cfg(unix)]
impl GuestGrantInfo {
    /// Whether this grant dynamically tracks an owner folder.
    pub fn is_folder(&self) -> bool {
        self.folder_id.is_some()
    }

    /// The owner folder id when this is a dynamic folder grant.
    pub fn folder_id(&self) -> Option<&str> {
        self.folder_id.as_deref()
    }

    /// Construct a dynamic folder grant.
    pub fn folder(folder_id: String, folder_name: String) -> Self {
        Self {
            terminal_id: String::new(),
            agent_name: None,
            agent_kind: None,
            agent_session: None,
            folder_id: Some(folder_id),
            folder_name: Some(folder_name),
            folder_members: None,
            folder_deleted: None,
        }
    }

    /// Whether two grants cover the exact same scope (same folder id, or same
    /// single-agent terminal id). Used when re-inviting replaces an earlier
    /// share without touching unrelated shares.
    pub(crate) fn same_scope(&self, other: &Self) -> bool {
        match (&self.folder_id, &other.folder_id) {
            (Some(a), Some(b)) => a == b,
            (None, None) => !self.terminal_id.is_empty() && self.terminal_id == other.terminal_id,
            _ => false,
        }
    }

    pub fn kind(&self) -> &str {
        self.agent_kind
            .as_deref()
            .or_else(|| self.agent_session.as_ref().map(|s| s.agent.as_str()))
            .unwrap_or("")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GuestInviteInfo {
    pub invite_id: String,
    pub name: String,
    pub grant: GuestGrantInfo,
    pub owner_name: String,
    pub machine_label: String,
    /// Revision of `machine_label` (`guest.update`); 0 when never given.
    #[serde(default)]
    pub machine_label_rev: u64,
    pub created_ms: u64,
    pub expires_ms: u64,
    /// Guest id that accepted this invite, once used.
    pub used_by: Option<String>,
    /// The guest will see the agent's Gram (see `guest.invite.create`).
    #[serde(default)]
    pub share_gram: bool,
    /// The guest may browse the granted agent's local loopback sites.
    #[serde(default)]
    pub share_sites: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GuestInfo {
    pub guest_id: String,
    pub name: String,
    /// `SHA256:` plus the first 8 bytes of SHA-256(device key), for example
    /// `SHA256:9f3a·e71c·04bd·c21e`.
    pub fingerprint: String,
    pub device: String,
    pub grant: GuestGrantInfo,
    pub created_ms: u64,
    pub last_seen_ms: Option<u64>,
    pub revoked: bool,
    /// The guest sees the agent's Gram: every Gram the agent sent from
    /// `created_ms` on, with its files and push notifications.
    #[serde(default)]
    pub share_gram: bool,
    /// The guest may browse the granted agent's local loopback sites.
    #[serde(default)]
    pub share_sites: bool,
    /// The guest bound this share to their HerdrUp account, so each of their
    /// devices may use it ("on all my devices").
    #[serde(default)]
    pub account_bound: bool,
    /// Who the share belongs to, for grouping and `guest.revoke {person}`:
    /// the account's id on this host when account-bound, else `fingerprint`.
    #[serde(default)]
    pub person: String,
    /// Devices the person added to an account-bound share after the one
    /// that accepted (`fingerprint`, `device`), including removed ones.
    #[serde(default)]
    pub devices: Vec<GuestDeviceInfo>,
    /// This machine's name as the guest sees it (`guest.update`).
    #[serde(default)]
    pub machine_label: String,
    /// Revision of `machine_label` (`guest.update`); 0 when never given.
    #[serde(default)]
    pub machine_label_rev: u64,
}

/// One more device of an account-bound share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GuestDeviceInfo {
    pub fingerprint: String,
    pub device: String,
    pub added_ms: u64,
    pub last_seen_ms: Option<u64>,
    /// The owner removed it (`guest.remove_device`); it is refused for good.
    pub removed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GuestLinkState {
    Off,
    Connecting,
    Up,
    Retrying,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GuestLinkInfo {
    pub state: GuestLinkState,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GuestAuditEvent {
    Accepted,
    Connected,
    Prompt,
    Upload,
    Denied,
    Paused,
    Revoked,
    /// The granted agent came back under a new harness session.
    Resumed,
    /// The guest opened a shared Gram's file.
    GramFile,
    /// The person added a device to an account-bound share (`text` is its
    /// name, `fingerprint` the device's).
    DeviceAdded,
    /// The owner removed a device from an account-bound share.
    DeviceRemoved,
    /// The owner allowed a browser (`owner_access.add`). Owner events carry
    /// the grant id in `guest_id`, the browser's name in `name`, its
    /// fingerprint, and an empty `pane`; `text` is the approving device.
    OwnerAdded,
    /// The owner renewed a browser's grant (`text` is its scope).
    OwnerRenewed,
    /// The owner removed a browser, or a newer grant for the same key
    /// replaced it (`text` is `replaced`).
    OwnerRemoved,
    /// An owner browser connected (at most one entry per grant per 10
    /// minutes).
    OwnerConnected,
    /// The owner gate refused a browser's request (`method`; at most one
    /// entry per grant and method per minute).
    OwnerDenied,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GuestAuditFile {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

/// One `audit.jsonl` line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GuestAuditEntry {
    pub ts_ms: u64,
    pub guest_id: String,
    pub name: String,
    pub fingerprint: String,
    pub event: GuestAuditEvent,
    /// Terminal id of the granted pane (or the resolved target terminal id for
    /// a folder guest acting on an agent; empty for folder-level lifecycle
    /// events).
    pub pane: String,
    /// Folder id when this entry belongs to a dynamic folder share.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    /// Resolved agent name when a folder guest acted on a specific agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<GuestAuditFile>,
}
