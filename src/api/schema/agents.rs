use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::common::{AgentStatus, ReadFormat, ReadSource};
use crate::cli::agent::bindings;
use crate::cli::projection::{cli_params, Field};

/// Controls whether `agent.list` returns the coordinator's cached remote agents.
///
/// Ordinary callers get the aggregate view. Federation pollers request the
/// local-only view so peers never re-export an already aggregated directory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentListParams {
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub local_only: bool,
}

cli_params! {
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct AgentReadParams => AgentReadProjection {
        pub target: String => Field::new(String::new()).input(bindings::target()),
        pub source: ReadSource => Field::new(ReadSource::Recent).input(bindings::source()),
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lines: Option<u32> => Field::new(None).input(bindings::lines()),
        #[serde(default)]
        pub format: ReadFormat => Field::new(ReadFormat::Text)
            .input(bindings::format()).input(bindings::ansi()),
        #[serde(default = "super::common::default_true")]
        pub strip_ansi: bool => Field::new(true),
    }
}

cli_params! {
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct AgentSendKeysParams => AgentSendKeysProjection {
        pub target: String => Field::new(String::new()).input(bindings::target()),
        pub keys: Vec<String> => Field::new(Vec::new()).input(bindings::keys()),
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub input_source: Option<super::InputSource> => Field::new(None::<super::InputSource>),
    }
}

cli_params! {
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct AgentWaitParams => AgentWaitProjection {
        pub target: String => Field::new(String::new()).input(bindings::target()),
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub until: Vec<AgentStatus> => Field::new(Vec::new()).input(bindings::until()
            .help("State to match; repeat for more than one state")),
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub timeout_ms: Option<u64> => Field::new(None).input(bindings::timeout()
            .help("Fail after this many milliseconds")),
    }
}

cli_params! {
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct AgentPromptWaitOptions => AgentPromptWaitProjection {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub until: Vec<AgentStatus> => Field::new(Vec::new()).input(bindings::until()
            .help("State to match after --wait; repeat for more than one state")),
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub timeout_ms: Option<u64> => Field::new(None).input(bindings::timeout()
            .help("Set a deadline for observable submission and requested state")),
        #[serde(skip)]
        #[schemars(skip)]
        pub(crate) submission_deadline: Option<std::time::Instant> => Field::new(None::<std::time::Instant>),
    }
}

cli_params! {
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct AgentRenameParams => AgentRenameProjection {
        pub target: String => Field::new(String::new()).input(bindings::target()),
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String> => Field::new(None)
            .input(bindings::rename_name()).input(bindings::clear_name()),
        /// Apply only while the agent's current name is this one; `""` expects
        /// no name. Otherwise answers `agent_name_changed` and changes nothing.
        /// Enforced only by servers whose `ping` advertises
        /// `capabilities.rename_preconditions`; older ones ignore it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expected_name: Option<String> => Field::new(None).input(bindings::expect_name()),
        /// Apply only while no live agent runs in the pane, such as one restored
        /// without resuming its agent. Otherwise answers `agent_active`.
        /// Enforced only by servers whose `ping` advertises
        /// `capabilities.rename_preconditions`; older ones ignore it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expect_inactive: Option<bool> => Field::new(None).input(bindings::expect_inactive()),
    }
}

impl AgentRenameParams {
    /// Whether the rename carries a precondition, which only a server
    /// advertising `rename_preconditions` enforces.
    pub fn has_preconditions(&self) -> bool {
        self.expected_name.is_some() || self.expect_inactive == Some(true)
    }
}

/// `agent.archive` — take an agent out of active rotation (issue #173). The pane
/// is released but the session ref is preserved, so `agent.unarchive` can resume
/// (not recreate) it later. Rejected when the agent is mid-turn unless `force`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentArchiveParams {
    pub target: String,
    /// Optional free-text note recorded on the archived record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Who requested the archive; recorded verbatim. Defaults server-side to
    /// `"api"` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// Opaque open-work list, stored and returned verbatim (gitmoot supplies and
    /// renders it; herdr does not interpret it).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parked_work: Vec<serde_json::Value>,
    /// Archive even when the agent is currently working / mid-turn.
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub force: bool,
}

/// `agent.unarchive` — resume a previously archived agent (issue #173). The
/// stored session ref is resumed into a fresh pane, preserving the agent's
/// terminal identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentUnarchiveParams {
    /// The archived agent's name or terminal id.
    pub target: String,
    /// Start a clean agent for the preserved terminal identity instead of
    /// resuming the archived session. The operator escape hatch when the
    /// session is gone or unwanted.
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub fresh: bool,
}

/// `agent.forget` — permanently drop an archived agent's record (issue #291).
/// Only herdr's resume pointer is removed; the harness transcript and session
/// files on disk are left untouched. Live agents are refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentForgetParams {
    /// The archived agent's name or terminal id.
    pub target: String,
}

/// How an agent's profile picture is drawn. Clients that do not know a style
/// fall back to their default picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentAvatarStyle {
    /// One of the mascots bundled in the app, named by `mascot`.
    Mascot,
    /// An uploaded JPEG/PNG, fetched by `sha256` with `agent.avatar.get`.
    Image,
}

/// An agent's chosen profile picture, keyed by its stable terminal id. Absent
/// when the agent has none, so clients show their default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentAvatar {
    pub style: AgentAvatarStyle,
    /// The bundled mascot id for style `mascot` (e.g. `herdy`, `bot`); `null`
    /// otherwise. Any `^[a-z0-9-]{1,32}$` id is accepted so new mascots need no
    /// server change; clients fall back for an id they do not ship.
    #[serde(default)]
    pub mascot: Option<String>,
    /// Lowercase hex SHA-256 of the image bytes for style `image`; `null`
    /// otherwise. Content-addressed, so a client cache never goes stale.
    #[serde(default)]
    pub sha256: Option<String>,
    /// Wall-clock ms of the last change.
    pub updated_unix_ms: u64,
}

/// The picture `agent.avatar.set` applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "style", rename_all = "snake_case")]
pub enum AgentAvatarChoice {
    Mascot {
        mascot: String,
    },
    /// The bytes travel in `image_base64`.
    Image,
}

/// `agent.avatar.set` — choose, replace or clear an agent's profile picture.
/// Owner only. The picture is shared with every client of this server,
/// federation peers, and the agent's guests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentAvatarSetParams {
    /// The agent as for `agent.rename`, its terminal id, or an archived agent's
    /// name or terminal id.
    pub target: String,
    /// `null` clears the picture, back to the client's default.
    pub avatar: Option<AgentAvatarChoice>,
    /// Style `image` only: the JPEG or PNG bytes, at most 64 KiB decoded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_base64: Option<String>,
    /// `image/jpeg` or `image/png`. Optional; the stored type is read from the
    /// bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
}

/// `agent.avatar.get` — the bytes of an agent's current image picture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentAvatarGetParams {
    pub target: String,
    /// The `avatar.sha256` the agent currently carries.
    pub sha256: String,
}

/// One of the owner's agent folders. Members are agent names, so a folder
/// keeps its agents across restarts and follows `agent.rename`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentGroupFolder {
    /// Client-chosen id, unique within the document; 1-64 characters.
    pub id: String,
    /// Display name; 1-64 characters.
    pub name: String,
    /// Client-defined sort position; folders are listed by it.
    pub order: i64,
    /// Agent names, each in at most one folder; 1-64 characters each.
    #[serde(default)]
    pub members: Vec<String>,
}

/// The owner's agent folders and stars (`agent.groups.get`). Owner only;
/// guests never see it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentGroups {
    /// Bumped by every change; 0 before the first `agent.groups.set`.
    pub revision: u64,
    pub folders: Vec<AgentGroupFolder>,
    /// Starred agent names.
    pub stars: Vec<String>,
}

/// `agent.groups.set` — replace the whole folders-and-stars document. Owner
/// only. Answers `groups_conflict`, with the stored document in
/// `error.current`, when `revision` is not the stored revision, and
/// `invalid_groups` when the document breaks a limit: at most 64 folders, 256
/// members in total and 256 stars, no duplicate folder ids, an agent in at
/// most one folder and starred at most once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentGroupsSetParams {
    /// The revision the client last read.
    pub revision: u64,
    /// Every folder; the whole list is replaced.
    pub folders: Vec<AgentGroupFolder>,
    /// Every starred agent name; the whole list is replaced.
    pub stars: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentViewSetParams {
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<AgentViewFilter>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sort: Vec<AgentViewSort>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema, Default)]
pub struct AgentViewClearParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AgentViewFilter {
    All {
        filters: Vec<AgentViewFilter>,
    },
    Any {
        filters: Vec<AgentViewFilter>,
    },
    Not {
        filter: Box<AgentViewFilter>,
    },
    Eq {
        field: AgentViewField,
        value: AgentViewValue,
    },
    In {
        field: AgentViewField,
        values: Vec<AgentViewValue>,
    },
    Exists {
        field: AgentViewField,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum AgentViewField {
    Builtin(AgentViewBuiltinField),
    Token { token: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentViewBuiltinField {
    Status,
    InputPending,
    InputPromptKind,
    WorkspaceId,
    TabId,
    PaneId,
    Agent,
    Seen,
    StateChangeSeq,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum AgentViewValue {
    String(String),
    Bool(bool),
    Number(u64),
    Context { context: AgentViewContext },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentViewContext {
    CurrentWorkspaceId,
    CurrentTabId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentViewSort {
    pub field: AgentViewSortField,
    #[serde(default)]
    pub order: AgentViewSortOrder,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum AgentViewSortField {
    Builtin(AgentViewBuiltinSortField),
    Token { token: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentViewBuiltinSortField {
    WorkspaceOrder,
    TabOrder,
    PaneOrder,
    Attention,
    Status,
    Agent,
    Seen,
    StateChangeSeq,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum AgentViewSortOrder {
    #[default]
    Asc,
    Desc,
}

cli_params! {
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct AgentStartParams => AgentStartProjection {
        pub name: String => Field::new(String::new()).input(bindings::text_position("name", "NAME", 0)),
        pub kind: String => Field::new(String::new()).input(bindings::kind()),
        pub pane_id: String => Field::new(String::new()).input(bindings::pane()),
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub args: Vec<String> => Field::new(Vec::new()).input(bindings::agent_args()),
        /// Startup timeout in milliseconds. Values must be greater than 3000 and at most 300000.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub timeout_ms: Option<u64> => Field::new(None).input(bindings::timeout()
            .help("Wait for interactive readiness (default: 30000; max: 300000)")),
        /// Optional credential/config-home account id (from the `[[accounts]]` config
        /// registry) to launch this agent under. Points the harness at that account's
        /// config-home directory. Must match the agent's kind.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub account: Option<String> => Field::new(None).input(bindings::account()
            .help("Launch under this configured account")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentRestartParams {
    pub target: String,
    /// Optional credential/config-home account id to resume under. Absent keeps
    /// the agent's remembered account (a plain restart); present swaps to the
    /// named account for this and subsequent restarts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentTransferSessionParams {
    pub target: String,
    pub to: AgentSessionTransferHarness,
    /// Optional target credential/config-home account. Absent selects the
    /// target harness default; it never reuses an account from another kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// The id returned by the prepare call. Required when `confirm` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_id: Option<String>,
    /// Replace the source runtime only after the staged transcript has been
    /// reviewed through `agent.session_transfer` on the returned agent.
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub confirm: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentSessionTransferHarness {
    Claude,
    Codex,
    Omp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentSessionTransferPhase {
    Preparing,
    Ready,
    VerifyingCutover,
    LaunchingTarget,
    AwaitingTarget,
    Completed,
    RollingBack,
    RolledBack,
    Failed,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentSessionTransferOmissions {
    pub tool_records: u64,
    pub reasoning_records: u64,
    pub system_records: u64,
    pub attachment_records: u64,
    pub metadata_records: u64,
    pub unsupported_blocks: u64,
    pub sidechain_records: u64,
    /// Older records dropped because the transcript exceeded the transfer window.
    /// Unlike the other fields this is not a record CLASS — it is history left
    /// behind, and a non-zero value means the transfer is lossy and needs a
    /// person's approval before cutover.
    #[serde(default)]
    pub windowed_records: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentSessionTransferInfo {
    pub id: String,
    pub source: AgentSessionTransferHarness,
    pub target: AgentSessionTransferHarness,
    /// The selected target account id, or `None` for the target harness default.
    /// Surfacing this lets a client safely reopen a prepared confirmation without
    /// guessing which account must be echoed back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_account: Option<String>,
    pub phase: AgentSessionTransferPhase,
    #[serde(default)]
    pub message_count: u64,
    #[serde(default)]
    pub omissions: AgentSessionTransferOmissions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

cli_params! {
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct AgentPromptParams => AgentPromptProjection {
        pub target: String => Field::new(String::new()).input(bindings::target()),
        pub text: String => Field::new(String::new()).input(bindings::text_position("text", "TEXT", 1).verbatim()),
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub wait: Option<AgentPromptWaitOptions> => Field::new(None).input(bindings::wait_presence()),
        /// `app` when a HerdrUp client sends for the owner (owner connection
        /// only); absent for scripts, the CLI and other agents.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub input_source: Option<super::InputSource> => Field::new(None::<super::InputSource>),
        /// Server-only guest attribution attached by `guest_gate`; never on the wire.
        #[serde(skip)]
        #[schemars(skip)]
        pub(crate) guest_prompt: Option<super::GuestPromptContext> => Field::new(None::<super::GuestPromptContext>),
        /// Optional occupant pin enforced atomically at delivery time against
        /// the target pane's live terminal id, agent kind, and harness session
        /// (or incarnation). Rejects mismatches before writing to the PTY.
        /// Prefer `agent.prompt_pinned` across peers so older daemons reject
        /// the unknown method instead of ignoring the field.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expected_occupant: Option<super::OccupantIdentity> => Field::new(None::<super::OccupantIdentity>),
    }
}

/// `agent.prompt_pinned` — deliver a prompt to an agent ONLY while its live
/// occupant still matches `expected_occupant`. Unlike `agent.prompt` with an
/// optional field, older daemons that do not implement occupant pinning
/// explicitly reject this method at the RPC router instead of silently
/// ignoring an unknown field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentPromptPinnedParams {
    pub target: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<AgentPromptWaitOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_source: Option<super::InputSource>,
    /// Mandatory occupant pin verified against the resolved target pane before
    /// writing to the PTY.
    pub expected_occupant: super::OccupantIdentity,
}

impl From<AgentPromptPinnedParams> for AgentPromptParams {
    fn from(params: AgentPromptPinnedParams) -> Self {
        Self {
            target: params.target,
            text: params.text,
            wait: params.wait,
            input_source: params.input_source,
            guest_prompt: None,
            expected_occupant: Some(params.expected_occupant),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentPromptDelivery {
    WrittenToPty,
    Submitted,
}

/// `agent.answer` — pick one option of an omp agent's pending `ask` question
/// by driving its on-screen selector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentAnswerParams {
    /// Agent name or pane id, resolved like `agent.read`.
    pub target: String,
    /// The pending ask's tool call id, from `agent.transcript`'s `pending_ask`.
    pub ask_id: String,
    /// One of the question's option labels, exactly as listed in the ask.
    pub option: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentAnswerStatus {
    /// The session recorded the chosen option as the ask's answer.
    Answered,
    /// Enter went to the highlighted option, but no matching answer reached
    /// the session file in time.
    SentUnconfirmed,
}

/// `agent.answer_form` — answer an omp agent's pending HTML form `ask` by
/// driving its terminal form, then confirm the answers from the tool result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentAnswerFormParams {
    /// Agent name or pane id, resolved like `agent.read`.
    pub target: String,
    /// The pending ask's tool call id, from `agent.transcript`'s `pending_ask`.
    pub ask_id: String,
    /// Answers by field name. A field left out keeps its default (its checked
    /// or selected options, or its prefilled text); `{}` accepts every
    /// recommendation.
    #[serde(default)]
    pub values: std::collections::BTreeMap<String, AskFormValue>,
}

/// `agent.dismiss_ask` — close an omp agent's pending `ask` (plain or HTML
/// form) as cancelled, as Esc in the terminal does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentDismissAskParams {
    /// Agent name or pane id, resolved like `agent.read`.
    pub target: String,
    /// The pending ask's tool call id, from `agent.transcript`'s `pending_ask`.
    /// Refused unless it is still the agent's current pending ask.
    pub ask_id: String,
}

/// One field's answer in `agent.answer_form`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AskFormValue {
    /// Choice fields: the chosen option values (a radio group or single
    /// select takes at most one; none when answering with `other`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<String>>,
    /// Choice fields with `other`: the free text typed into Other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other: Option<String>,
    /// Text fields: the whole answer, replacing any prefilled text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

// `parked_work` holds arbitrary JSON (`serde_json::Value`), which is `PartialEq`
// but not `Eq`, so `AgentInfo` can no longer derive `Eq`. Nothing keys a
// map/set on it, so only the derive is dropped.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentInfo {
    pub terminal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_title_stripped: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_agent: Option<String>,
    pub agent_status: AgentStatus,
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub input_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_prompt_kind: Option<crate::detect::InputPromptKind>,
    #[serde(default)]
    pub composer: super::panes::ComposerInfo,
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub screen_detection_skipped: bool,
    /// Why the agent's last run ended, when its integration reported a cause
    /// that no input to the pane resolves. The next run clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<super::panes::AgentStopReason>,
    /// What the agent's current run waits for at its model provider. Absent as
    /// soon as the run goes on or ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_wait: Option<super::panes::AgentProviderWait>,
    /// When the provider ends `provider_wait`, in Unix milliseconds, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_reset_unix_ms: Option<u64>,
    /// What the agent still needs from a person before it can take a
    /// message. Absent otherwise; `agent_status` is `blocked` while it is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_required: Option<super::panes::AgentSetupRequired>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub state_labels: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    #[schemars(schema_with = "super::common::metadata_token_values_schema")]
    pub tokens: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_session: Option<AgentSessionInfo>,
    /// Runtime-scoped occupant incarnation token (`<boot_id>:<epoch>`) for the
    /// live agent in this pane, distinguishing consecutive same-harness
    /// instances that report no native `agent_session`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_incarnation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_completed_turn: Option<super::panes::LastCompletedTurn>,
    /// The reporter missed three one-minute heartbeats. Status and turn
    /// information are last known, not current. Absent for unmonitored agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_stale: Option<bool>,
    /// Advisory hint only; use `pane.turns` replay as the completeness authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<u64>,
    /// Advisory hint only; use `pane.turns` replay as the completeness authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_epoch: Option<u64>,
    pub workspace_id: String,
    pub tab_id: String,
    pub pane_id: String,
    pub focused: bool,
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub launch_pending: bool,
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub interactive_ready: bool,
    #[serde(default)]
    pub state_change_seq: u64,
    /// Wall-clock ms when the agent entered its CURRENT status (its last transition).
    /// `None` until the first detected transition, and after a restore/respawn (time in
    /// state restarts). The app derives a compact "5m/2h/3d" badge from `now - this` (#173).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_since_unix_ms: Option<u64>,
    /// The current idle transition completed work, independently of who has viewed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub foreground_cwd: Option<String>,
    pub revision: u64,
    /// Federation compatibility field: the home-chosen routing alias for the
    /// remote peer. This is not the peer's persisted machine identity. `None`
    /// for a local agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    /// Immutable saved-machine profile id used as the routing namespace once
    /// this agent comes from the upstream machine catalog. `None` for local
    /// agents and legacy explicit federation peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_profile_id: Option<String>,
    /// Mutable display label for the remote machine. Never used for routing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_label: Option<String>,
    /// Persisted install identity reported by the daemon that owns this agent.
    /// Kept separate from the home-chosen routing namespace and mutable display
    /// label. It is an identity pin, not an authentication secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_machine_id: Option<String>,
    /// Federation: reachability of the remote peer as of the last poll. `None`
    /// for a local agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachability: Option<crate::api::federation_store::Reachability>,
    /// Federation: the peer's last-known agent status, preserved when the peer is
    /// unreachable and `agent_status` is surfaced as `unknown`. `None` for a
    /// local agent or a reachable peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_known_status: Option<AgentStatus>,
    /// Federation, coordinator `agent.list` only: whether `gram.post` may name
    /// this agent in `to`, that is whether this daemon's Gram relay policy
    /// allows the agent's machine. Read from the live policy per response, so it
    /// follows `server.reload_config`. A post also needs the peer `reachable`.
    /// `None` for a local agent, which a post can always name. Servers that set
    /// it advertise `capabilities.gram_reachable`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gram_reachable: Option<bool>,
    /// Present only for archived agents (issue #173). Its presence is the
    /// load-bearing signal that this agent is archived; absent means active, so
    /// older clients that ignore the field see a normal (active) agent list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived: Option<AgentArchivedInfo>,
    /// The agent's place among messages between agents; only in `agent.get` and
    /// `agent.list`, only for agents of this computer, and absent while
    /// `[agent_messages]` is off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox: Option<AgentMailbox>,
    /// Opaque open-work list carried on an archived agent, returned verbatim.
    /// Absent (empty) for active agents.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parked_work: Vec<serde_json::Value>,
    /// The credential/config-home account id this agent runs under, or `None` when it
    /// runs on the harness default. Reported because a pane silently coming back on the
    /// WRONG account is what this fleet experienced as hours of lost history, and the
    /// only evidence was in each child's `/proc/<pid>/environ`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// The config-home directory `account` resolves to in the registry (a PATH, never a
    /// credential). `None` when no account is recorded, or when the recorded one no
    /// longer resolves — `account_unresolved` distinguishes those.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_config_dir: Option<String>,
    /// The recorded account is NOT in the registry, so this agent will refuse to resume
    /// rather than come back on the default account and append to the wrong transcript.
    /// An error state to surface, not a transient: it persists until the account is
    /// re-registered.
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub account_unresolved: bool,
    /// Why this agent's pane could not be brought back after a restore, such as a saved
    /// directory that no longer exists or a shell that failed to start. The same value as
    /// `restore_error` on the pane's `PaneInfo`. While it is set and nothing runs in the
    /// pane, `agent_status` is `unknown`, and prompts and process queries fail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_error: Option<String>,
    /// The idle agent was stopped to free memory; a prompt or `pane.wake`
    /// relaunches it on its session. Same value as `hibernated` on `PaneInfo`.
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub hibernated: bool,
    /// When the agent was hibernated, in Unix milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hibernated_since_unix_ms: Option<u64>,
    /// Present while an agent session is being moved between Claude Code and
    /// Codex, and retained with the final completed/rolled-back outcome until a
    /// later transfer replaces it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_transfer: Option<AgentSessionTransferInfo>,
    /// The agent's chosen profile picture; absent when it has none and the
    /// client shows its default. A descriptor this build cannot read (a newer
    /// peer's style) decodes as absent rather than failing the whole agent.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_avatar"
    )]
    pub avatar: Option<AgentAvatar>,
    /// An omp agent's topic transcripts in its current session, read from the
    /// session file on disk; listed whether or not the agent can be reached
    /// (`agent.list`, `agent.get` on servers advertising `agent_topics`).
    /// External consumer: workspace-janitor protects every `path` here plus
    /// `agent_session.value` from cleanup; tell it before changing either shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic_sessions: Option<Vec<super::topics::AgentTopicSession>>,
    /// An omp agent runs with topics: the owner switched it onto the topics
    /// build (`agent.topics.set_enabled`), or it offers a topics control right
    /// now. Absent for other agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topics_enabled: Option<bool>,
    /// A `when_idle` Topics switch waits for this busy omp agent's next idle
    /// transition (`agent.topics.set_enabled`). Absent when none is pending.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub topics_switch_pending: bool,
    /// Work an idle omp or agy agent left running in the background: its
    /// running subagents, its queued or running gitmoot reviews, and its
    /// queued or running CI checks (`agent.list`, `agent.get` and the session
    /// snapshot on servers advertising `agent_background_work`). Absent for
    /// other agents and while the server does not know yet; all zeros when
    /// nothing runs. Never shown to guests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_work: Option<AgentBackgroundWork>,
}

fn lenient_avatar<'de, D>(deserializer: D) -> Result<Option<AgentAvatar>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(value.and_then(|value| serde_json::from_value(value).ok()))
}

/// Counts of the work still running for one agent ([`AgentInfo::background_work`]).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
pub struct AgentBackgroundWork {
    /// Subagents whose status is `running`.
    pub subagents: u32,
    /// gitmoot reviews whose status is `queued` or `running`.
    pub reviews: u32,
    /// CI checks whose status is `queued` or `running`.
    pub ci_checks: u32,
}

impl AgentBackgroundWork {
    /// Everything still running.
    pub fn total(&self) -> u32 {
        self.subagents
            .saturating_add(self.reviews)
            .saturating_add(self.ci_checks)
    }
}

/// Names an agent to gitmoot, which keeps its messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentMailbox {
    /// Stays the same for the agent's life, also across rename, sleep and
    /// restart.
    pub id: String,
    /// Changes when another program or a new conversation takes the place.
    pub session: String,
    /// Only in `agent.get`: the pane runs omp, which is idle at its normal input
    /// line, so a message reaches it now. `false` whenever that is not certain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<bool>,
}

/// The `archived { at, by, reason }` provenance surfaced on an archived
/// [`AgentInfo`] in `agent.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentArchivedInfo {
    /// RFC3339 timestamp of when the agent was archived.
    pub at: String,
    /// Who archived it.
    pub by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentSessionInfo {
    pub source: String,
    pub agent: String,
    pub kind: crate::agent_resume::AgentSessionRefKind,
    pub value: String,
}
