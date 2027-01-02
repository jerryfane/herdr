//! Wire shapes of `agent.transcript`: an omp agent's conversation read from its
//! session file and normalised into chat entries.

use serde::{Deserialize, Serialize};

use crate::cli::agent::bindings;
use crate::cli::projection::{cli_params, Field};

cli_params! {
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct AgentTranscriptParams => AgentTranscriptProjection {
        pub target: String => Field::new(String::new()).input(bindings::target()),
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub before: Option<String> => Field::new(None).input(bindings::transcript_before()),
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub after: Option<String> => Field::new(None).input(bindings::transcript_after()),
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub limit: Option<u32> => Field::new(None).input(bindings::transcript_limit()),
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subagent: Option<String> => Field::new(None).input(bindings::transcript_subagent()),
        /// Page this gitmoot review run's conversation instead of the agent's
        /// (a `run_id` from the page's `reviews`). Owner only. Honoured by
        /// servers that advertise `capabilities.agent_transcript_review`; an
        /// older one ignores it and pages the agent's own conversation, so
        /// never send it to them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub review: Option<String> => Field::new(None).input(bindings::transcript_review()),
        /// Page this topic's own conversation instead of the agent's (an id
        /// from `agent.topics.list` or the agent's `topic_sessions`). With
        /// `subagent`, pages that topic's subagent. Honoured by servers that
        /// advertise `capabilities.agent_transcript_topic`; older ones ignore
        /// it and page the main conversation, so never send it to them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub topic: Option<String> => Field::new(None).input(bindings::transcript_topic()),
        /// Byte budget for a newest or `before` page: the page keeps only its
        /// newest entries whose JSON fits, and at least one record's entries.
        /// Its `before` cursor pages the rest. Honoured by servers that
        /// advertise `capabilities.transcript_max_bytes`; older ones ignore it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub max_bytes: Option<u32> => Field::new(None).input(bindings::transcript_max_bytes()),
        /// With `after`: the `before` cursor of the oldest page the client
        /// holds, or `""` when it holds the session from its start, so origin
        /// changes (`origin_updates`) cover the history it scrolled in too.
        /// Older servers ignore it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub held_from: Option<String> => Field::new(None::<String>),
        /// Show the messages omp hands between the agent's Inbox and its
        /// topics as `relay` entries; without it they stay `user`/`note`
        /// entries, as before. Honoured by servers that advertise
        /// `capabilities.transcript_relay_entries`; older ones ignore it.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub relay_entries: bool => Field::new(false),
        /// Set by the guest gate, never on the wire: the reader keeps the
        /// owner's `mine` origins out of the page and its cursor.
        #[serde(skip)]
        pub guest: bool => Field::new(false),
    }
}

/// `agent.transcript.image` — fetch a thumbnail or bounded chunk of a local
/// raster image explicitly referenced in an assistant `reply` of `target`'s
/// transcript (Markdown `![alt](/path)` or HTML `<img src="/path">`).
///
/// Advertised via `capabilities.transcript_images`. With `thumbnail`, answers
/// `transcript_image_thumbnail`, `thumbnail_unavailable`, or `busy`. Without
/// `thumbnail`, answers `transcript_image_chunk` (at most 512 KiB decoded per
/// response) starting at `offset` (default 0).
///
/// With `capabilities.transcript_web_images`, `path` may also be the `https://`
/// address of an image shown in such a reply, which the agent's host fetches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentTranscriptImageParams {
    pub target: String,
    /// Local image path (or `file://` URI) referenced in an assistant `reply`
    /// of this agent's transcript, or an `https://` address as it stands there
    /// (entities decoded once, not normalized).
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subagent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail: Option<super::gram::GramThumbnailParams>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    /// Set by the guest gate, never on the wire.
    #[serde(skip)]
    pub guest: bool,
}

/// `agent.files` — list files the agent named or sent in this conversation,
/// newest first. Advertised via `capabilities.agent_files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentFilesParams {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// Set by the guest gate, never on the wire: restricts returned items to
    /// existing regular files openable under this canonical project root.
    #[serde(skip)]
    pub guest_root: Option<std::path::PathBuf>,
}

/// Coarse file category for `agent.files` items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentFileKind {
    Image,
    Pdf,
    Sheet,
    Document,
    Slides,
    Audio,
    Video,
    Page,
    Text,
    Archive,
    Other,
}

/// One file the agent named or sent in a conversation (`agent.files`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentFileItem {
    pub id: String,
    pub title: String,
    pub path: String,
    pub kind: AgentFileKind,
    pub mime: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    pub named_unix_ms: u64,
    pub exists: bool,
}

/// Which way a `relay` entry went: into the topic whose page shows it, or
/// from a topic into the Inbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptRelayDirection {
    ToTopic,
    ToInbox,
}

/// Who wrote a `user` entry: the owner at the terminal, or a guest whose prompt
/// arrived with the `<name> (via HerdrUp): ` prefix, or `<name> (via MCP): `
/// from an AI app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptAuthor {
    Owner,
    Guest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptStepStatus {
    Running,
    Ok,
    Error,
}

/// How a background job ended, as omp says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptJobStatus {
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptNoteSource {
    Gitmoot,
    AsyncResult,
    Advisor,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptTurnStatus {
    Done,
    Error,
    Aborted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TranscriptModel {
    pub provider: String,
    pub id: String,
    /// The agent harness running this session (`"omp"`, `"agy"`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    /// The effort the agent runs the model at: minimal, low, medium, high,
    /// xhigh or max. Absent when thinking is off or the level is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_level: Option<String>,
    /// omp picks the level per turn (`/thinking auto`).
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub thinking_auto: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptSubagentStatus {
    Running,
    Completed,
    Failed,
    Aborted,
    Unknown,
}

/// A subagent the agent spawned with omp's `task` tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TranscriptSubagent {
    /// The omp agent id, also its job id.
    pub id: String,
    /// The agent type, e.g. `reviewer`; may be empty.
    pub agent: String,
    /// The spawn's description, else its name.
    pub label: Option<String>,
    /// The assignment, at most 300 characters; owner only.
    pub task: Option<String>,
    pub status: TranscriptSubagentStatus,
    pub started_ms: u64,
    pub finished_ms: Option<u64>,
    pub duration_ms: Option<u64>,
    /// The newest tool intent in the subagent's own session file.
    pub last_intent: Option<String>,
    pub last_ms: Option<u64>,
    /// `agent.transcript` with `subagent` set to `id` pages its conversation.
    pub has_transcript: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TranscriptRecap {
    pub turn_id: String,
    pub text: String,
}

/// Where a gitmoot review run stands, from `gitmoot run show`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptReviewStatus {
    Queued,
    Running,
    Approved,
    ChangesRequested,
    Blocked,
    Failed,
    Cancelled,
    /// gitmoot has not answered yet, is not installed, or reports a state
    /// this server does not know.
    Unknown,
}

/// Where gitmoot runs a review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptReviewLocation {
    /// On this machine (`machine` names it).
    Local,
    /// In a remote sandbox (`sandbox` names its template, when known).
    Remote,
    /// gitmoot has not answered yet.
    Unknown,
}

/// A review the agent requested with `gitmoot review request`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TranscriptReview {
    /// The gitmoot run id; `agent.transcript` with `review` set to it pages
    /// the review's conversation.
    pub run_id: String,
    /// `owner/repo`.
    pub repo: Option<String>,
    pub pull_request: Option<u64>,
    pub head_sha: Option<String>,
    /// The gitmoot reviewer that runs it.
    pub reviewer: Option<String>,
    pub model: Option<String>,
    pub status: TranscriptReviewStatus,
    pub location: TranscriptReviewLocation,
    /// `local` only: this host's name.
    pub machine: Option<String>,
    /// `remote` only: the sandbox template, when gitmoot records one.
    pub sandbox: Option<String>,
    /// When the agent requested the review.
    pub requested_ms: u64,
    /// When the run finished, once it has.
    pub finished_ms: Option<u64>,
    /// The verdict's summary; owner only.
    pub summary: Option<String>,
    /// The verdict's findings count, once finished.
    pub findings: Option<u32>,
    /// gitmoot can export the run's conversation (`review` paging).
    pub has_transcript: bool,
}

/// Whether a CI check card tracks a pull request's commit check-runs or a
/// standalone GitHub Actions workflow run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptCiCheckKind {
    PullRequest,
    WorkflowRun,
}

/// Rolled-up or per-job CI check status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptCiCheckStatus {
    Queued,
    Running,
    Passed,
    Failed,
    Cancelled,
    /// GitHub has not answered yet, polling is unavailable/paused, or the
    /// cached answer went stale.
    Unknown,
}

/// One individual check-run on a PR head commit or one job in a GitHub Actions
/// workflow run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TranscriptCiJob {
    pub name: String,
    pub status: TranscriptCiCheckStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conclusion: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Active or failed step name, or check-run output title, at most 160 chars.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// CI / check summary for a PR or GitHub Actions workflow run referenced in the
/// agent's tool calls (owner only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TranscriptCiCheck {
    /// Canonical key: `"pr:owner/repo#N"` or `"run:owner/repo/ID"`.
    pub id: String,
    pub kind: TranscriptCiCheckKind,
    /// `"owner/repo"`.
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_request: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    /// `"open"`, `"merged"`, `"closed"`, or `"draft"` (pull requests only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub status: TranscriptCiCheckStatus,
    pub passed: u32,
    pub failed: u32,
    pub running: u32,
    pub skipped: u32,
    pub total: u32,
    /// Last transcript mention or check update time (epoch ms).
    pub updated_ms: u64,
    /// Last time GitHub confirmed this snapshot (epoch ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetched_ms: Option<u64>,
    /// True when polling is paused due to the GitHub rate-limit reserve floor.
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub rate_limited: bool,
    /// Individual check-runs or workflow jobs, sorted failed -> running ->
    /// queued -> passed -> skipped, capped at 40 entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jobs: Vec<TranscriptCiJob>,
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptTaskStatus {
    Pending,
    InProgress,
    Completed,
    Blocked,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TranscriptPlanItem {
    pub text: String,
    pub done: bool,
    #[serde(default)]
    pub status: TranscriptTaskStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocker: Option<String>,
}

/// One question of an omp `ask` tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AskQuestion {
    pub question: String,
    pub options: Vec<String>,
    pub multi: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended: Option<u32>,
}

/// An omp (≥ 18.18.3) `ask` HTML form, reduced the way omp's terminal form
/// draws it (upstream `packages/tui/src/html-form/parse.ts`). Hidden inputs
/// are left out: omp submits them itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AskForm {
    /// Plain text of the context blocks before the first section or field;
    /// paragraphs are separated by a blank line.
    #[serde(default)]
    pub intro: Option<String>,
    /// The same context blocks as `intro`, as Markdown: inline bold, italic
    /// and code, lists, GFM pipe tables and fenced code; present exactly
    /// when `intro` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intro_markdown: Option<String>,
    /// The answerable fields in document (and terminal focus) order.
    pub fields: Vec<AskFormField>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AskFormFieldKind {
    /// A radio group, checkbox group or `<select>`.
    Choice,
    /// A text `<input>` or `<textarea>`.
    Text,
}

/// One field of an [`AskForm`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AskFormField {
    /// The control `name`; the key of this field in `agent.answer_form` values.
    pub name: String,
    pub kind: AskFormFieldKind,
    /// The section `<legend>`, else the field's own label, else null.
    #[serde(default)]
    pub title: Option<String>,
    /// Plain text of the context blocks in this field's section before it.
    #[serde(default)]
    pub description: Option<String>,
    /// The same context blocks as `description`, as Markdown (like the form's
    /// `intro_markdown`); present exactly when `description` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description_markdown: Option<String>,
    /// A checkbox group or `<select multiple>`.
    #[serde(default)]
    pub multi: bool,
    /// Drawn from a `<select>` (never has Other).
    #[serde(default)]
    pub select: bool,
    /// omp adds a free-text "Other: type your own" answer to this group.
    #[serde(default)]
    pub other: bool,
    #[serde(default)]
    pub required: bool,
    /// Choice fields only; empty for text fields.
    #[serde(default)]
    pub options: Vec<AskFormOption>,
    /// Text fields only: the `<input type>` (`text`, `number`, `email`, …) or
    /// `textarea`.
    #[serde(default)]
    pub input_type: Option<String>,
    #[serde(default)]
    pub placeholder: Option<String>,
    /// Text fields only: the prefilled text (the default answer).
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub min: Option<serde_json::Number>,
    #[serde(default)]
    pub max: Option<serde_json::Number>,
    #[serde(default)]
    pub minlength: Option<u64>,
    #[serde(default)]
    pub maxlength: Option<u64>,
    #[serde(default)]
    pub pattern: Option<String>,
}

/// One option of a choice field. `checked` marks the agent's recommendation,
/// which is also the default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AskFormOption {
    pub value: String,
    pub label: String,
    #[serde(default)]
    pub checked: bool,
    #[serde(default)]
    pub disabled: bool,
}

/// One answered field, copied from the ask result's `details.answers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AskFormAnswer {
    pub name: String,
    pub question: String,
    /// The chosen label, `Other: <text>`, comma-joined labels, or the text.
    pub answer: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AskFormStatus {
    Answered,
    /// The form timed out (`details.timedOut`); omp submitted the defaults.
    TimedOut,
    /// The ask failed or was cancelled (an error result or empty details).
    Cancelled,
}

/// The newest `ask` still waiting for an answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PendingAsk {
    /// The ask's tool call id.
    pub id: String,
    pub questions: Vec<AskQuestion>,
    /// One single-select question with at least one option, and a caller that
    /// may answer it. Always false for an HTML form ask.
    pub answerable: bool,
    /// An HTML form ask (omp ≥ 18.18.3); `questions` then lists one
    /// compatibility entry per choice field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form: Option<AskForm>,
    /// herdr can drive this form through `agent.answer_form` for this caller.
    #[serde(default)]
    pub form_answerable: bool,
    /// This caller may close the ask as cancelled with `agent.dismiss_ask`
    /// (omp cancels a plain ask and an HTML form alike on Esc). Clients
    /// gate their Dismiss button on it.
    #[serde(default)]
    pub dismissable: bool,
}

/// The tool step the agent is running now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TranscriptWorking {
    pub intent: String,
    pub tool: String,
    pub since_ms: u64,
}

/// Active context compaction state reported for the transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TranscriptCompacting {
    pub since_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub manual: bool,
}

/// The origin an entry an earlier page delivered has now (see
/// `origin_updates` on the `agent.transcript` reply).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TranscriptOriginUpdate {
    /// The delivered entry's id.
    pub id: String,
    /// `mine` or `other` as on a `user` entry; `null` when the entry has no
    /// origin now (unknown, or a mark retention forgot).
    pub origin: Option<crate::terminal::TurnOrigin>,
}

/// A gitmoot message sent by an omp agent's `bash` tool call (owner only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TranscriptSentMessage {
    /// Numeric gitmoot message ID from the receipt (1 to 20 ASCII digits).
    pub id: String,
    /// Recipient role from the receipt.
    pub to: String,
    /// The message ID passed to `gitmoot message reply`; absent for `send` or
    /// when the command could not be paired with certainty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    /// The message text when the command supplied it as a pure literal, at
    /// most 4000 characters; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// True when `text` was cut at 4000 characters.
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub text_truncated: bool,
}

/// What herdr puts between a guest's name and their prompt, from HerdrUp and
/// from an AI app: written by the label builders (`crate::guest`), read back
/// by the transcript.
pub(crate) const GUEST_PROMPT_MARKER: &str = " (via HerdrUp): ";
pub(crate) const MCP_PROMPT_MARKER: &str = " (via MCP): ";

/// How a guest's prompt arrived, when not through HerdrUp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptAuthorVia {
    Mcp,
}

/// One chat entry. Every entry has a stable, unique `id` and a `ts_ms`
/// (milliseconds since the Unix epoch); clients ignore kinds they do not know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TranscriptEntry {
    User {
        id: String,
        ts_ms: u64,
        text: String,
        author: TranscriptAuthor,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        author_name: Option<String>,
        /// `mcp` when a guest's prompt came from an AI app; absent for one sent
        /// through HerdrUp, for the owner's and on older servers.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        author_via: Option<TranscriptAuthorVia>,
        /// `mine` when herdr brokered this prompt for the owner's app
        /// (`agent.prompt` with `"input_source": "app"`; servers advertising
        /// `capabilities.transcript_owner_origin` only). `other` when it
        /// brokered it for someone else (a script, the CLI, gitmoot, another
        /// agent or a guest). Omitted when unknown, and on older servers also
        /// for the owner's turns.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin: Option<crate::terminal::TurnOrigin>,
    },
    /// A message omp handed between an agent's Inbox and one of its topics
    /// (or between two topics), not one the owner typed. `from` is `Inbox`
    /// or the sending topic's title, and `topic_id` the sending topic's id
    /// (absent when the Inbox sent it). `text` is the message alone, without
    /// omp's `<irc>` wrapper, its header line and its reply instructions.
    /// Older servers send these as `user` or `note` entries, one `user`
    /// entry for a turn that carried several.
    Relay {
        id: String,
        ts_ms: u64,
        from: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        topic_id: Option<String>,
        direction: TranscriptRelayDirection,
        text: String,
    },
    /// Assistant text parts joined with a blank line; `final` marks an answer
    /// that ended the model's turn (stop reason `stop`/`length`).
    Reply {
        id: String,
        ts_ms: u64,
        text: String,
        #[serde(rename = "final")]
        is_final: bool,
    },
    Thinking {
        id: String,
        ts_ms: u64,
        text: String,
    },
    Step {
        id: String,
        ts_ms: u64,
        tool: String,
        intent: String,
        status: TranscriptStepStatus,
        /// The command or path, at most 300 characters; owner only.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        /// Gitmoot messages sent by this `bash` step (at most 16); owner only.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        messages_sent: Vec<TranscriptSentMessage>,
    },
    /// Fleet traffic delivered into the session (gitmoot inbox, async job
    /// results, advisors); owner only.
    Note {
        id: String,
        ts_ms: u64,
        source: TranscriptNoteSource,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
        body: String,
        /// Gitmoot message IDs referenced by a gitmoot note (digit strings
        /// only, at most 16). Omitted when empty.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        message_ids: Vec<String>,
        /// How each job of an `async_result` note ended, in the note's order.
        /// Omitted when omp does not say it for every job.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        job_statuses: Vec<TranscriptJobStatus>,
    },
    /// The turn's todo list; one per turn, re-sent with the same id when it changes.
    Plan {
        id: String,
        ts_ms: u64,
        items: Vec<TranscriptPlanItem>,
    },
    /// An `ask` tool call; `id` is the tool call id, `answer` the selection once made.
    /// For an HTML form ask, `form` holds the form, `questions`/`answer` stay as a
    /// compatibility view and `form_answer`/`form_status` arrive with the result.
    /// A plain ask that ended without a selection has `form_status: cancelled`.
    Ask {
        id: String,
        ts_ms: u64,
        questions: Vec<AskQuestion>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        answer: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        form: Option<AskForm>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        form_answer: Option<Vec<AskFormAnswer>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        form_status: Option<AskFormStatus>,
    },
    TurnEnd {
        id: String,
        ts_ms: u64,
        status: TranscriptTurnStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// A compaction: the agent's earlier context was replaced by a summary.
    Summary {
        id: String,
        ts_ms: u64,
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tokens_before: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tokens_after: Option<u64>,
    },
    /// A topic the agent suggests starting from some of its messages (omp
    /// with topics). `id` is the suggestion id `agent.topics.accept_suggestion`
    /// and `agent.topics.dismiss_suggestion` take. Its newest state wins: an
    /// `after` page re-sends the entry under the same id when it changes.
    TopicSuggestion {
        id: String,
        ts_ms: u64,
        title: String,
        reason: String,
        /// The entries of this conversation the topic would start with.
        message_ids: Vec<String>,
        message_count: u64,
        state: super::topics::TopicSuggestionState,
        /// The topic started from it, once `accepted`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        topic_id: Option<String>,
        /// Who accepted or dismissed it: `owner`, or the guest's name as
        /// the owner's share names them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<String>,
    },
}

impl TranscriptEntry {
    pub fn id(&self) -> &str {
        match self {
            Self::User { id, .. }
            | Self::Relay { id, .. }
            | Self::Reply { id, .. }
            | Self::Thinking { id, .. }
            | Self::Step { id, .. }
            | Self::Note { id, .. }
            | Self::Plan { id, .. }
            | Self::Ask { id, .. }
            | Self::TurnEnd { id, .. }
            | Self::Summary { id, .. }
            | Self::TopicSuggestion { id, .. } => id,
        }
    }
}

/// Parameters for `gitmoot.message.show`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GitmootMessageShowParams {
    /// Numeric gitmoot message ID (1 to 20 ASCII digits).
    pub id: String,
    /// The agent whose chat shows the message (a name or pane id, as for
    /// `agent.transcript`). The message is read as this agent when the server
    /// has served no transcript page that shows it, such as after a restart.
    /// Older servers ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}
