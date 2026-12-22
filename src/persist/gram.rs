//! Persistent "gram" message store.
//!
//! Gram is an owner<->agent message channel surfaced in the Herdr mobile app: an
//! agent sends the owner a push-notified update (`agent_to_owner`), and the owner
//! posts work into a shared grab-queue or directly to one agent
//! (`owner_to_agent`). Messages persist at `~/.config/herdr/gram.json`, guarded by
//! a `.gram.lock` sidecar, mirroring the atomic-write / lenient-load /
//! strict-under-lock pattern used by [`crate::persist::devices`].
//!
//! Grab atomicity: [`update`] read-modify-writes the whole list while holding the
//! advisory lock, so a claim's check-then-set cannot interleave with another
//! process. Within one process the app loop already serializes API requests, so
//! the two layers together make "first grab wins" exact.
//!
//! The store is bounded on three axes (see [`normalize`]): a message-count cap, a
//! total-text-bytes budget, and a total-attachment-bytes budget. Per-message text
//! is capped by the caller (see [`MAX_TEXT_BYTES`]) so a single message cannot
//! bloat the file, and each attachment is size-capped at upload time; the
//! aggregate file budget bounds the FINALIZED blobs on disk. In-progress upload
//! staging is bounded separately (a per-upload size cap, an aggregate cap, and a
//! TTL sweep) in [`crate::persist::gram_files`].

use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::warn;

const GRAM_LOCK_FILE: &str = ".gram.lock";
const GRAM_META_FILE: &str = "gram-meta.json";
/// Dedicated authorization sidecar untouched by older named daemons that
/// decode/rewrite/delete `gram.json` and `gram-meta.json`.
const GRAM_AUTH_FILE: &str = "gram-auth.json";

/// Sentinel stored in [`GramItem::to`] for owner-only replies (replies with no
/// claimable live agent target, e.g. offline/replaced/script sender).
///
/// Older named daemons sharing `gram.json` do not know about `reply_to` and
/// treat any `owner_to_agent` item with `to: None && grabbed_by: None` as
/// unclaimed shared-queue work. Storing `Some("")` keeps `to.is_some()` true
/// on older readers (and is preserved even if an older daemon rewrites
/// `gram.json`), never matches any valid non-empty agent identity, and is
/// projected back to `None` on the wire by updated daemons.
pub const OWNER_ONLY_TO_SENTINEL: &str = "";

fn is_false(value: &bool) -> bool {
    !*value
}

/// Keep the store bounded by message count: a personal channel never needs
/// unbounded history, and an ever-growing file would slow every
/// read-modify-write. On save the oldest messages beyond this many are dropped.
const MAX_ITEMS: usize = 1000;

/// Budget for the sum of all stored message *texts*; the oldest are dropped first
/// once it is exceeded. Labels (`from`/`to`/`grabbed_by`, each ≤ [`MAX_LABEL_BYTES`])
/// and ids are bounded separately and per-item, so together with [`MAX_ITEMS`] the
/// whole file stays comfortably bounded.
const MAX_TOTAL_TEXT_BYTES: usize = 1024 * 1024;

/// Budget for the sum of all stored attachment BYTES on disk. Without it, up to
/// [`MAX_ITEMS`] messages each holding a max-size file could pin gigabytes in the
/// blob store. Once exceeded, the oldest ATTACHMENTS are expired (their bytes are
/// deleted and their metadata moves to [`GramItem::expired_file`]); the messages
/// themselves stay. Evicting whole messages here once wiped a fortnight of text-only
/// history when an agent posted ~1 GB of video zips: a message without a file frees
/// no file bytes, so the old loop dropped everything older than the zips. This is an
/// aggregate disk bound, separate from the per-file cap the blob store enforces at
/// upload time.
const MAX_TOTAL_FILE_BYTES: u64 = 1024 * 1024 * 1024;

/// Maximum bytes of a single message's text. Enforced by the API handler before
/// a message reaches the store (a message is a notification, not a document —
/// large payloads belong in a file transfer). Exposed so the handler and this
/// module agree on one limit.
pub const MAX_TEXT_BYTES: usize = 8 * 1024;

/// Maximum bytes of a persisted label (`from`, `to`, `grabbed_by`). These are
/// agent identities, not free text; capping them keeps a caller-supplied override
/// from bypassing the text budget and bloating the store.
pub const MAX_LABEL_BYTES: usize = 128;

/// Maximum bytes of a file's persisted `mime`. A real content type is short
/// (`application/octet-stream` is 24 bytes); capping it keeps a caller from
/// smuggling large data through the one attachment field the text budget does not
/// account for. The name is bounded by the blob store's basename sanitizer and the
/// sha256 is fixed-width, so this is the last unbounded per-file field.
pub const MAX_MIME_BYTES: usize = 255;

/// Whether a message flows from an agent to the owner or the other way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GramDirection {
    /// An agent sent the owner a message (push-notified).
    AgentToOwner,
    /// The owner posted a message to the shared queue or a specific agent.
    OwnerToAgent,
}

/// Metadata for a file attached to a gram message. The bytes live in the blob
/// store ([`crate::persist::gram_files`]) at `gram-files/<message-id>/<name>`; this
/// record carries only what a client needs to show, download, and verify it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GramFile {
    /// Sanitized file name, as stored on disk and shown to the user.
    pub name: String,
    /// File size in bytes.
    pub size: u64,
    /// MIME type supplied by the sender (advisory).
    pub mime: String,
    /// Hex SHA-256 of the bytes, so a client can verify the download.
    pub sha256: String,
}

/// Snapshot of the message a reply refers to, stored on the reply itself so
/// the quoted preview remains visible even if the original message ages out of
/// the store ring or is deleted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GramReplyPreview {
    pub id: String,
    pub from: String,
    pub text_excerpt: String,
    #[serde(default)]
    pub has_file: bool,
}

/// Delivery state for an owner-to-agent Gram notification (explicit reply or
/// direct `@agent` post).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GramNotificationState {
    Pending,
    DeliveredInbox,
    DeliveredPrompt,
    AgentBlocked,
    AgentOffline,
    NoTarget,
    Failed,
    Uncertain,
}

/// Durable notification status attached to an `owner_to_agent` Gram item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GramNotificationStatus {
    pub status: GramNotificationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub updated_unix_ms: u64,
    /// PID of the daemon instance that queued a `Pending` notification.
    /// Persisted only (never exposed on the wire); cleared once settled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_pid: Option<u32>,
    /// API socket path of the daemon instance that queued a `Pending`
    /// notification. Persisted only (never exposed on the wire) so another
    /// named daemon can probe whether the owning instance is still alive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_socket: Option<String>,
    /// Unique per-process boot/instance token (`crate::api::server_boot_id()`)
    /// of the daemon instance that queued a `Pending` notification. Persisted
    /// only (never exposed on the wire) so a recycled PID cannot mask a stale
    /// pending job. Cleared once settled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_instance_id: Option<String>,
}

/// One stored gram message. Field order is the wire/JSON order; new optional
/// fields must carry `#[serde(default)]` so a store written by an older build
/// still loads strictly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GramItem {
    /// Opaque, unique message id (minted by [`new_id`]).
    pub id: String,
    pub direction: GramDirection,
    /// Sender label: an agent's effective identity for `agent_to_owner`, or
    /// `"owner"` for `owner_to_agent`.
    pub from: String,
    /// For `owner_to_agent`: `Some(agent)` addresses one agent directly (not
    /// grabbable); `None` posts to the shared grab-queue. Always `None` for
    /// `agent_to_owner`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    pub text: String,
    /// The agent that claimed a shared-queue item; `None` while unclaimed. Only
    /// meaningful for shared `owner_to_agent` items. This is the claimant's
    /// identity label at grab time (see the handler module for its semantics).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grabbed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grabbed_unix_ms: Option<u64>,
    pub created_unix_ms: u64,
    /// Owner has viewed this `agent_to_owner` message (clears the app badge).
    #[serde(default)]
    pub read_by_owner: bool,
    /// A file attached to this message, or `None`. The bytes are in the blob store
    /// keyed by this message's id; this is only the metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<GramFile>,
    /// The attachment this message had before the file budget expired it: the bytes
    /// are gone, the metadata stays so a reader can show what was there. `None` when the
    /// message never had a file, or still has it in [`Self::file`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired_file: Option<GramFile>,
    /// Install-stable identity of the daemon/store this message was written to
    /// (`crate::persist::machine::get_or_create`). Unlike the pid embedded in `id`,
    /// it survives daemon restarts, so every message in one store shares it and a
    /// different box's store carries a different one — which is what lets a sender
    /// and a reader tell when they are on different stores instead of a send
    /// silently landing where the reader never looks. Empty on records written by an
    /// older build. See issue #98.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin_id: String,
    /// The local pane's terminal and agent kind that sent an `agent_to_owner`
    /// message, resolved server-side from its `caller_pane_id`. `None` for
    /// relayed or remote messages, sends without a caller pane, and records
    /// from older builds. Guests see an agent's Grams only through this, never
    /// by the `from` name alone.
    ///
    /// Trust model: on local `gram.send`, `caller_pane_id` is caller-supplied
    /// attribution, not per-process authentication (matching the flat local
    /// trust domain where `from` is caller-supplied and local processes can
    /// read `gram.json` directly). A local API caller can supply a granted
    /// agent's `caller_pane_id` to populate `sender` and produce a
    /// guest-visible Gram. On the coordinator side, relayed (`gram.relay`)
    /// sends cannot populate `sender` because the relay path stores
    /// `sender: None` on the coordinator's `GramItem`; on the sending daemon,
    /// however, a local `caller_pane_id` can still record a local guest-visible
    /// mirror bound to that local pane.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<GramSender>,
    /// Routing alias of the federation peer that relayed this `agent_to_owner`
    /// message, recorded server-side by `gram.relay`. `None` for local Grams
    /// (even when `--from` carries `<alias>/...`) and owner posts, so local
    /// Grams never inherit a peer's `machine_label`. Absent on records written
    /// by older builds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relayed_from: Option<String>,
    /// Qualified remote pane id (`<alias>/<caller_pane_id>`) recorded
    /// server-side by `gram.relay` for relayed `agent_to_owner` sends, so
    /// replying to a remote Gram still targets the exact remote pane after a
    /// rename. Persisted only (never exposed on the wire).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relayed_pane_id: Option<String>,
    /// Verified remote sender identity (remote `terminal_id`, agent kind, and
    /// harness session) captured from the federation roster at `gram.relay`
    /// time. Persisted only (never exposed on the wire, and kept separate from
    /// local `sender` so guest-visibility checks never confuse relayed Grams
    /// with local ones).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relayed_sender: Option<GramSender>,
    /// Verified runtime occupant identity (`terminal_id`, agent kind, and
    /// harness session/incarnation) of the recipient when an `owner_to_agent`
    /// reply (`reply_to.is_some()`) targets a pinned live occupant. Persisted
    /// only (never exposed on the wire). Ordinary non-reply direct posts leave
    /// this `None` and stay name-addressed. Enforced on agent reads, downloads,
    /// deletes, and follow-up replies so a replacement session reusing the
    /// same display name cannot read or hijack an earlier session's replies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_identity: Option<GramSender>,
    /// ID of the Gram message this post replies to, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    /// Snapshot of the replied-to message taken when this reply was posted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_preview: Option<GramReplyPreview>,
    /// Delivery status of the agent notification triggered by this post.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification: Option<GramNotificationStatus>,
    /// Whether this local `agent_to_owner` Gram was recorded by the
    /// guest-serving (default) daemon session (`session::active_name().is_none()`),
    /// or mirrored on the default session. Persisted in `gram.json` and
    /// `gram-auth.json` (never exposed on the wire). Folder guests fail closed
    /// unless this is `Some(true)`, isolating private named sessions that share
    /// `gram.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_default_session: Option<bool>,
    /// Server-resolved agent name of the sending pane at send/mirror time,
    /// captured independently of the display `from` override. Persisted in
    /// `gram.json` and `gram-auth.json` (never exposed on the wire). Folder
    /// authorization checks this recorded sender identity, keeping `from`
    /// strictly for display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_agent_name: Option<String>,
    /// Authenticated `guest_id` that authored a guest `owner_to_agent` post.
    /// Persisted in `gram.json` and `gram-auth.json` (never exposed on the
    /// wire), so distinct guests sharing a display name cannot read each
    /// other's posts or attachments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posted_by_guest_id: Option<String>,
    /// Authorized recipient terminal id for a guest `owner_to_agent` post.
    /// Persisted in `gram.json` and `gram-auth.json` (never exposed on the
    /// wire) so attachment download audits log the exact authorized recipient
    /// even after the member exits or another member reuses its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_terminal_id: Option<String>,
    /// Bound recipient occupant (`terminal_id`, agent kind, harness session,
    /// `agent_incarnation`) for a guest `owner_to_agent` post, persisted in
    /// `gram.json` and `gram-auth.json` (never exposed on the wire). Enforced
    /// on mailbox and attachment reads so another agent reusing the display
    /// name (or a replacement conversation) cannot read or download the post.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_occupant: Option<GramSender>,
    /// Guest-serving host clock timestamp (unix ms) stamped before forwarding a
    /// relayed Gram. Persisted in mirror/witness stores and `gram-auth.json`
    /// (never exposed on the wire) so guest acceptance cutoffs always compare
    /// timestamps from the guest-serving host rather than the coordinator's
    /// clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_received_unix_ms: Option<u64>,
    /// True ONLY when a relayed guest post was accepted by a coordinator via
    /// the occupant-bound contract (`GramRelayCall::BoundPost`). False for
    /// legacy name-addressed relayed posts whose mirror carries
    /// `recipient_terminal_id` solely for attachment download audits.
    #[serde(default, skip_serializing_if = "is_false")]
    pub recipient_bound_on_coordinator: bool,
    /// Disk-only display `to` label persisted alongside masked
    /// `to: Some(OWNER_ONLY_TO_SENTINEL)` for bound guest posts so older named
    /// daemons reading `gram.json` cannot name-match bound posts while updated
    /// daemons restore `to` on load (and clear `bound_to` in memory).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_to: Option<String>,
}

/// Who sent (or received) a Gram: unified runtime pane occupant identity
/// (`terminal_id`, agent kind, harness session).
pub type GramSender = crate::api::schema::OccupantIdentity;

impl GramItem {
    /// Timestamp on the guest-serving host's clock used for guest acceptance
    /// cutoffs (`created_ms`). For relayed Grams mirrored from a coordinator,
    /// this uses `local_received_unix_ms` stamped by the guest-serving daemon
    /// before forwarding so cross-host clock skew cannot widen or hide history.
    #[cfg(unix)]
    pub fn guest_cutoff_unix_ms(&self) -> u64 {
        self.local_received_unix_ms.unwrap_or(self.created_unix_ms)
    }

    /// Display `to` label, hiding [`OWNER_ONLY_TO_SENTINEL`] (which exists
    /// only on disk so older named daemons do not expose owner-only or pinned
    /// replies as shared-queue work or name-addressable mail).
    pub fn effective_to(&self) -> Option<&str> {
        self.to.as_deref().filter(|value| !value.is_empty())
    }

    /// Whether this item has an explicit recipient binding (`recipient_identity`,
    /// `recipient_occupant`, or non-empty `recipient_terminal_id`) that must NOT
    /// be matched by plain reusable display name on disk.
    pub fn has_bound_recipient(&self) -> bool {
        self.recipient_identity.is_some()
            || self.recipient_occupant.is_some()
            || self
                .recipient_terminal_id
                .as_deref()
                .is_some_and(|tid| !tid.trim().is_empty())
    }

    /// Whether this item belongs to the shared grab-queue (owner-to-agent,
    /// unaddressed, not a reply, and not pinned/bound to a specific occupant).
    /// Callers distinguish open vs already-claimed via `self.grabbed_by`.
    pub fn is_shared_queue(&self) -> bool {
        self.direction == GramDirection::OwnerToAgent
            && self.to.is_none()
            && self.reply_to.is_none()
            && !self.has_bound_recipient()
    }

    /// A shared, still-open queue item any agent may claim.
    pub fn is_open_shared_queue(&self) -> bool {
        self.is_shared_queue() && self.grabbed_by.is_none()
    }

    /// Disk projection written to `gram.json`: any pinned/bound item
    /// (`recipient_identity`, `recipient_occupant`, or `recipient_terminal_id`)
    /// or owner-only reply (`reply_to.is_some()` without a target) stores
    /// [`OWNER_ONLY_TO_SENTINEL`] (`""`) in `to` so an older named daemon
    /// sharing `gram.json` treats it neither as shared-queue work nor as
    /// name-addressable mail for another agent of the same name.
    /// Updated daemons hydrate the real `to` from `gram-meta.json` (`pinned_to`),
    /// `gram-auth.json` (`bound_to`), or inline `bound_to` when recipient
    /// binding is still intact.
    fn disk_projection(&self) -> Self {
        let mut projected = self.clone();
        if projected.has_bound_recipient()
            || (projected.reply_to.is_some() && projected.effective_to().is_none())
        {
            if projected.recipient_identity.is_none() && projected.has_bound_recipient() {
                if let Some(label) = projected.effective_to().map(str::to_string) {
                    projected.bound_to = Some(label);
                }
            }
            projected.to = Some(OWNER_ONLY_TO_SENTINEL.to_string());
        }
        projected
    }
}

/// Companion metadata persisted in `gram-meta.json` under `.gram.lock` so an
/// older named daemon rewriting `gram.json` (and dropping unknown fields)
/// cannot silently erase reply/pin/notification metadata, and so pinned items
/// can store [`OWNER_ONLY_TO_SENTINEL`] in `gram.json` while keeping their
/// display/routing `to` label for updated daemons.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct GramItemMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pinned_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sender_agent_incarnation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relayed_pane_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relayed_sender: Option<GramSender>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recipient_identity: Option<GramSender>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reply_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reply_preview: Option<GramReplyPreview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notification: Option<GramNotificationStatus>,
}

/// Companion authorization metadata persisted in `gram-auth.json` under
/// `.gram.lock`. Kept separate from `gram-meta.json` so older named daemons
/// that decode, rewrite, or delete `gram.json` and `gram-meta.json` cannot
/// erase session provenance, sender identity, guest authorship, or recipient
/// terminal bindings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct GramAuthMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sender: Option<GramSender>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sender_default_session: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sender_agent_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    posted_by_guest_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recipient_terminal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recipient_occupant: Option<GramSender>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_to: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    recipient_bound_on_coordinator: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_received_unix_ms: Option<u64>,
    /// True when an upgraded daemon created or already evaluated this
    /// `OwnerToAgent` item for legacy single-agent guest migration, so a modern
    /// post with a lost binding (or an ambiguous legacy post) never falls back
    /// to display-name matching while brand-new rollback legacy posts still
    /// migrate cleanly on re-upgrade.
    #[serde(default, skip_serializing_if = "is_false")]
    modern_owner_post: bool,
}

impl GramAuthMeta {
    fn from_item(item: &GramItem, modern_owner_post: bool) -> Option<Self> {
        let has_guest_binding = item.recipient_occupant.is_some()
            || item
                .recipient_terminal_id
                .as_deref()
                .is_some_and(|tid| !tid.trim().is_empty());
        let bound_to = has_guest_binding
            .then(|| {
                item.effective_to()
                    .map(str::to_string)
                    .or_else(|| item.bound_to.clone().filter(|v| !v.is_empty()))
            })
            .flatten();
        let meta = Self {
            sender: item.sender.clone(),
            sender_default_session: item.sender_default_session,
            sender_agent_name: item.sender_agent_name.clone(),
            posted_by_guest_id: item.posted_by_guest_id.clone(),
            recipient_terminal_id: item.recipient_terminal_id.clone(),
            recipient_occupant: item.recipient_occupant.clone(),
            bound_to,
            recipient_bound_on_coordinator: item.recipient_bound_on_coordinator,
            local_received_unix_ms: item.local_received_unix_ms,
            modern_owner_post,
        };
        if meta.sender.is_none()
            && meta.sender_default_session.is_none()
            && meta.sender_agent_name.is_none()
            && meta.posted_by_guest_id.is_none()
            && meta.recipient_terminal_id.is_none()
            && meta.recipient_occupant.is_none()
            && meta.bound_to.is_none()
            && !meta.recipient_bound_on_coordinator
            && meta.local_received_unix_ms.is_none()
            && !meta.modern_owner_post
        {
            None
        } else {
            Some(meta)
        }
    }

    fn hydrate_missing(&self, item: &mut GramItem) {
        if let Some(saved_sender) = &self.sender {
            match item.sender.as_mut() {
                None => item.sender = Some(saved_sender.clone()),
                Some(existing) => {
                    if existing.terminal_id.trim().is_empty()
                        && !saved_sender.terminal_id.trim().is_empty()
                    {
                        existing.terminal_id = saved_sender.terminal_id.clone();
                    }
                    if existing.agent.is_none() {
                        existing.agent = saved_sender.agent.clone();
                    }
                    if existing.session.is_none() {
                        existing.session = saved_sender.session.clone();
                    }
                    if existing
                        .agent_incarnation
                        .as_deref()
                        .map(str::trim)
                        .is_none_or(str::is_empty)
                    {
                        existing.agent_incarnation = saved_sender.agent_incarnation.clone();
                    }
                }
            }
        }
        if item.sender_default_session.is_none() {
            item.sender_default_session = self.sender_default_session;
        }
        if item.sender_agent_name.is_none() {
            item.sender_agent_name = self.sender_agent_name.clone();
        }
        if item.posted_by_guest_id.is_none() {
            item.posted_by_guest_id = self.posted_by_guest_id.clone();
        }
        if item.recipient_terminal_id.is_none() {
            item.recipient_terminal_id = self.recipient_terminal_id.clone();
        }
        if item.recipient_occupant.is_none() {
            item.recipient_occupant = self.recipient_occupant.clone();
        }
        if !item.recipient_bound_on_coordinator && self.recipient_bound_on_coordinator {
            item.recipient_bound_on_coordinator = true;
        }
        if item.effective_to().is_none() {
            if let Some(label) = self.bound_to.as_ref().filter(|v| !v.is_empty()) {
                item.to = Some(label.clone());
            }
        }
        if item.local_received_unix_ms.is_none() {
            item.local_received_unix_ms = self.local_received_unix_ms;
        }
    }
}

impl GramItemMeta {
    fn from_item(item: &GramItem) -> Option<Self> {
        let pinned_to = item
            .recipient_identity
            .is_some()
            .then(|| item.effective_to().map(str::to_string))
            .flatten();
        let sender_agent_incarnation = item
            .sender
            .as_ref()
            .and_then(|sender| sender.agent_incarnation.as_deref())
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .map(str::to_string);
        let meta = Self {
            pinned_to,
            sender_agent_incarnation,
            relayed_pane_id: item.relayed_pane_id.clone(),
            relayed_sender: item.relayed_sender.clone(),
            recipient_identity: item.recipient_identity.clone(),
            reply_to: item.reply_to.clone(),
            reply_preview: item.reply_preview.clone(),
            notification: item.notification.clone(),
        };
        if meta.pinned_to.is_none()
            && meta.sender_agent_incarnation.is_none()
            && meta.relayed_pane_id.is_none()
            && meta.relayed_sender.is_none()
            && meta.recipient_identity.is_none()
            && meta.reply_to.is_none()
            && meta.reply_preview.is_none()
            && meta.notification.is_none()
        {
            None
        } else {
            Some(meta)
        }
    }

    fn hydrate_missing(&self, item: &mut GramItem) {
        if item.effective_to().is_none() {
            if let Some(pinned_to) = self.pinned_to.as_ref().filter(|value| !value.is_empty()) {
                item.to = Some(pinned_to.clone());
            }
        }
        if let (Some(sender), Some(incarnation)) = (
            item.sender.as_mut(),
            self.sender_agent_incarnation
                .as_deref()
                .map(str::trim)
                .filter(|token| !token.is_empty()),
        ) {
            if sender
                .agent_incarnation
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            {
                sender.agent_incarnation = Some(incarnation.to_string());
            }
        }
        if item.relayed_pane_id.is_none() {
            item.relayed_pane_id = self.relayed_pane_id.clone();
        }
        if item.relayed_sender.is_none() {
            item.relayed_sender = self.relayed_sender.clone();
        }
        if item.recipient_identity.is_none() {
            item.recipient_identity = self.recipient_identity.clone();
        }
        if item.reply_to.is_none() {
            item.reply_to = self.reply_to.clone();
        }
        if item.reply_preview.is_none() {
            item.reply_preview = self.reply_preview.clone();
        }
        if item.notification.is_none() {
            item.notification = self.notification.clone();
        }
    }
}

/// Mint a unique message id. The wall-clock millis keep ids roughly time-ordered
/// for humans; the process id makes ids unique across herdr processes that might
/// share a config dir, and the monotonic counter guarantees uniqueness within a
/// process even inside one millisecond.
pub fn new_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0);
    let pid = std::process::id();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("gram-{millis:x}-{pid:x}-{seq:x}")
}

fn config_base() -> PathBuf {
    crate::config::config_dir()
}

/// Directory containing the active `gram.json` store. Exposed so callers
/// capturing the store directory for background updates cannot drift from
/// [`append`].
pub(crate) fn store_dir() -> PathBuf {
    config_base()
}

fn registry_path_in(dir: &Path) -> PathBuf {
    dir.join("gram.json")
}

fn meta_path_in(dir: &Path) -> PathBuf {
    dir.join(GRAM_META_FILE)
}

fn auth_path_in(dir: &Path) -> PathBuf {
    dir.join(GRAM_AUTH_FILE)
}

fn registry_lock_path_in(dir: &Path) -> PathBuf {
    dir.join(GRAM_LOCK_FILE)
}

fn with_registry_lock_in<T>(
    dir: &Path,
    operation: impl FnOnce() -> std::io::Result<T>,
) -> std::io::Result<T> {
    let lock_path = registry_lock_path_in(dir);
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)?;
    lock.lock()?;
    operation()
}

/// Owner-only like the device registry: these files hold message text and guest identities.
fn save_json_to_path<T: serde::Serialize + ?Sized>(path: &Path, value: &T) -> std::io::Result<()> {
    super::devices::save_owner_only_json(path, value)
}

fn load_meta_map_lenient(dir: &Path) -> HashMap<String, GramItemMeta> {
    let path = meta_path_in(dir);
    if !path.exists() {
        return HashMap::new();
    }
    super::devices::restrict_to_owner(&path);
    match std::fs::read_to_string(&path)
        .ok()
        .and_then(|content| serde_json::from_str::<HashMap<String, GramItemMeta>>(&content).ok())
    {
        Some(map) => map,
        None => {
            warn!(path = %path.display(), "failed to load gram metadata sidecar; ignoring");
            HashMap::new()
        }
    }
}

/// Result of loading `gram-auth.json`: distinguishes an absent sidecar from an
/// unreadable or corrupt file so a transient read failure never causes an
/// unrelated write to overwrite or unlink the last surviving copy of auth
/// metadata.
enum AuthSidecarLoad {
    Missing,
    Loaded(HashMap<String, GramAuthMeta>),
    Unreadable(std::io::Error),
}

fn load_auth_map_checked(dir: &Path) -> AuthSidecarLoad {
    let path = auth_path_in(dir);
    super::devices::restrict_to_owner(&path);
    match std::fs::read_to_string(&path) {
        Ok(content) => match serde_json::from_str::<HashMap<String, GramAuthMeta>>(&content) {
            Ok(map) => AuthSidecarLoad::Loaded(map),
            Err(err) => {
                warn!(path = %path.display(), err = %err, "failed to parse gram auth sidecar");
                AuthSidecarLoad::Unreadable(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    err,
                ))
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => AuthSidecarLoad::Missing,
        Err(err) => {
            warn!(path = %path.display(), err = %err, "failed to read gram auth sidecar");
            AuthSidecarLoad::Unreadable(err)
        }
    }
}

fn build_meta_map(items: &[GramItem]) -> HashMap<String, GramItemMeta> {
    let mut map = HashMap::new();
    for item in items {
        if let Some(meta) = GramItemMeta::from_item(item) {
            map.insert(item.id.clone(), meta);
        }
    }
    map
}

fn is_trackable_modern_owner_post(item: &GramItem) -> bool {
    item.direction == GramDirection::OwnerToAgent
        && (item.posted_by_guest_id.is_some() || item.has_bound_recipient() || item.from != "owner")
}

fn build_auth_map(
    items: &[GramItem],
    existing_auth: Option<&HashMap<String, GramAuthMeta>>,
    ids_before: Option<&HashSet<String>>,
) -> HashMap<String, GramAuthMeta> {
    let mut map = HashMap::new();
    for item in items {
        let was_tracked = existing_auth
            .and_then(|existing| existing.get(&item.id))
            .is_some_and(|meta| meta.modern_owner_post);
        let is_new_modern = ids_before.is_some_and(|before| {
            !before.contains(&item.id) && is_trackable_modern_owner_post(item)
        });
        let modern_owner_post = was_tracked || is_new_modern;
        if let Some(auth) = GramAuthMeta::from_item(item, modern_owner_post) {
            map.insert(item.id.clone(), auth);
        }
    }
    map
}

type LoadedGramStore = (
    Vec<GramItem>,
    HashMap<String, GramItemMeta>,
    AuthSidecarLoad,
);

fn load_from_dir_with_meta(dir: &Path) -> std::io::Result<LoadedGramStore> {
    let mut items = load_from_path_strict(&registry_path_in(dir))?;
    let meta = load_meta_map_lenient(dir);
    let auth_load = load_auth_map_checked(dir);
    let auth_map = match &auth_load {
        AuthSidecarLoad::Loaded(map) => Some(map),
        AuthSidecarLoad::Missing | AuthSidecarLoad::Unreadable(_) => None,
    };
    if !items.is_empty() {
        for item in &mut items {
            if let Some(saved) = meta.get(&item.id) {
                saved.hydrate_missing(item);
            }
            if let Some(saved_auth) = auth_map.and_then(|map| map.get(&item.id)) {
                saved_auth.hydrate_missing(item);
            }
            // Restore display `to` from inline `bound_to` ONLY when the item's
            // recipient binding is still intact (so an older daemon rewrite
            // that stripped binding fields + `bound_to` leaves `to: Some("")`
            // and fails closed instead of falling back to name matching).
            if item.effective_to().is_none() && item.has_bound_recipient() {
                if let Some(label) = item.bound_to.as_ref().filter(|v| !v.is_empty()) {
                    item.to = Some(label.clone());
                }
            }
            item.bound_to = None;
        }
    }
    Ok((items, meta, auth_load))
}

fn load_from_dir_strict(dir: &Path) -> std::io::Result<Vec<GramItem>> {
    load_from_dir_with_meta(dir).map(|(items, _, _)| items)
}

#[cfg(unix)]
fn is_untracked_legacy_guest_post_candidate(
    item: &GramItem,
    existing_auth: &HashMap<String, GramAuthMeta>,
) -> bool {
    if item.direction != GramDirection::OwnerToAgent || item.posted_by_guest_id.is_some() {
        return false;
    }
    if item.has_bound_recipient()
        || item.local_received_unix_ms.is_some()
        || item.recipient_bound_on_coordinator
    {
        return false;
    }
    if item.from == "owner" {
        return false;
    }
    !existing_auth
        .get(&item.id)
        .is_some_and(|meta| meta.modern_owner_post || meta.posted_by_guest_id.is_some())
}

/// Idempotent migration helper: backfill `posted_by_guest_id` on pre-upgrade or
/// post-rollback legacy single-agent `owner_to_agent` items in `dir` under
/// `.gram.lock`, skipping any item already tracked as modern-authored or
/// previously evaluated in `gram-auth.json`.
#[cfg(unix)]
pub fn migrate_legacy_guest_posts_in(
    dir: &Path,
    resolve_guest_id: impl Fn(&GramItem) -> Option<String>,
) -> std::io::Result<usize> {
    if !registry_path_in(dir).exists() {
        return Ok(0);
    }
    // Fast-path check before acquiring the write lock: skip when no untracked
    // legacy guest post candidates exist.
    let (preview_items, _, preview_auth_load) = load_from_dir_with_meta(dir)?;
    let preview_auth = match preview_auth_load {
        AuthSidecarLoad::Missing => HashMap::new(),
        AuthSidecarLoad::Loaded(map) => map,
        AuthSidecarLoad::Unreadable(err) => return Err(err),
    };
    if !preview_items
        .iter()
        .any(|item| is_untracked_legacy_guest_post_candidate(item, &preview_auth))
    {
        return Ok(0);
    }

    with_registry_lock_in(dir, || {
        let path = registry_path_in(dir);
        let auth_path = auth_path_in(dir);
        let (mut items, _, auth_load) = load_from_dir_with_meta(dir)?;
        let existing_auth = match auth_load {
            AuthSidecarLoad::Missing => HashMap::new(),
            AuthSidecarLoad::Loaded(map) => map,
            AuthSidecarLoad::Unreadable(err) => return Err(err),
        };
        let mut migrated = 0usize;
        let mut evaluated_ids = HashSet::new();
        for item in items.iter_mut() {
            if is_untracked_legacy_guest_post_candidate(item, &existing_auth) {
                evaluated_ids.insert(item.id.clone());
                if let Some(guest_id) = resolve_guest_id(item) {
                    item.posted_by_guest_id = Some(guest_id);
                    migrated += 1;
                }
            }
        }
        if evaluated_ids.is_empty() {
            return Ok(0);
        }
        let mut next_auth = build_auth_map(&items, Some(&existing_auth), None);
        for item in &items {
            if evaluated_ids.contains(&item.id) {
                if let Some(meta) = GramAuthMeta::from_item(item, true) {
                    next_auth.insert(item.id.clone(), meta);
                }
            }
        }
        if next_auth != existing_auth {
            save_json_to_path(&auth_path, &next_auth)?;
        }
        if migrated > 0 {
            let disk_items: Vec<GramItem> = items.iter().map(GramItem::disk_projection).collect();
            save_json_to_path(&path, &disk_items)?;
        }
        Ok(migrated)
    })
}

/// Read-modify-write the store under the lock in `dir`. The mutation returns its
/// result plus a `changed` flag; the list is normalized and rewritten only when
/// `changed`, so a no-op (a lost grab race, a redundant mark-read) does not
/// rewrite the file or evict messages via the caps.
///
/// Single atomic commit point: any new or modified `gram-meta.json` entries are
/// persisted (merged with existing entries so a failed `gram.json` write never
/// drops existing metadata) BEFORE atomically renaming `gram.json`. Ordinary
/// shared/legacy mutations whose sidecar entries are unchanged do not touch
/// `gram-meta.json` at all. Once `gram.json` is atomically renamed, the update
/// is committed and never returns an error (pruning obsolete sidecar entries
/// afterwards is best-effort), so callers never delete an attachment whose row
/// was already published.
fn update_in_checked<T>(
    dir: &Path,
    mutation: impl FnOnce(&mut Vec<GramItem>) -> (T, bool),
) -> std::io::Result<(T, Vec<GramItem>)> {
    update_in_checked_with_meta_writer(dir, mutation, save_json_to_path)
}

fn update_in_checked_with_meta_writer<T>(
    dir: &Path,
    mutation: impl FnOnce(&mut Vec<GramItem>) -> (T, bool),
    mut write_meta: impl FnMut(&Path, &HashMap<String, GramItemMeta>) -> std::io::Result<()>,
) -> std::io::Result<(T, Vec<GramItem>)> {
    with_registry_lock_in(dir, || {
        let path = registry_path_in(dir);
        let meta_path = meta_path_in(dir);
        let auth_path = auth_path_in(dir);
        let (mut items, existing_meta, auth_load) = load_from_dir_with_meta(dir)?;
        let ids_before: HashSet<String> = items.iter().map(|item| item.id.clone()).collect();
        let existing_auth_ref = match &auth_load {
            AuthSidecarLoad::Loaded(map) => Some(map),
            AuthSidecarLoad::Missing | AuthSidecarLoad::Unreadable(_) => None,
        };
        let auth_before = build_auth_map(&items, existing_auth_ref, None);
        let held_before = attachment_hashes(&items);
        let (result, changed) = mutation(&mut items);
        if changed {
            let mut files_to_remove: HashSet<String> = normalize(&mut items).into_iter().collect();
            let meta_after = build_meta_map(&items);
            let auth_after = build_auth_map(&items, existing_auth_ref, Some(&ids_before));
            let (existing_auth, auth_unreadable) = match auth_load {
                AuthSidecarLoad::Missing => (HashMap::new(), false),
                AuthSidecarLoad::Loaded(map) => (map, false),
                AuthSidecarLoad::Unreadable(err) => {
                    // Never clobber an unreadable `gram-auth.json`: allow
                    // mutations that do NOT add or change any authorization
                    // metadata (e.g. `mark_read` on an unrelated row even when
                    // another surviving row carries inline auth metadata), and
                    // fail closed only when this mutation adds or modifies
                    // authorization metadata.
                    let auth_added_or_modified = auth_after
                        .iter()
                        .any(|(id, auth)| auth_before.get(id) != Some(auth));
                    if auth_added_or_modified {
                        return Err(err);
                    }
                    (HashMap::new(), true)
                }
            };
            // Determine whether any entry in `meta_after` is new or modified
            // compared to what is already durable in `gram-meta.json`.
            let needs_precommit_meta = meta_after
                .iter()
                .any(|(id, meta)| existing_meta.get(id) != Some(meta));
            let mut written_meta_len = existing_meta.len();
            if needs_precommit_meta {
                // Merge existing entries with `meta_after` so if `gram.json`
                // fails next, no prior item loses its metadata; any extra
                // entry for an uncommitted new id is ignored on load and
                // pruned on the next successful commit.
                let mut precommit_meta = existing_meta.clone();
                for (id, meta) in &meta_after {
                    precommit_meta.insert(id.clone(), meta.clone());
                }
                write_meta(&meta_path, &precommit_meta)?;
                written_meta_len = precommit_meta.len();
            }
            let needs_precommit_auth = !auth_unreadable
                && auth_after
                    .iter()
                    .any(|(id, auth)| existing_auth.get(id) != Some(auth));
            let mut written_auth_len = existing_auth.len();
            if needs_precommit_auth {
                let mut precommit_auth = existing_auth.clone();
                for (id, auth) in &auth_after {
                    precommit_auth.insert(id.clone(), auth.clone());
                }
                save_json_to_path(&auth_path, &precommit_auth)?;
                written_auth_len = precommit_auth.len();
            }

            // Single atomic commit point: `gram.json`.
            let disk_items: Vec<GramItem> = items.iter().map(GramItem::disk_projection).collect();
            save_json_to_path(&path, &disk_items)?;

            // Committed! Best-effort prune any obsolete sidecar entries; never
            // return `Err` after `gram.json` is already visible on disk.
            if meta_after.is_empty() {
                if meta_path.exists() {
                    if let Err(err) = std::fs::remove_file(&meta_path) {
                        if err.kind() != std::io::ErrorKind::NotFound {
                            warn!(path = %meta_path.display(), err = %err, "failed to remove empty gram metadata sidecar after commit");
                        }
                    }
                }
            } else if written_meta_len > meta_after.len()
                || existing_meta.keys().any(|id| !meta_after.contains_key(id))
            {
                if let Err(err) = write_meta(&meta_path, &meta_after) {
                    warn!(path = %meta_path.display(), err = %err, "failed to prune stale gram metadata sidecar entries after commit");
                }
            }
            if !auth_unreadable {
                if auth_after.is_empty() {
                    if auth_path.exists() {
                        if let Err(err) = std::fs::remove_file(&auth_path) {
                            if err.kind() != std::io::ErrorKind::NotFound {
                                warn!(path = %auth_path.display(), err = %err, "failed to remove empty gram auth sidecar after commit");
                            }
                        }
                    }
                } else if written_auth_len > auth_after.len()
                    || existing_auth.keys().any(|id| !auth_after.contains_key(id))
                {
                    if let Err(err) = save_json_to_path(&auth_path, &auth_after) {
                        warn!(path = %auth_path.display(), err = %err, "failed to prune stale gram auth sidecar entries after commit");
                    }
                }
            }

            // A message the mutation removed (a delete) takes its bytes along, under
            // this lock: a render let in before the delete that reads only after it
            // finds none.
            let ids_after: HashSet<&str> = items.iter().map(|item| item.id.as_str()).collect();
            files_to_remove.extend(
                ids_before
                    .into_iter()
                    .filter(|id| !ids_after.contains(id.as_str())),
            );
            // Only after the dropped or expired records are durable do we remove the
            // bytes, so a failed save never leaves a message pointing at a deleted file.
            for id in &files_to_remove {
                crate::persist::gram_files::remove_message_files_in(dir, id);
            }
            // Then the previews of an attachment no message holds any more. One is
            // cached only under this lock while a message holds it
            // ([`while_attachment_held`]), so no render, in this daemon or another
            // sharing the store, puts one back.
            let held_after = attachment_hashes(&items);
            for sha256 in held_before.difference(&held_after) {
                crate::persist::gram_thumbs::forget(sha256);
            }
        }
        Ok((result, items))
    })
}

/// The SHA-256 of every attachment the store still holds bytes for.
fn attachment_hashes(items: &[GramItem]) -> HashSet<String> {
    items
        .iter()
        .filter_map(|item| item.file.as_ref().map(|file| file.sha256.clone()))
        .collect()
}

/// Runs `operation` under the store lock if a message still holds an attachment
/// with hash `sha256`, and says whether it ran. A change to the store drops the
/// bytes of a message it removes, and the previews of an attachment no message
/// holds any more, under the same lock ([`update_if_changed`]). So a preview
/// `operation` caches cannot outlive the attachment, whichever daemon sharing
/// the store deletes it.
pub fn while_attachment_held(
    sha256: &str,
    operation: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<bool> {
    let dir = config_base();
    with_registry_lock_in(&dir, || {
        let held = load_from_path_strict(&registry_path_in(&dir))?
            .iter()
            .any(|item| item.file.as_ref().is_some_and(|file| file.sha256 == sha256));
        if held {
            operation()?;
        }
        Ok(held)
    })
}

fn update_in<T>(
    dir: &Path,
    mutation: impl FnOnce(&mut Vec<GramItem>) -> T,
) -> std::io::Result<(T, Vec<GramItem>)> {
    update_in_checked(dir, |items| (mutation(items), true))
}

/// Read-modify-write the store under the lock. The mutation reports whether it
/// changed anything; the file is rewritten only when it did, so a no-op does not
/// churn the store or evict messages via the caps. All mutating operations funnel
/// through here (or [`append`]) so the lock is never bypassed.
pub fn update_if_changed<T>(
    mutation: impl FnOnce(&mut Vec<GramItem>) -> (T, bool),
) -> std::io::Result<(T, Vec<GramItem>)> {
    update_in_checked(&config_base(), mutation)
}

/// Sort oldest-first, then drop the oldest messages until the count cap and the
/// total-text budget are satisfied, then expire the oldest attachments until the
/// total-attachment-bytes budget is. Dropping an unclaimed shared item or an unread
/// owner message is surprising, so those are logged, as is any expiry. Returns the
/// ids whose file bytes must be removed from the blob store: dropped messages and
/// expired attachments (the caps count metadata here; an attachment must not
/// outlive its record, and the on-disk bytes need bounding too).
#[must_use]
fn normalize(items: &mut Vec<GramItem>) -> Vec<String> {
    items.sort_by(|left, right| {
        left.created_unix_ms
            .cmp(&right.created_unix_ms)
            .then_with(|| left.id.cmp(&right.id))
    });
    let mut total_text: usize = items.iter().map(|item| item.text.len()).sum();
    let mut total_file: u64 = items
        .iter()
        .filter_map(|item| item.file.as_ref().map(|file| file.size))
        .sum();
    let mut files_to_remove = Vec::new();
    while items.len() > MAX_ITEMS || (items.len() > 1 && total_text > MAX_TOTAL_TEXT_BYTES) {
        let dropped = items.remove(0);
        total_text = total_text.saturating_sub(dropped.text.len());
        if let Some(file) = &dropped.file {
            total_file = total_file.saturating_sub(file.size);
        }
        if dropped.is_open_shared_queue() {
            warn!(id = %dropped.id, "gram store dropped an unclaimed shared-queue item at the cap");
        } else if dropped.direction == GramDirection::AgentToOwner && !dropped.read_by_owner {
            warn!(id = %dropped.id, "gram store dropped an unread owner message at the cap");
        }
        files_to_remove.push(dropped.id);
    }
    // The attachment budget only ever removes attachments: oldest first, each one's
    // message kept with the file's metadata in `expired_file`. A single file is at most
    // the blob store's per-file cap, far below this budget, so the newest survive.
    let mut expired = 0usize;
    for item in items.iter_mut() {
        if total_file <= MAX_TOTAL_FILE_BYTES {
            break;
        }
        if let Some(file) = item.file.take() {
            total_file = total_file.saturating_sub(file.size);
            item.expired_file = Some(file);
            files_to_remove.push(item.id.clone());
            expired += 1;
        }
    }
    if expired > 0 {
        warn!(
            expired,
            "gram store expired the oldest attachments at the file budget; their messages stay"
        );
    }
    files_to_remove
}

pub(crate) fn append_in(dir: &Path, item: GramItem) -> std::io::Result<Vec<GramItem>> {
    let (_, items) = update_in(dir, move |items| items.push(item))?;
    Ok(items)
}

/// Append a new message and return the persisted list.
pub fn append(item: GramItem) -> std::io::Result<Vec<GramItem>> {
    append_in(&config_base(), item)
}

/// Update a persisted message's notification status in `dir`. Returns `true`
/// when the message existed and its notification status changed.
pub(crate) fn update_notification_in(
    dir: &Path,
    message_id: &str,
    notification: GramNotificationStatus,
) -> std::io::Result<bool> {
    let target_id = message_id.to_string();
    let (updated, _) = update_in_checked(dir, move |items| {
        let Some(item) = items.iter_mut().find(|item| item.id == target_id) else {
            return (false, false);
        };
        if item.notification.as_ref() == Some(&notification) {
            return (false, false);
        }
        item.notification = Some(notification);
        (true, true)
    })?;
    Ok(updated)
}

const STALE_PENDING_NOTIFICATION_DETAIL: &str =
    "notification interrupted by server restart; delivery uncertain";
const PENDING_OWNER_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const PENDING_OWNER_PROBE_MAX_BYTES: usize = 64 * 1024;

/// Outcome of probing another named daemon's API socket for its live `boot_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BootProbe {
    /// Socket answered `ping` with this live per-process `boot_id`.
    Alive(String),
    /// Socket definitively has no listener (`NotFound` / `ConnectionRefused`).
    Dead,
    /// Probe timed out, hit a transient I/O or oversized response error, or the
    /// responder did not advertise `boot_id`. Must NOT mark pending jobs stale.
    Inconclusive,
}

/// Probe another named daemon's API socket for its live `boot_id` using the
/// lightweight, app-loop-independent `ping` RPC.
fn probe_daemon_instance_id(socket_path: &str) -> BootProbe {
    let client = crate::api::client::ApiClient::for_target(
        crate::api::client::ConnectionTarget::SocketPath(PathBuf::from(socket_path)),
    );
    let request = crate::api::schema::Request {
        id: format!("gram-reconcile:{}", new_id()),
        method: crate::api::schema::Method::Ping(crate::api::schema::PingParams::default()),
    };
    let stream = match client.open_proxy_request(&request) {
        Ok(stream) => stream,
        Err(crate::api::client::ProxyError::Connect(err))
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            return BootProbe::Dead;
        }
        Err(_) => return BootProbe::Inconclusive,
    };
    let Ok(line) = crate::api::client::ApiClient::read_proxy_response_bounded(
        stream,
        PENDING_OWNER_PROBE_MAX_BYTES,
        PENDING_OWNER_PROBE_TIMEOUT,
        None,
    ) else {
        return BootProbe::Inconclusive;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
        return BootProbe::Inconclusive;
    };
    match value
        .get("result")
        .and_then(|res| res.get("boot_id"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|id| !id.is_empty())
    {
        Some(boot_id) => BootProbe::Alive(boot_id.to_string()),
        None => BootProbe::Inconclusive,
    }
}

/// Decide whether a persisted `Pending` notification belongs to a dead or
/// superseded daemon instance and should be flipped to `Uncertain`.
///
/// Multiple named daemons share `config_dir` / `gram.json`, so starting daemon
/// B on another socket must NEVER clobber a live pending job owned by daemon A.
/// Ownership is verified by per-process `owner_instance_id` + app-loop-free
/// `ping` `boot_id` probe, NEVER by PID liveness alone (which breaks when the
/// OS reuses a crashed daemon's PID). An [`BootProbe::Inconclusive`] probe
/// leaves the pending status untouched.
fn pending_notification_is_stale(
    notification: &GramNotificationStatus,
    current_instance_id: &str,
    current_socket: Option<&str>,
    predecessor_pid: Option<u32>,
    probed_instances: &HashMap<String, BootProbe>,
) -> bool {
    if notification.status != GramNotificationState::Pending {
        return false;
    }
    let owner_instance = notification
        .owner_instance_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty());
    // Belongs to this running daemon process ONLY when the unique instance id
    // matches (a recycled PID with a different or missing instance id is stale).
    if owner_instance == Some(current_instance_id) {
        return false;
    }
    if predecessor_pid.is_some() && notification.owner_pid == predecessor_pid {
        return true;
    }
    let Some(owner_socket) = notification
        .owner_socket
        .as_deref()
        .map(str::trim)
        .filter(|sock| !sock.is_empty())
    else {
        return true;
    };
    if current_socket == Some(owner_socket) {
        return true;
    }
    match probed_instances.get(owner_socket) {
        Some(BootProbe::Dead) => true,
        Some(BootProbe::Alive(live_instance)) => {
            owner_instance.is_some_and(|expected| live_instance != expected)
        }
        // Inconclusive probe or socket appeared concurrently after peek: do not clobber.
        Some(BootProbe::Inconclusive) | None => false,
    }
}

pub(crate) fn reconcile_stale_pending_notifications_in_with(
    dir: &Path,
    now_ms: u64,
    current_instance_id: &str,
    current_socket: Option<&str>,
    predecessor_pid: Option<u32>,
    probe_socket_instance: impl Fn(&str) -> BootProbe,
) -> std::io::Result<usize> {
    let current_socket = current_socket.map(str::to_string);
    // Step 1: Peek under the lock to see if any Pending notifications exist
    // and collect foreign sockets to probe OUTSIDE `.gram.lock`.
    let (has_pending, foreign_sockets) = with_registry_lock_in(dir, || {
        let items = load_from_dir_strict(dir)?;
        let mut any_pending = false;
        let mut sockets = HashSet::new();
        for item in &items {
            if let Some(notification) = item.notification.as_ref() {
                if notification.status == GramNotificationState::Pending {
                    any_pending = true;
                    if notification.owner_instance_id.as_deref() != Some(current_instance_id) {
                        if let Some(sock) = notification
                            .owner_socket
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            if current_socket.as_deref() != Some(sock) {
                                sockets.insert(sock.to_string());
                            }
                        }
                    }
                }
            }
        }
        Ok((any_pending, sockets))
    })?;
    if !has_pending {
        return Ok(0);
    }

    // Step 2: Probe foreign daemon sockets without holding `.gram.lock`.
    let probed_instances: HashMap<String, BootProbe> = foreign_sockets
        .into_iter()
        .map(|sock| {
            let live = probe_socket_instance(&sock);
            (sock, live)
        })
        .collect();

    // Step 3: Re-acquire `.gram.lock` and flip confirmed stale Pending jobs
    // to `Uncertain`.
    let current_instance_id = current_instance_id.to_string();
    let (reconciled, _) = update_in_checked(dir, move |items| {
        let mut count = 0usize;
        for item in items.iter_mut() {
            if let Some(notification) = item.notification.as_mut() {
                if pending_notification_is_stale(
                    notification,
                    &current_instance_id,
                    current_socket.as_deref(),
                    predecessor_pid,
                    &probed_instances,
                ) {
                    notification.status = GramNotificationState::Uncertain;
                    notification.detail = Some(STALE_PENDING_NOTIFICATION_DETAIL.to_string());
                    notification.updated_unix_ms = now_ms;
                    notification.owner_pid = None;
                    notification.owner_socket = None;
                    notification.owner_instance_id = None;
                    count += 1;
                }
            }
        }
        (count, count > 0)
    })?;
    Ok(reconciled)
}

/// Flip any stale persisted `Pending` gram notifications to `Uncertain` once at
/// daemon startup or handoff import, since in-flight notification workers live
/// only in process memory and an interrupted delivery cannot be confirmed
/// failed. Leaves `Pending` items owned by another live named daemon untouched.
/// Rewrites `gram.json` atomically only when at least one stale `Pending` item
/// exists.
pub(crate) fn reconcile_stale_pending_notifications(
    predecessor_pid: Option<u32>,
) -> std::io::Result<usize> {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0);
    let current_socket = crate::api::socket_path().to_string_lossy().into_owned();
    reconcile_stale_pending_notifications_in_with(
        &config_base(),
        now_ms,
        crate::api::server_boot_id(),
        Some(&current_socket),
        predecessor_pid,
        probe_daemon_instance_id,
    )
}

pub(crate) fn try_load_in(dir: &Path) -> std::io::Result<Vec<GramItem>> {
    with_registry_lock_in(dir, || load_from_dir_strict(dir))
}

/// Load the store. Returns an empty vec on failure so a corrupt or missing file
/// never blocks reads; mutations still use strict reads under the lock.
pub fn load() -> Vec<GramItem> {
    let dir = config_base();
    match try_load_in(&dir) {
        Ok(items) => items,
        Err(err) => {
            warn!(path = %registry_path_in(&dir).display(), err = %err, "failed to load gram store");
            Vec::new()
        }
    }
}

fn load_from_path_strict(path: &Path) -> std::io::Result<Vec<GramItem>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    super::devices::restrict_to_owner(path);
    let content = std::fs::read_to_string(path)?;
    serde_json::from_str::<Vec<GramItem>>(&content)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_id_defaults_empty_for_legacy_records_and_skips_when_empty() {
        // A record written by an older daemon has no origin_id; strict load must
        // still decode it (empty), never fail. See issue #98.
        let legacy = r#"[{"id":"gram-1-2-3","direction":"agent_to_owner","from":"alpha","text":"hi","created_unix_ms":1}]"#;
        let items: Vec<GramItem> = serde_json::from_str(legacy).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].origin_id, "");

        // An empty origin_id is skip-serialized, so re-saving a legacy record does
        // not add a noisy empty field.
        let json = serde_json::to_string(&items[0]).unwrap();
        assert!(
            !json.contains("origin_id"),
            "unexpected origin_id in {json}"
        );

        // A populated origin_id round-trips.
        let mut stamped = items[0].clone();
        stamped.origin_id = "machine_deadbeef".to_string();
        let round: GramItem =
            serde_json::from_str(&serde_json::to_string(&stamped).unwrap()).unwrap();
        assert_eq!(round.origin_id, "machine_deadbeef");
    }

    fn item(id: &str, created: u64) -> GramItem {
        GramItem {
            expired_file: None,
            id: id.to_string(),
            direction: GramDirection::OwnerToAgent,
            from: "owner".to_string(),
            to: None,
            text: "hello".to_string(),
            grabbed_by: None,
            grabbed_unix_ms: None,
            created_unix_ms: created,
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
        }
    }

    fn unique_temp_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "herdr-gram-test-{}-{}-{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn new_id_is_unique_within_a_millisecond() {
        let a = new_id();
        let b = new_id();
        assert_ne!(a, b, "ids minted back-to-back must differ");
        assert!(a.starts_with("gram-"));
    }

    #[test]
    fn roundtrip_via_serde_preserves_fields() {
        let mut original = item("gram-1", 10);
        original.direction = GramDirection::AgentToOwner;
        original.from = "trend-scout".to_string();
        original.text = "digest ready".to_string();
        let json = serde_json::to_string(&[original.clone()]).unwrap();
        let loaded: Vec<GramItem> = serde_json::from_str(&json).unwrap();
        assert_eq!(loaded, vec![original]);
    }

    #[test]
    fn normalize_sorts_oldest_first_and_caps_count() {
        let mut items = vec![item("c", 30), item("a", 10), item("b", 20)];
        let _ = normalize(&mut items);
        assert_eq!(
            items.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
            vec!["a", "b", "c"]
        );

        let mut many: Vec<GramItem> = (0..(MAX_ITEMS + 5) as u64)
            .map(|n| item(&format!("id-{n}"), n))
            .collect();
        let _ = normalize(&mut many);
        assert_eq!(many.len(), MAX_ITEMS);
        assert_eq!(many.first().unwrap().created_unix_ms, 5);
    }

    #[test]
    fn normalize_enforces_total_byte_budget() {
        let big = "x".repeat(MAX_TEXT_BYTES);
        let mut items: Vec<GramItem> = (0..300u64)
            .map(|n| {
                let mut it = item(&format!("id-{n}"), n);
                it.text = big.clone();
                it
            })
            .collect();
        // 300 * 8 KiB = 2.4 MiB > 1 MiB budget; oldest dropped until under budget.
        let _ = normalize(&mut items);
        let total: usize = items.iter().map(|i| i.text.len()).sum();
        assert!(total <= MAX_TOTAL_TEXT_BYTES, "total {total} over budget");
        assert!(!items.is_empty());
        // Newest survive: the last id must still be present.
        assert_eq!(items.last().unwrap().id, "id-299");
    }

    fn file_of(size: u64) -> GramFile {
        GramFile {
            name: "f.bin".to_string(),
            size,
            mime: "application/octet-stream".to_string(),
            sha256: "0".repeat(64),
        }
    }

    #[test]
    fn normalize_expires_oldest_attachments_at_the_file_budget_and_keeps_messages() {
        // Six messages each holding a quarter-cap file = 1.5x the aggregate budget:
        // the two oldest files expire, every message stays.
        let quarter = MAX_TOTAL_FILE_BYTES / 4;
        let mut items: Vec<GramItem> = (0..6u64)
            .map(|n| {
                let mut it = item(&format!("id-{n}"), n);
                it.file = Some(file_of(quarter));
                it
            })
            .collect();
        let removed = normalize(&mut items);
        assert_eq!(items.len(), 6, "the file budget never drops a message");
        let total: u64 = items
            .iter()
            .filter_map(|i| i.file.as_ref().map(|f| f.size))
            .sum();
        assert!(
            total <= MAX_TOTAL_FILE_BYTES,
            "total {total} over file budget"
        );
        assert_eq!(
            removed,
            vec!["id-0".to_string(), "id-1".to_string()],
            "oldest files go first"
        );
        for expired in &items[..2] {
            assert!(expired.file.is_none());
            assert_eq!(
                expired.expired_file,
                Some(file_of(quarter)),
                "{} keeps its metadata",
                expired.id
            );
        }
        for kept in &items[2..] {
            assert_eq!(
                kept.file,
                Some(file_of(quarter)),
                "{} keeps its file",
                kept.id
            );
            assert!(kept.expired_file.is_none());
        }
    }

    #[test]
    fn normalize_keeps_text_history_when_large_uploads_fill_the_file_budget() {
        // 2026-10-14: a fortnight of text-only Grams, then an agent posted ~1 GB of zips.
        // Evicting whole messages dropped all the text before the zips (each frees no
        // file bytes). Now only the oldest zips expire.
        let mut items: Vec<GramItem> = (0..200u64).map(|n| item(&format!("text-{n}"), n)).collect();
        let zip = 60 * 1024 * 1024;
        items.extend((0..18u64).map(|n| {
            let mut it = item(&format!("zip-{n}"), 1_000 + n);
            it.file = Some(file_of(zip));
            it
        }));
        let removed = normalize(&mut items);
        assert_eq!(items.len(), 218, "no message is dropped");
        assert!(
            items.iter().filter(|i| i.id.starts_with("text-")).count() == 200,
            "the text history survives"
        );
        assert_eq!(
            removed,
            vec!["zip-0".to_string()],
            "only the oldest zip expires (18 x 60 MiB > 1 GiB)"
        );
        assert!(items
            .iter()
            .find(|i| i.id == "zip-0")
            .unwrap()
            .expired_file
            .is_some());
        assert!(items
            .iter()
            .find(|i| i.id == "zip-17")
            .unwrap()
            .file
            .is_some());
    }

    #[test]
    fn a_store_written_before_expired_file_loads_and_round_trips() {
        // Older builds never wrote `expired_file`; a record without it must load strictly,
        // and one with it must not be emitted by a store that never expired anything.
        let legacy = r#"[{"id":"a","direction":"agent_to_owner","from":"x","text":"hi","created_unix_ms":1}]"#;
        let items: Vec<GramItem> = serde_json::from_str(legacy).unwrap();
        assert!(items[0].expired_file.is_none());
        assert!(!serde_json::to_string(&items)
            .unwrap()
            .contains("expired_file"));
    }

    #[test]
    fn update_if_changed_skips_save_on_no_change() {
        let dir = unique_temp_dir("nochange");
        let path = registry_path_in(&dir);
        // Write a compact (non-canonical) file; any save rewrites it pretty.
        std::fs::write(&path, serde_json::to_string(&[item("x", 1)]).unwrap()).unwrap();
        let before = std::fs::read_to_string(&path).unwrap();

        // A no-op mutation must not rewrite the file.
        update_in_checked(&dir, |_items| ((), false)).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);

        // A real change rewrites it (to pretty JSON).
        update_in_checked(&dir, |items| {
            items[0].read_by_owner = true;
            ((), true)
        })
        .unwrap();
        assert_ne!(std::fs::read_to_string(&path).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_grabs_are_first_wins_on_disk() {
        let dir = unique_temp_dir("grab");
        let mut seed = item("shared", 1);
        seed.read_by_owner = true;
        append_in(&dir, seed).unwrap();

        fn try_claim(dir: &Path, who: &str) -> std::io::Result<bool> {
            let who = who.to_string();
            let (claimed, _) = update_in(dir, move |items| {
                match items.iter_mut().find(|item| item.id == "shared") {
                    Some(item) if item.grabbed_by.is_none() => {
                        item.grabbed_by = Some(who);
                        true
                    }
                    _ => false,
                }
            })?;
            Ok(claimed)
        }

        let d1 = dir.clone();
        let d2 = dir.clone();
        let h1 = std::thread::spawn(move || try_claim(&d1, "agent-a").unwrap());
        let h2 = std::thread::spawn(move || try_claim(&d2, "agent-b").unwrap());
        let r1 = h1.join().unwrap();
        let r2 = h2.join().unwrap();

        // Exactly one claim wins; the real lock + disk serialize the two.
        assert!(r1 ^ r2, "exactly one grab must win (a={r1}, b={r2})");
        let persisted = try_load_in(&dir).unwrap();
        assert_eq!(persisted.len(), 1);
        assert!(persisted[0].grabbed_by.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reply_and_notification_fields_are_backwards_compatible_and_round_trip() {
        let legacy = r#"[{"id":"gram-old","direction":"agent_to_owner","from":"alpha","text":"hi","created_unix_ms":1}]"#;
        let items: Vec<GramItem> = serde_json::from_str(legacy).unwrap();
        assert_eq!(items.len(), 1);
        assert!(items[0].relayed_pane_id.is_none());
        assert!(items[0].relayed_sender.is_none());
        assert!(items[0].reply_to.is_none());
        assert!(items[0].reply_preview.is_none());
        assert!(items[0].notification.is_none());

        let reserialized = serde_json::to_string(&items[0]).unwrap();
        for absent in [
            "relayed_pane_id",
            "relayed_sender",
            "reply_to",
            "reply_preview",
            "notification",
        ] {
            assert!(
                !reserialized.contains(absent),
                "legacy record should omit {absent}: {reserialized}"
            );
        }

        let mut reply = item("gram-reply", 2);
        reply.to = Some("alpha".into());
        reply.reply_to = Some("gram-old".into());
        reply.reply_preview = Some(GramReplyPreview {
            id: "gram-old".into(),
            from: "alpha".into(),
            text_excerpt: "hi".into(),
            has_file: true,
        });
        reply.notification = Some(GramNotificationStatus {
            status: GramNotificationState::DeliveredInbox,
            target: Some("alpha".into()),
            via: Some("gitmoot".into()),
            detail: Some("message 7".into()),
            updated_unix_ms: 99,
            owner_pid: None,
            owner_socket: None,
            owner_instance_id: None,
        });
        let round: GramItem =
            serde_json::from_str(&serde_json::to_string(&reply).unwrap()).unwrap();
        assert_eq!(round, reply);
    }

    #[test]
    fn update_notification_in_updates_status_atomically() {
        let dir = unique_temp_dir("notify-status");
        let mut msg = item("gram-1", 10);
        msg.notification = Some(GramNotificationStatus {
            status: GramNotificationState::Pending,
            target: Some("alpha".into()),
            via: None,
            detail: None,
            updated_unix_ms: 10,
            owner_pid: Some(std::process::id()),
            owner_socket: Some("/tmp/herdr-test.sock".into()),
            owner_instance_id: Some("boot-1".into()),
        });
        append_in(&dir, msg).unwrap();

        let delivered = GramNotificationStatus {
            status: GramNotificationState::DeliveredPrompt,
            target: Some("alpha".into()),
            via: Some("pane_prompt".into()),
            detail: None,
            updated_unix_ms: 20,
            owner_pid: None,
            owner_socket: None,
            owner_instance_id: None,
        };
        assert!(update_notification_in(&dir, "gram-1", delivered.clone()).unwrap());
        // Idempotent repeat does not report a change.
        assert!(!update_notification_in(&dir, "gram-1", delivered.clone()).unwrap());
        assert!(!update_notification_in(&dir, "missing", delivered.clone()).unwrap());

        let persisted = try_load_in(&dir).unwrap();
        assert_eq!(persisted[0].notification, Some(delivered));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_stale_pending_notifications_uses_instance_id_and_socket_probe_not_reused_pid() {
        let dir = unique_temp_dir("reconcile-stale-pending");
        let my_pid = std::process::id();
        let predecessor_pid = my_pid.wrapping_add(3000).max(3);
        let probe = |socket: &str| match socket {
            "/tmp/herdr-a.sock" => BootProbe::Alive("inst-live-a".to_string()),
            "/tmp/herdr-restarted.sock" => BootProbe::Alive("inst-new-after-restart".to_string()),
            "/tmp/herdr-slow.sock" => BootProbe::Inconclusive,
            _ => BootProbe::Dead,
        };

        // No file yet: returns 0 and does not create `gram.json`.
        assert_eq!(
            reconcile_stale_pending_notifications_in_with(
                &dir,
                500,
                "inst-current",
                Some("/tmp/herdr-b.sock"),
                None,
                probe,
            )
            .unwrap(),
            0
        );
        assert!(!registry_path_in(&dir).exists());

        // 1. Legacy pending record (no owner metadata) -> reconciled to Uncertain.
        let mut legacy_pending = item("gram-legacy-pending", 10);
        legacy_pending.notification = Some(GramNotificationStatus {
            status: GramNotificationState::Pending,
            target: Some("alpha".into()),
            via: None,
            detail: None,
            updated_unix_ms: 10,
            owner_pid: None,
            owner_socket: None,
            owner_instance_id: None,
        });
        // 2. Pending record owned by another live named daemon whose socket
        //    proves the SAME `owner_instance_id` -> PRESERVED.
        let mut live_other = item("gram-live-other", 15);
        live_other.notification = Some(GramNotificationStatus {
            status: GramNotificationState::Pending,
            target: Some("gamma".into()),
            via: None,
            detail: None,
            updated_unix_ms: 15,
            owner_pid: Some(99999),
            owner_socket: Some("/tmp/herdr-a.sock".into()),
            owner_instance_id: Some("inst-live-a".into()),
        });
        // 3. Pending record whose PID happens to be REUSED by THIS daemon
        //    (`owner_pid == my_pid`) OR another live process, but with an old
        //    `owner_instance_id` and dead socket -> MUST be reconciled!
        let mut reused_pid_same_proc = item("gram-reused-pid-self", 16);
        reused_pid_same_proc.notification = Some(GramNotificationStatus {
            status: GramNotificationState::Pending,
            target: Some("delta".into()),
            via: None,
            detail: None,
            updated_unix_ms: 16,
            owner_pid: Some(my_pid),
            owner_socket: Some("/tmp/herdr-dead.sock".into()),
            owner_instance_id: Some("inst-crashed-old".into()),
        });
        // 4. Pending record on another socket that restarted with a DIFFERENT
        //    instance id -> MUST be reconciled even though the socket responds!
        let mut restarted_other_sock = item("gram-restarted-other", 17);
        restarted_other_sock.notification = Some(GramNotificationStatus {
            status: GramNotificationState::Pending,
            target: Some("zeta".into()),
            via: None,
            detail: None,
            updated_unix_ms: 17,
            owner_pid: Some(my_pid),
            owner_socket: Some("/tmp/herdr-restarted.sock".into()),
            owner_instance_id: Some("inst-old-before-restart".into()),
        });
        // 5. Pending record owned by a still-exiting handoff predecessor -> reconciled.
        let mut handoff_prev = item("gram-handoff-prev", 18);
        handoff_prev.notification = Some(GramNotificationStatus {
            status: GramNotificationState::Pending,
            target: Some("epsilon".into()),
            via: None,
            detail: None,
            updated_unix_ms: 18,
            owner_pid: Some(predecessor_pid),
            owner_socket: Some("/tmp/herdr-b.sock".into()),
            owner_instance_id: Some("inst-predecessor".into()),
        });
        // 6. Pending record owned by THIS daemon (`owner_instance_id == inst-current`) -> PRESERVED.
        let mut own_live = item("gram-own-live", 19);
        own_live.notification = Some(GramNotificationStatus {
            status: GramNotificationState::Pending,
            target: Some("eta".into()),
            via: None,
            detail: None,
            updated_unix_ms: 19,
            owner_pid: Some(my_pid),
            owner_socket: Some("/tmp/herdr-b.sock".into()),
            owner_instance_id: Some("inst-current".into()),
        });
        // 6b. Pending record whose probe is `Inconclusive` (e.g. transient
        //     timeout / I/O error on a busy live daemon) -> PRESERVED untouched.
        let mut inconclusive_other = item("gram-inconclusive-other", 19);
        inconclusive_other.notification = Some(GramNotificationStatus {
            status: GramNotificationState::Pending,
            target: Some("theta".into()),
            via: None,
            detail: None,
            updated_unix_ms: 19,
            owner_pid: Some(99998),
            owner_socket: Some("/tmp/herdr-slow.sock".into()),
            owner_instance_id: Some("inst-slow-live".into()),
        });
        // 7. Already settled record -> untouched.
        let mut delivered = item("gram-delivered", 20);
        delivered.notification = Some(GramNotificationStatus {
            status: GramNotificationState::DeliveredPrompt,
            target: Some("beta".into()),
            via: Some("pane_prompt".into()),
            detail: None,
            updated_unix_ms: 20,
            owner_pid: None,
            owner_socket: None,
            owner_instance_id: None,
        });
        let plain = item("gram-plain", 30);
        append_in(&dir, legacy_pending).unwrap();
        append_in(&dir, live_other.clone()).unwrap();
        append_in(&dir, reused_pid_same_proc).unwrap();
        append_in(&dir, restarted_other_sock).unwrap();
        append_in(&dir, handoff_prev).unwrap();
        append_in(&dir, own_live.clone()).unwrap();
        append_in(&dir, inconclusive_other.clone()).unwrap();
        append_in(&dir, delivered.clone()).unwrap();
        append_in(&dir, plain).unwrap();

        assert_eq!(
            reconcile_stale_pending_notifications_in_with(
                &dir,
                999,
                "inst-current",
                Some("/tmp/herdr-b.sock"),
                Some(predecessor_pid),
                probe,
            )
            .unwrap(),
            4
        );
        let persisted = try_load_in(&dir).unwrap();
        for id in [
            "gram-legacy-pending",
            "gram-reused-pid-self",
            "gram-restarted-other",
            "gram-handoff-prev",
        ] {
            let notif = persisted
                .iter()
                .find(|item| item.id == id)
                .unwrap()
                .notification
                .as_ref()
                .unwrap();
            assert_eq!(notif.status, GramNotificationState::Uncertain, "{id}");
            assert_eq!(
                notif.detail.as_deref(),
                Some(STALE_PENDING_NOTIFICATION_DETAIL),
                "{id}"
            );
            assert_eq!(notif.updated_unix_ms, 999, "{id}");
            assert_eq!(notif.owner_pid, None, "{id}");
            assert_eq!(notif.owner_socket, None, "{id}");
            assert_eq!(notif.owner_instance_id, None, "{id}");
        }
        // Live other daemon's pending item and our own pending item must NOT be clobbered.
        let kept_live_other = persisted
            .iter()
            .find(|item| item.id == "gram-live-other")
            .unwrap();
        assert_eq!(kept_live_other.notification, live_other.notification);
        let kept_own = persisted
            .iter()
            .find(|item| item.id == "gram-own-live")
            .unwrap();
        assert_eq!(kept_own.notification, own_live.notification);
        let kept_inconclusive = persisted
            .iter()
            .find(|item| item.id == "gram-inconclusive-other")
            .unwrap();
        assert_eq!(
            kept_inconclusive.notification, inconclusive_other.notification,
            "inconclusive boot probe must NEVER rewrite a live daemon's pending status"
        );

        // Settled and non-notified items remain untouched.
        let kept_delivered = persisted
            .iter()
            .find(|item| item.id == "gram-delivered")
            .unwrap();
        assert_eq!(kept_delivered.notification, delivered.notification);
        let kept_plain = persisted
            .iter()
            .find(|item| item.id == "gram-plain")
            .unwrap();
        assert_eq!(kept_plain.notification, None);

        // Second run finds zero stale pending items and does not rewrite timestamps.
        assert_eq!(
            reconcile_stale_pending_notifications_in_with(
                &dir,
                1234,
                "inst-current",
                Some("/tmp/herdr-b.sock"),
                Some(predecessor_pid),
                probe,
            )
            .unwrap(),
            0
        );
        let persisted_again = try_load_in(&dir).unwrap();
        assert_eq!(
            persisted_again
                .iter()
                .find(|item| item.id == "gram-legacy-pending")
                .unwrap()
                .notification
                .as_ref()
                .unwrap()
                .updated_unix_ms,
            999
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mixed_version_old_writer_rewrite_preserves_owner_only_sentinel_and_reply_metadata() {
        let dir = unique_temp_dir("mixed-version-meta");
        let mut offline_reply = item("gram-offline-reply", 10);
        offline_reply.to = Some(OWNER_ONLY_TO_SENTINEL.to_string());
        offline_reply.reply_to = Some("gram-parent".into());
        offline_reply.reply_preview = Some(GramReplyPreview {
            id: "gram-parent".into(),
            from: "alpha".into(),
            text_excerpt: "hello".into(),
            has_file: false,
        });
        offline_reply.notification = Some(GramNotificationStatus {
            status: GramNotificationState::AgentOffline,
            target: Some("alpha".into()),
            via: None,
            detail: Some("originating pane is no longer running".into()),
            updated_unix_ms: 10,
            owner_pid: None,
            owner_socket: None,
            owner_instance_id: None,
        });
        let mut pinned_reply = item("gram-pinned-reply", 20);
        pinned_reply.to = Some("alpha".into());
        pinned_reply.reply_to = Some("gram-parent-2".into());
        pinned_reply.recipient_identity = Some(GramSender {
            terminal_id: "t_alpha".into(),
            agent: Some("claude".into()),
            session: None,
            agent_incarnation: Some("boot-1:1".into()),
        });
        let mut state_only_agent_gram = item("gram-state-only-sender", 30);
        state_only_agent_gram.direction = GramDirection::AgentToOwner;
        state_only_agent_gram.from = "gem".into();
        state_only_agent_gram.sender = Some(GramSender {
            terminal_id: "t_gem".into(),
            agent: Some("gemini".into()),
            session: None,
            agent_incarnation: Some("boot-1:t_gem:3".into()),
        });
        append_in(&dir, offline_reply.clone()).unwrap();
        append_in(&dir, pinned_reply.clone()).unwrap();
        append_in(&dir, state_only_agent_gram.clone()).unwrap();

        // Simulate an older named daemon reading `gram.json`, ignoring unknown
        // fields, appending a legacy record, and rewriting `gram.json` without
        // `reply_to`, `reply_preview`, `notification`, `recipient_identity`,
        // or nested `sender.agent_incarnation`.
        let raw = std::fs::read_to_string(registry_path_in(&dir)).unwrap();
        let mut old_records: Vec<serde_json::Value> = serde_json::from_str(&raw).unwrap();
        for rec in &mut old_records {
            let obj = rec.as_object_mut().unwrap();
            obj.remove("reply_to");
            obj.remove("reply_preview");
            obj.remove("notification");
            obj.remove("recipient_identity");
            obj.remove("relayed_pane_id");
            obj.remove("relayed_sender");
            if let Some(sender) = obj.get_mut("sender").and_then(|v| v.as_object_mut()) {
                sender.remove("agent_incarnation");
            }
        }
        // Old daemon sees `to: ""` for BOTH owner-only AND addressed pinned
        // replies: neither matches shared-queue (`to.is_none()`) nor matches
        // any real agent name like `"alpha"`.
        assert_eq!(old_records[0]["to"], serde_json::json!(""));
        assert_eq!(old_records[1]["to"], serde_json::json!(""));
        assert_ne!(old_records[1]["to"], serde_json::json!("alpha"));
        assert!(old_records[2]["sender"].get("agent_incarnation").is_none());
        std::fs::write(
            registry_path_in(&dir),
            serde_json::to_string_pretty(&old_records).unwrap(),
        )
        .unwrap();

        // Updated daemon reloads `gram.json` and hydrates full metadata,
        // `pinned_to` ("alpha"), AND `sender.agent_incarnation` from
        // `gram-meta.json`!
        let reloaded = try_load_in(&dir).unwrap();
        assert_eq!(reloaded[0], offline_reply);
        assert_eq!(reloaded[0].effective_to(), None);
        assert!(!reloaded[0].is_open_shared_queue());
        assert_eq!(reloaded[1], pinned_reply);
        assert_eq!(reloaded[1].effective_to(), Some("alpha"));
        assert_eq!(reloaded[2], state_only_agent_gram);
        assert_eq!(
            reloaded[2]
                .sender
                .as_ref()
                .and_then(|sender| sender.agent_incarnation.as_deref()),
            Some("boot-1:t_gem:3")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_sidecar_write_never_publishes_gram_row_and_shared_gram_skips_unchanged_sidecar() {
        let dir = unique_temp_dir("sidecar-atomic-commit");
        // Seed store with one pinned reply so `gram-meta.json` exists.
        let mut existing_reply = item("gram-existing-reply", 10);
        existing_reply.to = Some("alpha".into());
        existing_reply.reply_to = Some("gram-parent".into());
        existing_reply.recipient_identity = Some(GramSender {
            terminal_id: "t_alpha".into(),
            agent: Some("claude".into()),
            session: None,
            agent_incarnation: Some("boot-1:1".into()),
        });
        append_in(&dir, existing_reply.clone()).unwrap();
        assert!(meta_path_in(&dir).exists());

        // 1. Fault injection: sidecar write fails (simulating ENOSPC) while
        //    appending a new reply with metadata -> `gram.json` MUST NOT be
        //    modified, so no published row can point to a deleted attachment!
        let mut failed_reply = item("gram-failed-reply", 20);
        failed_reply.to = Some("alpha".into());
        failed_reply.reply_to = Some("gram-parent".into());
        failed_reply.recipient_identity = existing_reply.recipient_identity.clone();
        let err = update_in_checked_with_meta_writer(
            &dir,
            |items| {
                items.push(failed_reply);
                ((), true)
            },
            |_, _| Err(std::io::Error::other("simulated ENOSPC on gram-meta.json")),
        )
        .unwrap_err();
        assert!(err.to_string().contains("ENOSPC"));
        let after_fail = try_load_in(&dir).unwrap();
        assert_eq!(
            after_fail.len(),
            1,
            "failed sidecar write must not commit row to gram.json"
        );
        assert_eq!(after_fail[0].id, "gram-existing-reply");

        // 2. Ordinary shared Gram (no reply metadata) in a store that ALREADY
        //    contains reply metadata: sidecar is unchanged, so `gram-meta.json`
        //    is NOT touched and the append succeeds even if the sidecar writer
        //    would fail!
        let mut shared_with_file = item("gram-shared-with-file", 30);
        shared_with_file.file = Some(GramFile {
            name: "note.txt".into(),
            size: 4,
            mime: "text/plain".into(),
            sha256: "0".repeat(64),
        });
        let mut meta_writes = 0usize;
        update_in_checked_with_meta_writer(
            &dir,
            |items| {
                items.push(shared_with_file.clone());
                ((), true)
            },
            |_, _| {
                meta_writes += 1;
                Err(std::io::Error::other("sidecar must not be written"))
            },
        )
        .expect("ordinary shared gram must succeed without touching unchanged sidecar");
        assert_eq!(meta_writes, 0);
        let after_shared = try_load_in(&dir).unwrap();
        assert_eq!(after_shared.len(), 2);
        assert_eq!(after_shared[1].id, "gram-shared-with-file");
        assert_eq!(after_shared[0], existing_reply);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn gram_files_are_owner_only_after_save_and_repaired_on_load() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = unique_temp_dir("gram-modes");
        let mut post = item("gram-guest-1", 20);
        post.direction = GramDirection::OwnerToAgent;
        post.posted_by_guest_id = Some("guest-1".into());
        append_in(&dir, post).unwrap();

        let paths = [
            registry_path_in(&dir),
            auth_path_in(&dir),
            meta_path_in(&dir),
        ];
        let mode = |path: &PathBuf| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        for path in &paths[..2] {
            assert_eq!(mode(path), 0o600, "{}", path.display());
        }

        // Files left world-readable by an older daemon are narrowed by a read alone.
        std::fs::write(&paths[2], "{}").unwrap();
        for path in &paths {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        load_from_path_strict(&paths[0]).unwrap();
        load_auth_map_checked(&dir);
        load_meta_map_lenient(&dir);
        for path in &paths {
            assert_eq!(mode(path), 0o600, "{}", path.display());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// [26] P1: Authorization metadata (`sender_default_session`,
    /// `sender_agent_name`, `posted_by_guest_id`, `recipient_terminal_id`,
    /// `local_received_unix_ms`) lives in dedicated `gram-auth.json`, so an
    /// older named daemon decoding/rewriting `gram.json` without new fields
    /// and removing `gram-meta.json` cannot erase it.
    #[test]
    fn older_named_daemon_rewrite_preserves_gram_auth_sidecar() {
        let dir = unique_temp_dir("gram-auth-sidecar");

        let mut agent_msg = item("gram-agent-1", 10);
        agent_msg.direction = GramDirection::AgentToOwner;
        agent_msg.from = "custom-label".into();
        agent_msg.sender_default_session = Some(true);
        agent_msg.sender_agent_name = Some("shared-agent".into());
        agent_msg.local_received_unix_ms = Some(100);

        let mut guest_post = item("gram-guest-1", 20);
        guest_post.direction = GramDirection::OwnerToAgent;
        guest_post.from = "alice (via HerdrUp)".into();
        guest_post.to = Some("shared-agent".into());
        guest_post.posted_by_guest_id = Some("guest-folder-1".into());
        guest_post.recipient_terminal_id = Some("term-shared".into());

        append_in(&dir, agent_msg.clone()).unwrap();
        append_in(&dir, guest_post.clone()).unwrap();
        assert!(auth_path_in(&dir).exists(), "gram-auth.json must exist");

        // Simulate an older named daemon rewriting `gram.json` without any of
        // the new fields AND removing `gram-meta.json` (which has no legacy fields).
        let mut raw: Vec<serde_json::Value> =
            serde_json::from_str(&std::fs::read_to_string(registry_path_in(&dir)).unwrap())
                .unwrap();
        for row in &mut raw {
            let obj = row.as_object_mut().unwrap();
            obj.remove("sender_default_session");
            obj.remove("sender_agent_name");
            obj.remove("posted_by_guest_id");
            obj.remove("recipient_terminal_id");
            obj.remove("local_received_unix_ms");
        }
        save_json_to_path(&registry_path_in(&dir), &raw).unwrap();
        let _ = std::fs::remove_file(meta_path_in(&dir));

        // Upgraded daemon reloads and re-hydrates ALL auth metadata from `gram-auth.json`.
        let reloaded = try_load_in(&dir).unwrap();
        assert_eq!(reloaded.len(), 2);
        assert_eq!(reloaded[0].sender_default_session, Some(true));
        assert_eq!(
            reloaded[0].sender_agent_name.as_deref(),
            Some("shared-agent")
        );
        assert_eq!(reloaded[0].local_received_unix_ms, Some(100));
        assert_eq!(
            reloaded[1].posted_by_guest_id.as_deref(),
            Some("guest-folder-1")
        );
        assert_eq!(
            reloaded[1].recipient_terminal_id.as_deref(),
            Some("term-shared")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// [13] P2: A transient/unreadable `gram-auth.json` must NEVER be treated
    /// as an empty map and overwritten or unlinked by a subsequent write.
    #[test]
    fn unreadable_gram_auth_sidecar_is_never_clobbered_or_unlinked() {
        let dir = unique_temp_dir("gram-auth-unreadable");
        let mut guest_post = item("g-post-1", 10);
        guest_post.direction = GramDirection::OwnerToAgent;
        guest_post.to = Some("alpha".into());
        guest_post.posted_by_guest_id = Some("guest-1".into());
        guest_post.recipient_terminal_id = Some("t-1".into());
        update_in_checked(&dir, |items| {
            items.push(guest_post);
            ((), true)
        })
        .unwrap();
        assert!(auth_path_in(&dir).exists());

        // Simulate older named daemon stripping inline auth fields from `gram.json`.
        let raw = std::fs::read_to_string(registry_path_in(&dir)).unwrap();
        let mut rows: Vec<serde_json::Value> = serde_json::from_str(&raw).unwrap();
        for row in &mut rows {
            let obj = row.as_object_mut().unwrap();
            obj.remove("posted_by_guest_id");
            obj.remove("recipient_terminal_id");
        }
        std::fs::write(
            registry_path_in(&dir),
            serde_json::to_string_pretty(&rows).unwrap(),
        )
        .unwrap();

        // Corrupt/damage `gram-auth.json` so reading it fails (not NotFound).
        let sentinel = b"{unreadable-transient-sidecar";
        std::fs::write(auth_path_in(&dir), sentinel).unwrap();

        // 1. An unrelated write (no new auth fields) succeeds without unlinking
        //    or overwriting `gram-auth.json`.
        let plain = item("g-plain-2", 20);
        update_in_checked(&dir, |items| {
            items.push(plain);
            ((), true)
        })
        .expect("unrelated write must not fail");
        assert_eq!(
            std::fs::read(auth_path_in(&dir)).unwrap(),
            sentinel,
            "unrelated write must preserve unreadable gram-auth.json intact"
        );

        // 2. A write that DOES carry auth metadata must fail closed instead of
        //    clobbering the unreadable sidecar.
        let mut new_auth_item = item("g-post-3", 30);
        new_auth_item.direction = GramDirection::OwnerToAgent;
        new_auth_item.posted_by_guest_id = Some("guest-2".into());
        let err = update_in_checked(&dir, |items| {
            items.push(new_auth_item);
            ((), true)
        });
        assert!(
            err.is_err(),
            "write requiring gram-auth.json update must fail closed when sidecar is unreadable"
        );
        assert_eq!(
            std::fs::read(auth_path_in(&dir)).unwrap(),
            sentinel,
            "failed auth write must leave unreadable gram-auth.json untouched"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// [7] P1: Bound guest posts (`recipient_occupant` / `recipient_terminal_id`)
    /// MUST mask `to` to `OWNER_ONLY_TO_SENTINEL` (`""`) on disk in `gram.json`
    /// so an older named daemon cannot match them by reusable display name,
    /// while upgraded daemons restore `to` from `gram-auth.json` / inline
    /// `bound_to`, and fail closed if an older daemon strips bindings while
    /// `gram-auth.json` is unreadable.
    #[test]
    fn bound_guest_post_masks_to_on_disk_and_restores_for_upgraded_readers() {
        let dir = unique_temp_dir("bound-guest-disk-mask");
        let mut bound = item("g-bound-1", 10);
        bound.direction = GramDirection::OwnerToAgent;
        bound.from = "alice (via HerdrUp)".into();
        bound.to = Some("shared-agent".into());
        bound.posted_by_guest_id = Some("guest-1".into());
        bound.recipient_terminal_id = Some("t-shared".into());
        bound.recipient_occupant = Some(GramSender {
            terminal_id: "t-shared".into(),
            agent: Some("claude".into()),
            session: None,
            agent_incarnation: Some("boot:1".into()),
        });
        append_in(&dir, bound).unwrap();

        // Raw `gram.json` MUST mask `to` to `""` so older daemons cannot match `"shared-agent"`.
        let raw: Vec<serde_json::Value> =
            serde_json::from_str(&std::fs::read_to_string(registry_path_in(&dir)).unwrap())
                .unwrap();
        assert_eq!(raw[0]["to"], OWNER_ONLY_TO_SENTINEL);
        assert_eq!(raw[0]["bound_to"], "shared-agent");

        // Upgraded daemon restores `to == Some("shared-agent")` and clears in-memory `bound_to`.
        let loaded = try_load_in(&dir).unwrap();
        assert_eq!(loaded[0].to.as_deref(), Some("shared-agent"));
        assert_eq!(loaded[0].bound_to, None);
        assert_eq!(loaded[0].recipient_terminal_id.as_deref(), Some("t-shared"));

        // Older daemon rewrites `gram.json`, dropping unknown fields (`bound_to`,
        // `recipient_occupant`, `recipient_terminal_id`) while preserving `to: ""`.
        let mut stripped = raw.clone();
        for obj in stripped
            .iter_mut()
            .filter_map(serde_json::Value::as_object_mut)
        {
            obj.remove("bound_to");
            obj.remove("recipient_occupant");
            obj.remove("recipient_terminal_id");
            obj.remove("posted_by_guest_id");
        }
        save_json_to_path(&registry_path_in(&dir), &stripped).unwrap();

        // With healthy `gram-auth.json`, upgraded daemon restores binding AND display `to`.
        let restored = try_load_in(&dir).unwrap();
        assert_eq!(restored[0].to.as_deref(), Some("shared-agent"));
        assert_eq!(
            restored[0].recipient_terminal_id.as_deref(),
            Some("t-shared")
        );

        // If `gram-auth.json` is ALSO unreadable after older daemon stripped bindings,
        // `effective_to()` is `None` (fails closed, never falls back to name-matching).
        std::fs::write(auth_path_in(&dir), b"{damaged").unwrap();
        let failed_closed = try_load_in(&dir).unwrap();
        assert_eq!(failed_closed[0].effective_to(), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// [18] P2: When `gram-auth.json` is unreadable AND a surviving row in
    /// `gram.json` still has inline auth metadata, an unrelated mutation that
    /// does not add or modify auth metadata (such as `mark_read`) MUST succeed
    /// while leaving both inline auth metadata and the unreadable sidecar intact.
    #[test]
    fn unreadable_gram_auth_allows_mark_read_with_surviving_inline_auth() {
        let dir = unique_temp_dir("gram-auth-unreadable-mark-read");
        let mut bound = item("g-bound-surviving", 10);
        bound.direction = GramDirection::OwnerToAgent;
        bound.from = "alice (via HerdrUp)".into();
        bound.to = Some("alpha".into());
        bound.posted_by_guest_id = Some("guest-1".into());
        bound.recipient_terminal_id = Some("t-1".into());
        append_in(&dir, bound).unwrap();

        let mut unread_agent = item("g-agent-unread", 20);
        unread_agent.direction = GramDirection::AgentToOwner;
        unread_agent.from = "beta".into();
        unread_agent.read_by_owner = false;
        append_in(&dir, unread_agent).unwrap();

        // Corrupt `gram-auth.json` while `g-bound-surviving` STILL carries inline auth in `gram.json`.
        let sentinel = b"{unreadable-sidecar";
        std::fs::write(auth_path_in(&dir), sentinel).unwrap();

        // Marking `g-agent-unread` read does NOT add or modify any auth metadata -> MUST succeed!
        let (marked, _) = update_in_checked(&dir, |items| {
            let mut changed = false;
            for item in items.iter_mut() {
                if item.id == "g-agent-unread" && !item.read_by_owner {
                    item.read_by_owner = true;
                    changed = true;
                }
            }
            (changed, changed)
        })
        .expect("mark_read on unrelated row must succeed despite unreadable gram-auth.json");
        assert!(marked);
        assert_eq!(
            std::fs::read(auth_path_in(&dir)).unwrap(),
            sentinel,
            "unreadable gram-auth.json must stay untouched"
        );
        let reloaded = try_load_in(&dir).unwrap();
        assert!(
            reloaded
                .iter()
                .find(|i| i.id == "g-agent-unread")
                .unwrap()
                .read_by_owner
        );
        let surviving = reloaded
            .iter()
            .find(|i| i.id == "g-bound-surviving")
            .unwrap();
        assert_eq!(surviving.posted_by_guest_id.as_deref(), Some("guest-1"));
        assert_eq!(surviving.to.as_deref(), Some("alpha"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
