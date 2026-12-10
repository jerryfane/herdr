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

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use tracing::warn;

const GRAM_LOCK_FILE: &str = ".gram.lock";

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
    /// Persisted only (never exposed on the wire) so another named daemon
    /// sharing `config_dir` does not mark a live daemon's in-flight job as
    /// failed on startup. Cleared once settled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_pid: Option<u32>,
    /// API socket path of the daemon instance that queued a `Pending`
    /// notification. Persisted only (never exposed on the wire) so a restart
    /// or handoff of the SAME named daemon reconciles its predecessor's
    /// pending jobs even if the PID was recycled or is still exiting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_socket: Option<String>,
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
    /// ID of the Gram message this post replies to, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    /// Snapshot of the replied-to message taken when this reply was posted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_preview: Option<GramReplyPreview>,
    /// Delivery status of the agent notification triggered by this post.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification: Option<GramNotificationStatus>,
}

/// Who sent a local agent's gram: its terminal's public id, the agent kind
/// running there at the time (for example `claude`), and the harness session
/// this machine saw it run then.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GramSender {
    pub terminal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// Recorded by this machine when the agent sent the Gram, never taken
    /// from a coordinator. `None` for older Grams, or when the session
    /// changed while a relayed Gram was in flight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<crate::api::schema::AgentSessionInfo>,
}

impl GramItem {
    /// A shared, still-open queue item any agent may claim.
    fn is_open_shared_queue(&self) -> bool {
        self.direction == GramDirection::OwnerToAgent
            && self.to.is_none()
            && self.grabbed_by.is_none()
            && self.reply_to.is_none()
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

fn save_json_to_path<T: serde::Serialize + ?Sized>(path: &Path, value: &T) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(value)?;
    let tmp_path = path.with_extension("json.tmp");
    std::fs::write(&tmp_path, json)?;
    #[cfg(windows)]
    if path.exists() {
        if let Err(err) = std::fs::remove_file(path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Read-modify-write the store under the lock in `dir`. The mutation returns its
/// result plus a `changed` flag; the list is normalized and rewritten only when
/// `changed`, so a no-op (a lost grab race, a redundant mark-read) does not
/// rewrite the file or evict messages via the caps. Tests pass a temp dir to
/// exercise the real lock + disk.
fn update_in_checked<T>(
    dir: &Path,
    mutation: impl FnOnce(&mut Vec<GramItem>) -> (T, bool),
) -> std::io::Result<(T, Vec<GramItem>)> {
    with_registry_lock_in(dir, || {
        let path = registry_path_in(dir);
        let mut items = load_from_path_strict(&path)?;
        let ids_before: HashSet<String> = items.iter().map(|item| item.id.clone()).collect();
        let held_before = attachment_hashes(&items);
        let (result, changed) = mutation(&mut items);
        if changed {
            let mut files_to_remove: HashSet<String> = normalize(&mut items).into_iter().collect();
            save_json_to_path(&path, &items)?;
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

fn append_in(dir: &Path, item: GramItem) -> std::io::Result<Vec<GramItem>> {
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

const STALE_PENDING_NOTIFICATION_DETAIL: &str = "notification interrupted by server restart";

/// Decide whether a persisted `Pending` notification belongs to a dead or
/// superseded daemon instance and should be flipped to `Failed`.
///
/// Multiple named daemons share `config_dir` / `gram.json`, so starting daemon
/// B on another socket must NEVER clobber a live pending job owned by daemon A.
fn pending_notification_is_stale(
    notification: &GramNotificationStatus,
    current_pid: u32,
    current_socket: Option<&str>,
    predecessor_pid: Option<u32>,
    is_pid_alive: &impl Fn(u32) -> bool,
) -> bool {
    if notification.status != GramNotificationState::Pending {
        return false;
    }
    let Some(owner_pid) = notification.owner_pid else {
        // Legacy pending record without an owner tag: treat as stale.
        return true;
    };
    if owner_pid == current_pid {
        return false;
    }
    if predecessor_pid == Some(owner_pid) {
        return true;
    }
    if let (Some(current), Some(owner_socket)) =
        (current_socket, notification.owner_socket.as_deref())
    {
        if current == owner_socket {
            return true;
        }
    }
    !is_pid_alive(owner_pid)
}

pub(crate) fn reconcile_stale_pending_notifications_in_with(
    dir: &Path,
    now_ms: u64,
    current_pid: u32,
    current_socket: Option<&str>,
    predecessor_pid: Option<u32>,
    is_pid_alive: impl Fn(u32) -> bool,
) -> std::io::Result<usize> {
    let current_socket = current_socket.map(str::to_string);
    let (reconciled, _) = update_in_checked(dir, move |items| {
        let mut count = 0usize;
        for item in items.iter_mut() {
            if let Some(notification) = item.notification.as_mut() {
                if pending_notification_is_stale(
                    notification,
                    current_pid,
                    current_socket.as_deref(),
                    predecessor_pid,
                    &is_pid_alive,
                ) {
                    notification.status = GramNotificationState::Failed;
                    notification.detail = Some(STALE_PENDING_NOTIFICATION_DETAIL.to_string());
                    notification.updated_unix_ms = now_ms;
                    notification.owner_pid = None;
                    notification.owner_socket = None;
                    count += 1;
                }
            }
        }
        (count, count > 0)
    })?;
    Ok(reconciled)
}

/// Flip any stale persisted `Pending` gram notifications to `Failed` once at
/// daemon startup or handoff import, since in-flight notification workers live
/// only in process memory. Leaves `Pending` items owned by another live named
/// daemon untouched. Rewrites `gram.json` atomically only when at least one
/// stale `Pending` item exists.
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
        std::process::id(),
        Some(&current_socket),
        predecessor_pid,
        crate::platform::process_exists,
    )
}

fn try_load_in(dir: &Path) -> std::io::Result<Vec<GramItem>> {
    with_registry_lock_in(dir, || load_from_path_strict(&registry_path_in(dir)))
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
            reply_to: None,
            reply_preview: None,
            notification: None,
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
    fn reconcile_stale_pending_notifications_preserves_other_live_daemon_and_flips_stale() {
        let dir = unique_temp_dir("reconcile-stale-pending");
        let my_pid = std::process::id();
        let other_live_pid = my_pid.wrapping_add(1000).max(1);
        let dead_pid = my_pid.wrapping_add(2000).max(2);
        let predecessor_pid = my_pid.wrapping_add(3000).max(3);
        let is_alive =
            move |pid: u32| pid == other_live_pid || pid == predecessor_pid || pid == my_pid;

        // No file yet: returns 0 and does not create `gram.json`.
        assert_eq!(
            reconcile_stale_pending_notifications_in_with(
                &dir,
                500,
                my_pid,
                Some("/tmp/herdr-b.sock"),
                None,
                is_alive,
            )
            .unwrap(),
            0
        );
        assert!(!registry_path_in(&dir).exists());

        // 1. Legacy pending record (no owner_pid) -> reconciled.
        let mut legacy_pending = item("gram-legacy-pending", 10);
        legacy_pending.notification = Some(GramNotificationStatus {
            status: GramNotificationState::Pending,
            target: Some("alpha".into()),
            via: None,
            detail: None,
            updated_unix_ms: 10,
            owner_pid: None,
            owner_socket: None,
        });
        // 2. Pending record owned by another live named daemon on a different socket -> PRESERVED.
        let mut live_other = item("gram-live-other", 15);
        live_other.notification = Some(GramNotificationStatus {
            status: GramNotificationState::Pending,
            target: Some("gamma".into()),
            via: None,
            detail: None,
            updated_unix_ms: 15,
            owner_pid: Some(other_live_pid),
            owner_socket: Some("/tmp/herdr-a.sock".into()),
        });
        // 3. Pending record owned by a dead daemon -> reconciled.
        let mut dead_other = item("gram-dead-other", 16);
        dead_other.notification = Some(GramNotificationStatus {
            status: GramNotificationState::Pending,
            target: Some("delta".into()),
            via: None,
            detail: None,
            updated_unix_ms: 16,
            owner_pid: Some(dead_pid),
            owner_socket: Some("/tmp/herdr-c.sock".into()),
        });
        // 4. Pending record owned by a still-exiting handoff predecessor on the same socket -> reconciled.
        let mut handoff_prev = item("gram-handoff-prev", 17);
        handoff_prev.notification = Some(GramNotificationStatus {
            status: GramNotificationState::Pending,
            target: Some("epsilon".into()),
            via: None,
            detail: None,
            updated_unix_ms: 17,
            owner_pid: Some(predecessor_pid),
            owner_socket: Some("/tmp/herdr-b.sock".into()),
        });
        // 5. Already settled record -> untouched.
        let mut delivered = item("gram-delivered", 20);
        delivered.notification = Some(GramNotificationStatus {
            status: GramNotificationState::DeliveredPrompt,
            target: Some("beta".into()),
            via: Some("pane_prompt".into()),
            detail: None,
            updated_unix_ms: 20,
            owner_pid: None,
            owner_socket: None,
        });
        let plain = item("gram-plain", 30);
        append_in(&dir, legacy_pending).unwrap();
        append_in(&dir, live_other.clone()).unwrap();
        append_in(&dir, dead_other).unwrap();
        append_in(&dir, handoff_prev).unwrap();
        append_in(&dir, delivered.clone()).unwrap();
        append_in(&dir, plain).unwrap();

        assert_eq!(
            reconcile_stale_pending_notifications_in_with(
                &dir,
                999,
                my_pid,
                Some("/tmp/herdr-b.sock"),
                Some(predecessor_pid),
                is_alive,
            )
            .unwrap(),
            3
        );
        let persisted = try_load_in(&dir).unwrap();
        for id in [
            "gram-legacy-pending",
            "gram-dead-other",
            "gram-handoff-prev",
        ] {
            let notif = persisted
                .iter()
                .find(|item| item.id == id)
                .unwrap()
                .notification
                .as_ref()
                .unwrap();
            assert_eq!(notif.status, GramNotificationState::Failed, "{id}");
            assert_eq!(
                notif.detail.as_deref(),
                Some(STALE_PENDING_NOTIFICATION_DETAIL),
                "{id}"
            );
            assert_eq!(notif.updated_unix_ms, 999, "{id}");
            assert_eq!(notif.owner_pid, None, "{id}");
            assert_eq!(notif.owner_socket, None, "{id}");
        }
        // Live other daemon's pending item must NOT be clobbered.
        let kept_live_other = persisted
            .iter()
            .find(|item| item.id == "gram-live-other")
            .unwrap();
        assert_eq!(kept_live_other.notification, live_other.notification);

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
                my_pid,
                Some("/tmp/herdr-b.sock"),
                Some(predecessor_pid),
                is_alive,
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

        // Real OS check: an item owned by our own live PID on another socket is
        // preserved when another daemon PID starts up using `process_exists`.
        let real_dir = unique_temp_dir("reconcile-real-live-pid");
        let mut real_live = item("gram-real-live", 40);
        real_live.notification = Some(GramNotificationStatus {
            status: GramNotificationState::Pending,
            target: Some("live".into()),
            via: None,
            detail: None,
            updated_unix_ms: 40,
            owner_pid: Some(std::process::id()),
            owner_socket: Some("/tmp/herdr-live-a.sock".into()),
        });
        append_in(&real_dir, real_live.clone()).unwrap();
        assert_eq!(
            reconcile_stale_pending_notifications_in_with(
                &real_dir,
                2000,
                std::process::id().wrapping_add(99999),
                Some("/tmp/herdr-live-b.sock"),
                None,
                crate::platform::process_exists,
            )
            .unwrap(),
            0
        );
        let after_real = try_load_in(&real_dir).unwrap();
        assert_eq!(
            after_real
                .iter()
                .find(|item| item.id == "gram-real-live")
                .unwrap()
                .notification,
            real_live.notification
        );
        let _ = std::fs::remove_dir_all(&real_dir);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
