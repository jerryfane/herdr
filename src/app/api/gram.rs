//! Gram message handlers: the owner<->agent channel surfaced in the app.
//!
//! `gram.send` (agent->owner, push-notified), `gram.post` (owner->agent, shared
//! queue or direct), `gram.list` (audience inferred from the caller pane),
//! `gram.grab` (first-wins claim of a shared item), and `gram.mark_read`.
//!
//! Identity and its guarantees. There is no per-connection identity, so the
//! caller passes its `HERDR_PANE_ID` as `caller_pane_id` and the server resolves
//! it (see [`App::caller_identity`]) to a single label: the agent's **name** when
//! one is set, else the pane's public id. The agent name is the durable choice —
//! it is persisted in the session snapshot and restored across a restart or a
//! live-handoff (the deploy path), which the terminal id is not. It is, however,
//! a NAME: renaming or clearing an agent, moving an unnamed pane between
//! workspaces, or reusing a freed name changes or transfers the identity, and a
//! message or claim is attributed to the identity at the moment it was written.
//! That is deliberate name-semantics, not a safety property: **the grab is
//! first-wins atomic at the storage layer regardless of identity, so no two
//! agents can ever claim the same item.** Identity affects only which items a
//! caller sees as "mine" in the agent view. A durable, immutable, non-reusable
//! identity is tracked as a follow-up.
//!
//! The owner's app sends no `caller_pane_id` (owner view = everything); a
//! `caller_pane_id` that names no live pane is an error, not a silent
//! fall-through to the owner view. Sender/owner attribution is advisory, not
//! authenticated — the trust domain is already flat. On local `gram.send`,
//! `caller_pane_id` is accepted from any local API caller (not bound to the
//! connecting peer), so a local process can supply a granted agent's pane id
//! (and `from` name) to stamp `GramItem::sender` and produce a guest-visible
//! Gram. On the coordinator side, relayed (`gram.relay`) sends cannot stamp
//! `GramItem::sender` because the relay path stores `sender: None` on the
//! coordinator's `GramItem`; on the sending daemon, however, a local
//! `caller_pane_id` can still produce a local guest-visible mirror bound to
//! that local pane.
//!
//! The `gram.delete` and `gram.get_file` audience checks carry the same caveat:
//! an agent that supplies its caller pane may only delete or download a message
//! it can see, but "owner" is simply the ABSENCE of a caller pane, so a local
//! caller that omits it acts with owner authority. This is COOPERATIVE FILTERING
//! within a flat trust domain — every local process can already read `gram.json`
//! and the blob files directly — not authenticated isolation, and it must not be
//! relied on to hide a secret from a determined co-resident agent. A
//! capability-bound identity that would make it a real boundary is the
//! durable-identity follow-up (issue #49).

use std::collections::VecDeque;
use std::sync::mpsc::Sender;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use base64::Engine as _;

use super::gram_notify::{self, GramNotifyJob, NotifyRoute, PendingNotifyTarget};
use super::responses::{encode_error, encode_error_body, encode_success};
use crate::api::schema::{
    ErrorBody, GramDeleteParams, GramDirection, GramFileInfo, GramFileUpload,
    GramGetFileChunkParams, GramGetFileParams, GramGrabParams, GramListParams, GramMarkReadParams,
    GramMessageInfo, GramNotificationState, GramNotificationStatus, GramPostParams,
    GramReplyPreview, GramSendParams, GramUploadChunkParams, GramUploadDiscardParams,
    GramUploadStreamParams, Method, OccupantIdentity, Request, ResponseResult,
};
#[cfg(unix)]
use crate::api::schema::{GramRelayCall, GramRelayParams};
use crate::app::App;
use crate::persist::gram::{
    new_id, GramDirection as StoredDirection, GramFile, GramItem,
    GramNotificationState as StoredNotificationState,
    GramNotificationStatus as StoredNotificationStatus, GramReplyPreview as StoredReplyPreview,
    MAX_LABEL_BYTES, MAX_MIME_BYTES, MAX_TEXT_BYTES,
};

/// Bounds concurrent full-attachment `gram.get_file` materializations so
/// simultaneous large downloads (up to 100 MiB each) do not spike memory
/// while still keeping disk/base64 work off the single-threaded app loop.
const MAX_CONCURRENT_FULL_GRAM_DOWNLOADS: usize = 4;
const MAX_QUEUED_FULL_GRAM_DOWNLOADS: usize = 64;

/// Bounds concurrent thumbnail reader threads so a held `.gram.lock` cannot
/// accumulate unbounded OS threads before requests reach
/// `gram_thumbnail::RENDERER` admission.
const MAX_CONCURRENT_GRAM_THUMBNAILS: usize = 4;
const MAX_QUEUED_GRAM_THUMBNAILS: usize = crate::gram_thumbnail::MAX_WAITING;

struct FullDownloadJob {
    id: String,
    reply: Sender<String>,
    work: Box<dyn FnOnce() -> String + Send + 'static>,
}

struct FullDownloadPoolState {
    active_workers: usize,
    queue: VecDeque<FullDownloadJob>,
}

struct FullDownloadPool {
    thread_name: &'static str,
    max_workers: usize,
    max_queued: usize,
    spawn_fn: fn(&Arc<Self>) -> std::io::Result<()>,
    state: Mutex<FullDownloadPoolState>,
}

#[derive(Debug)]
enum FullDownloadSubmitError {
    Busy,
    Spawn(std::io::Error),
}

fn fail_stranded_download_jobs(jobs: VecDeque<FullDownloadJob>, err: &std::io::Error) {
    for job in jobs {
        let _ = job.reply.send(encode_error(
            job.id,
            "gram_file_error",
            format!("could not start the file reader: {err}"),
        ));
    }
}

struct FullDownloadWorkerGuard {
    pool: Arc<FullDownloadPool>,
    finished_normally: bool,
}

impl Drop for FullDownloadWorkerGuard {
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
            if let Err(err) = (self.pool.spawn_fn)(&self.pool) {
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
                fail_stranded_download_jobs(stranded, &err);
            }
        }
    }
}

impl FullDownloadPool {
    fn new(thread_name: &'static str, max_workers: usize, max_queued: usize) -> Arc<Self> {
        Self::with_spawner(
            thread_name,
            max_workers,
            max_queued,
            Self::spawn_worker_thread,
        )
    }

    fn with_spawner(
        thread_name: &'static str,
        max_workers: usize,
        max_queued: usize,
        spawn_fn: fn(&Arc<Self>) -> std::io::Result<()>,
    ) -> Arc<Self> {
        Arc::new(Self {
            thread_name,
            max_workers: max_workers.max(1),
            max_queued: max_queued.max(1),
            spawn_fn,
            state: Mutex::new(FullDownloadPoolState {
                active_workers: 0,
                queue: VecDeque::new(),
            }),
        })
    }

    #[cfg(test)]
    fn stats_for_test(&self) -> (usize, usize) {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        (state.active_workers, state.queue.len())
    }

    fn submit(self: &Arc<Self>, job: FullDownloadJob) -> Result<(), FullDownloadSubmitError> {
        let should_spawn = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.queue.len() >= self.max_queued {
                return Err(FullDownloadSubmitError::Busy);
            }
            state.queue.push_back(job);
            if state.active_workers < self.max_workers {
                state.active_workers += 1;
                true
            } else {
                false
            }
        };
        if should_spawn {
            if let Err(err) = (self.spawn_fn)(self) {
                let (no_workers_left, stranded) = {
                    let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    state.active_workers = state.active_workers.saturating_sub(1);
                    if state.active_workers == 0 {
                        let _ = state.queue.pop_back();
                        (true, std::mem::take(&mut state.queue))
                    } else {
                        (false, VecDeque::new())
                    }
                };
                fail_stranded_download_jobs(stranded, &err);
                if no_workers_left {
                    return Err(FullDownloadSubmitError::Spawn(err));
                }
            }
        }
        Ok(())
    }

    fn spawn_worker_thread(self: &Arc<Self>) -> std::io::Result<()> {
        let pool = Arc::clone(self);
        crate::thread_spawn::spawn_named(self.thread_name, move || {
            let mut guard = FullDownloadWorkerGuard {
                pool: Arc::clone(&pool),
                finished_normally: false,
            };
            loop {
                let next_job = {
                    let mut state = pool.state.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(job) = state.queue.pop_front() {
                        Some(job)
                    } else {
                        state.active_workers = state.active_workers.saturating_sub(1);
                        guard.finished_normally = true;
                        None
                    }
                };
                let Some(job) = next_job else {
                    break;
                };
                let FullDownloadJob { id, reply, work } = job;
                let response = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)) {
                    Ok(response) => response,
                    Err(_) => {
                        tracing::warn!(request_id = %id, "gram full download worker job panicked");
                        encode_error(id, "gram_file_error", "file reader failed unexpectedly")
                    }
                };
                let _ = reply.send(response);
            }
        })
        .map(|_| ())
    }
}

static FULL_GRAM_DOWNLOAD_POOL: LazyLock<Arc<FullDownloadPool>> = LazyLock::new(|| {
    FullDownloadPool::new(
        "herdr-gram-file",
        MAX_CONCURRENT_FULL_GRAM_DOWNLOADS,
        MAX_QUEUED_FULL_GRAM_DOWNLOADS,
    )
});

static GRAM_THUMBNAIL_POOL: LazyLock<Arc<FullDownloadPool>> = LazyLock::new(|| {
    FullDownloadPool::new(
        "herdr-gram-thumbnail",
        MAX_CONCURRENT_GRAM_THUMBNAILS,
        MAX_QUEUED_GRAM_THUMBNAILS,
    )
});

/// Ceiling on a `gram.list` page. A page is meant to be one screenful plus the
/// scroll ahead of it; 500 is far past that and still an order of magnitude under
/// the ~870-message store that made the unpaged answer slow. Clamping (rather than
/// rejecting) keeps a client that asks for too much working.
const GRAM_LIST_MAX_LIMIT: usize = 500;

/// Why a claim could not be completed.
enum GrabError {
    NotFound,
    /// The item is not a shared, still-open queue item (direct message, wrong
    /// direction, or already claimed by name below).
    NotGrabbable,
    /// Already claimed; carries the current grabber's identity.
    AlreadyGrabbed(String),
}

/// The result of a delete attempt, decided under the store lock.
enum DeleteOutcome {
    /// The message was removed. The store dropped its attachment bytes with it, so
    /// a secret (a temporary API key sent as a file) does not outlive the record.
    Deleted,
    /// No message with that id.
    NotFound,
    /// The message exists but the calling agent is not involved in it.
    Forbidden,
}

/// Whether a Unix socket accepts a connection right now. The probe closes
/// without sending a request.
fn socket_accepts(path: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::net::UnixStream::connect(path).is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

#[derive(Debug, Clone)]
struct OwnedAgentCaller {
    identity: String,
    occupant: Option<(OccupantIdentity, bool)>,
}

impl OwnedAgentCaller {
    fn as_ref(&self) -> AgentCaller<'_> {
        AgentCaller {
            identity: &self.identity,
            occupant: self
                .occupant
                .as_ref()
                .map(|(occ, is_agent)| (occ, *is_agent)),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct AgentCaller<'a> {
    identity: &'a str,
    occupant: Option<(&'a OccupantIdentity, bool)>,
}

impl<'a> AgentCaller<'a> {
    #[cfg(test)]
    fn named(identity: &'a str) -> Self {
        Self {
            identity,
            occupant: None,
        }
    }
}

#[cfg(unix)]
struct RelayedIdentity {
    from: String,
    pane_id: String,
    /// Live occupant verified by the source peer daemon at request time,
    /// qualified with `<alias>/` on `terminal_id`. `None` when the source peer
    /// could not supply a verifiable live occupant; callers fail closed for
    /// pinned messages rather than falling back to the cached roster.
    sender: Option<OccupantIdentity>,
}

#[cfg(unix)]
impl RelayedIdentity {
    fn into_caller(self) -> OwnedAgentCaller {
        OwnedAgentCaller {
            identity: self.from,
            occupant: self.sender.map(|occ| (occ, true)),
        }
    }
}

#[cfg(unix)]
fn qualify_relayed_terminal_id(alias: &str, terminal_id: &str) -> Option<String> {
    let trimmed = terminal_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((prefix, rest)) = trimmed.split_once('/') {
        if prefix != alias || rest.is_empty() {
            return None;
        }
        Some(format!("{alias}/{rest}"))
    } else {
        Some(format!("{alias}/{trimmed}"))
    }
}

#[cfg(unix)]
fn qualify_relayed_occupant(
    alias: &str,
    mut occupant: OccupantIdentity,
) -> Option<OccupantIdentity> {
    occupant.terminal_id = qualify_relayed_terminal_id(alias, &occupant.terminal_id)?;
    occupant.has_verifiable_identity().then_some(occupant)
}

impl App {
    /// Resolve a peer's claimed pane within that peer's pinned roster for
    /// display identity (`from` / `pane_id`), while taking the caller's live
    /// [`OccupantIdentity`] strictly from `caller_occupant` supplied by the
    /// source peer daemon at request time. Never falls back to the cached
    /// federation roster for occupant verification.
    #[cfg(unix)]
    fn relay_identity(
        &self,
        alias: &str,
        pane: Option<&str>,
        caller_occupant: Option<OccupantIdentity>,
    ) -> Option<RelayedIdentity> {
        let pane = pane?.trim();
        if pane.is_empty() || pane.contains('/') {
            return None;
        }
        let qualified = format!("{alias}/{pane}");
        let sender = caller_occupant.and_then(|occ| qualify_relayed_occupant(alias, occ));
        self.federation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .merged_agents()
            .into_iter()
            .find(|agent| {
                agent.pane_id == qualified
                    && agent.reachability
                        == Some(crate::api::federation_store::Reachability::Reachable)
            })
            .map(|agent| RelayedIdentity {
                from: agent.name.unwrap_or_else(|| qualified.clone()),
                pane_id: qualified,
                sender,
            })
    }

    /// Effective relay policy for both roles plus live gateway and socket state.
    pub(super) fn handle_gram_relay_status(&self, id: String) -> String {
        let policy = crate::api::gram_relay::policy();
        let peers = self
            .federation_manager
            .as_ref()
            .map(|manager| manager.gram_relay_peer_statuses(&policy.allowed_peers()))
            .unwrap_or_default();
        encode_success(
            id,
            crate::api::schema::ResponseResult::GramRelayStatus {
                coordinator: policy.coordinator_status(peers),
                remote: policy.remote_status(socket_accepts),
            },
        )
    }

    #[cfg(unix)]
    pub(super) fn handle_gram_relay(&mut self, id: String, params: GramRelayParams) -> String {
        if self.no_session {
            return gram_unavailable(id);
        }
        let alias = params.peer_alias;
        if !crate::api::gram_relay::policy().allows(&alias) {
            return encode_error(id, "forbidden", "Gram relay is disabled for this peer");
        }
        match params.call {
            GramRelayCall::UploadChunk(mut chunk) => {
                chunk.upload_id = relay_upload_id(&alias, &chunk.upload_id);
                self.handle_gram_upload_chunk(id, chunk)
            }
            GramRelayCall::UploadDiscard(mut discard) => {
                discard.upload_id = relay_upload_id(&alias, &discard.upload_id);
                self.handle_gram_upload_discard(id, discard)
            }
            GramRelayCall::Send(mut send) => {
                let caller_occupant = send.caller_occupant.take();
                let Some(relayed) =
                    self.relay_identity(&alias, send.caller_pane_id.as_deref(), caller_occupant)
                else {
                    return encode_error(
                        id,
                        "unknown_caller",
                        "pane does not belong to this machine's live agent roster",
                    );
                };
                let from = relayed.from;
                let relayed_pane_id = Some(relayed.pane_id);
                let relayed_sender = relayed.sender;
                if let Some(error) = validate_label(&id, "from", Some(&from)) {
                    return error;
                }
                let text = send.text.trim();
                if let Some(error) = validate_text(&id, text, send.file.is_some()) {
                    return error;
                }
                if let Some(file) = send.file.as_mut() {
                    if file.sha256.as_deref().is_none_or(|hash| {
                        hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                    }) {
                        return encode_error(
                            id,
                            "invalid_params",
                            "remote attachment requires a source SHA-256",
                        );
                    }
                    file.upload_id = relay_upload_id(&alias, &file.upload_id);
                }
                // A transport retry with the same request id reads the durable
                // result rather than creating a duplicate or consuming staging
                // twice. The CLI mints a fresh id per new send.
                use sha2::{Digest as _, Sha256};
                let message_id = format!("relay-{:x}", Sha256::digest(format!("{alias}\\0{id}")));
                let store_id = crate::persist::machine::get_or_create();
                if let Some(item) = crate::persist::gram::load()
                    .into_iter()
                    .find(|item| item.id == message_id)
                {
                    let same_file = match (&item.file, &send.file) {
                        (Some(stored), Some(incoming)) => {
                            stored.name
                                == crate::persist::gram_files::safe_file_name(&incoming.name)
                                && incoming.sha256.as_deref() == Some(stored.sha256.as_str())
                                && stored.mime == incoming.mime
                        }
                        (None, None) => true,
                        _ => false,
                    };
                    let same_sender = match (&item.relayed_sender, &relayed_sender) {
                        (Some(stored), Some(incoming)) => stored.matches_live(incoming, true),
                        (None, None) => item.relayed_pane_id == relayed_pane_id,
                        (Some(_), None) | (None, Some(_)) => false,
                    };
                    if item.direction != StoredDirection::AgentToOwner
                        || item.from != from
                        || item.text != text
                        || !same_file
                        || !same_sender
                    {
                        return encode_error(
                            id,
                            "idempotency_conflict",
                            "relay delivery id was already used for different content",
                        );
                    }
                    return encode_success(
                        id,
                        ResponseResult::GramSent {
                            message: gram_item_to_info(
                                item,
                                &self.gram_machine_labels(),
                                None,
                                false,
                            ),
                            store_id,
                            replayed: Some(true),
                        },
                    );
                }
                let file = match attach_file(&id, &message_id, send.file) {
                    Ok(file) => file,
                    Err(error) => return error,
                };
                let item = GramItem {
                    expired_file: None,
                    id: message_id,
                    direction: StoredDirection::AgentToOwner,
                    from: from.clone(),
                    to: None,
                    text: text.to_owned(),
                    grabbed_by: None,
                    grabbed_unix_ms: None,
                    created_unix_ms: super::unix_millis_now(),
                    read_by_owner: false,
                    file,
                    origin_id: store_id.clone(),
                    // Relayed from another machine: never a local agent's Gram.
                    sender: None,
                    relayed_from: Some(alias.clone()),
                    relayed_pane_id,
                    relayed_sender,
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
                match crate::persist::gram::append(item.clone()) {
                    Ok(_) => {
                        self.emit_apns_gram_message(&item);
                        encode_success(
                            id,
                            ResponseResult::GramSent {
                                message: gram_item_to_info(
                                    item,
                                    &self.gram_machine_labels(),
                                    None,
                                    false,
                                ),
                                store_id,
                                replayed: Some(false),
                            },
                        )
                    }
                    Err(error) => {
                        crate::persist::gram_files::remove_message_files(&item.id);
                        encode_error(id, "gram_store_save_failed", error.to_string())
                    }
                }
            }
            GramRelayCall::List(mut list) => {
                let caller_occupant = list.caller_occupant.take();
                let Some(relayed) =
                    self.relay_identity(&alias, list.caller_pane_id.as_deref(), caller_occupant)
                else {
                    return encode_error(
                        id,
                        "unknown_caller",
                        "pane does not belong to this machine's live agent roster",
                    );
                };
                let caller = relayed.into_caller();
                self.handle_gram_list_for(id, list, Some(&caller), false)
            }
            GramRelayCall::GetFileChunk(mut file) => {
                let caller_occupant = file.caller_occupant.take();
                let Some(relayed) =
                    self.relay_identity(&alias, file.caller_pane_id.as_deref(), caller_occupant)
                else {
                    return encode_error(
                        id,
                        "unknown_caller",
                        "pane does not belong to this machine's live agent roster",
                    );
                };
                let caller = relayed.into_caller();
                self.read_gram_file_chunk(id, &file.id, file.offset, Some(&caller))
            }
            GramRelayCall::Delete(mut delete) => {
                let caller_occupant = delete.caller_occupant.take();
                let Some(relayed) =
                    self.relay_identity(&alias, delete.caller_pane_id.as_deref(), caller_occupant)
                else {
                    return encode_error(
                        id,
                        "unknown_caller",
                        "pane does not belong to this machine's live agent roster",
                    );
                };
                self.handle_gram_delete_for(id, delete.id, Some(relayed.into_caller()))
            }
            GramRelayCall::Post(post) => {
                // Legacy name-addressed HerdrUp guest post to an agent of the
                // relaying machine: `to` is qualified as `<alias>/<name>`.
                let to = post.to.trim();
                let qualified = format!("{alias}/{to}");
                if !crate::guest::store::valid_guest_name(&post.guest)
                    || to.is_empty()
                    || to.contains('/')
                    || !self.relay_agent_named(&alias, &qualified)
                {
                    return encode_error(
                        id,
                        "forbidden",
                        "a relayed post comes from a guest to one of this machine's agents",
                    );
                }
                let file = post.file.map(|mut file| {
                    file.upload_id = relay_upload_id(&alias, &file.upload_id);
                    file
                });
                let params = GramPostParams {
                    text: post.text,
                    to: Some(qualified),
                    file,
                    reply_to: None,
                    notify: Some(false),
                    from: Some(crate::guest::post_from(&post.guest)),
                    posted_by_guest_id: None,
                    target_terminal_id: None,
                    target_occupant: None,
                    bind_recipient_occupant: false,
                    local_only: false,
                    caller_fenced: false,
                };
                self.store_gram_post(id, params, false)
            }
            GramRelayCall::BoundPost(post) => {
                // Occupant-bound HerdrUp guest post: requires a verifiable
                // `recipient_occupant` on the relaying machine so another agent
                // reusing the display name can never read or download the post,
                // and an older coordinator that does not implement `bound_post`
                // fails closed at wire decode time.
                let to = post.to.trim();
                let qualified = format!("{alias}/{to}");
                if !crate::guest::store::valid_guest_name(&post.guest)
                    || to.is_empty()
                    || to.contains('/')
                {
                    return encode_error(
                        id,
                        "forbidden",
                        "a relayed post comes from a guest to one of this machine's agents",
                    );
                }
                let Some(qualified_tid) =
                    qualify_relayed_terminal_id(&alias, &post.recipient_occupant.terminal_id)
                else {
                    return encode_error(
                        id,
                        "forbidden",
                        "a relayed post comes from a guest to one of this machine's agents",
                    );
                };
                if !self.relay_agent_by_terminal(&alias, &qualified_tid) {
                    return encode_error(
                        id,
                        "forbidden",
                        "a relayed post comes from a guest to one of this machine's agents",
                    );
                }
                let Some(qualified_occ) = qualify_relayed_occupant(&alias, post.recipient_occupant)
                else {
                    return encode_error(
                        id,
                        "forbidden",
                        "bound relayed guest post requires a verifiable recipient occupant",
                    );
                };
                let file = post.file.map(|mut file| {
                    file.upload_id = relay_upload_id(&alias, &file.upload_id);
                    file
                });
                let params = GramPostParams {
                    text: post.text,
                    to: Some(qualified),
                    file,
                    reply_to: None,
                    notify: Some(false),
                    from: Some(crate::guest::post_from(&post.guest)),
                    posted_by_guest_id: None,
                    target_terminal_id: Some(qualified_tid),
                    target_occupant: Some(qualified_occ),
                    bind_recipient_occupant: true,
                    local_only: false,
                    caller_fenced: false,
                };
                self.store_gram_post(id, params, false)
            }
        }
    }

    /// Whether a reachable agent of peer `alias` owns `qualified_terminal_id`.
    #[cfg(unix)]
    fn relay_agent_by_terminal(&self, alias: &str, qualified_terminal_id: &str) -> bool {
        let prefix = format!("{alias}/");
        !qualified_terminal_id.is_empty()
            && self
                .federation
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .merged_agents()
                .into_iter()
                .any(|agent| {
                    agent.pane_id.starts_with(&prefix)
                        && agent.terminal_id == qualified_terminal_id
                        && agent.reachability
                            == Some(crate::api::federation_store::Reachability::Reachable)
                })
    }

    /// Whether a reachable agent of peer `alias` has this qualified name.
    #[cfg(unix)]
    fn relay_agent_named(&self, alias: &str, name: &str) -> bool {
        let prefix = format!("{alias}/");
        !name.is_empty()
            && self
                .federation
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .merged_agents()
                .into_iter()
                .any(|agent| {
                    agent.pane_id.starts_with(&prefix)
                        && agent.name.as_deref() == Some(name)
                        && agent.reachability
                            == Some(crate::api::federation_store::Reachability::Reachable)
                })
    }

    /// Local `gram.send`: `caller_pane_id` is caller-supplied attribution, not
    /// per-process authentication (matching `from` in the flat local trust
    /// domain), so any local API caller can name a granted pane to populate
    /// `GramItem::sender` (making the Gram guest-visible). Relayed sends go
    /// through `handle_gram_relay`, which always stores `sender: None`.
    pub(super) fn handle_gram_send(&mut self, id: String, params: GramSendParams) -> String {
        let text = params.text.trim();
        // A file-only message (no caption) is fine; an empty text-only message is
        // not.
        if let Some(err) = validate_text(&id, text, params.file.is_some()) {
            return err;
        }
        if let Some(err) = validate_label(&id, "from", params.from.as_deref()) {
            return err;
        }
        if self.no_session {
            return gram_unavailable(id);
        }

        let from = self.resolve_sender(params.from.as_deref(), params.caller_pane_id.as_deref());
        let message_id = new_id();
        let store_id = crate::persist::machine::get_or_create();
        let file = match attach_file(&id, &message_id, params.file) {
            Ok(file) => file,
            Err(err) => return err,
        };
        let sender = params
            .caller_pane_id
            .as_deref()
            .and_then(|pane| self.caller_sender(pane));
        let sender_agent_name = sender.as_ref().and_then(|sender| {
            self.state
                .terminals
                .get(sender.terminal_id.as_str())
                .and_then(|terminal| terminal.agent_name.clone())
                .map(|name| name.trim().to_string())
                .filter(|name| !name.is_empty())
        });
        // A guest grant that followed the agent to this terminal takes the
        // session before the Gram is stored, as on the relay path.
        #[cfg(unix)]
        if let Some(sender) = &sender {
            crate::guest::note_sending_session(
                &sender.terminal_id,
                sender_agent_name.as_deref(),
                sender.agent.as_deref(),
                sender.session.as_ref(),
            );
        }
        let sender_default_session = Some(crate::session::active_name().is_none());
        let item = GramItem {
            expired_file: None,
            id: message_id,
            direction: StoredDirection::AgentToOwner,
            from: from.clone(),
            to: None,
            text: text.to_string(),
            grabbed_by: None,
            grabbed_unix_ms: None,
            created_unix_ms: super::unix_millis_now(),
            read_by_owner: false,
            file,
            origin_id: store_id.clone(),
            sender,
            relayed_from: None,
            relayed_pane_id: None,
            relayed_sender: None,
            recipient_identity: None,
            reply_to: None,
            reply_preview: None,
            notification: None,
            sender_default_session,
            sender_agent_name,
            posted_by_guest_id: None,
            recipient_terminal_id: None,
            recipient_occupant: None,
            local_received_unix_ms: None,
            recipient_bound_on_coordinator: false,
            bound_to: None,
        };

        match crate::persist::gram::append(item.clone()) {
            Ok(_) => {
                self.emit_apns_gram_message(&item);
                let reply_ctx = self.gram_reply_context();
                encode_success(
                    id,
                    ResponseResult::GramSent {
                        message: gram_item_to_info(
                            item,
                            &self.gram_machine_labels(),
                            Some(&reply_ctx),
                            false,
                        ),
                        store_id,
                        replayed: None,
                    },
                )
            }
            Err(err) => {
                // The record didn't persist; don't leave orphaned attachment bytes.
                crate::persist::gram_files::remove_message_files(&item.id);
                encode_error(id, "gram_store_save_failed", err.to_string())
            }
        }
    }

    pub(super) fn handle_gram_post(&mut self, id: String, params: GramPostParams) -> String {
        self.store_gram_post(id, params, true)
    }

    /// Store an owner-to-agent post. `check_live` refuses a `to` that names no
    /// live agent here (for non-reply posts); a relayed post names an agent of
    /// the relaying machine instead, checked by the caller.
    fn store_gram_post(&mut self, id: String, params: GramPostParams, check_live: bool) -> String {
        let text = params.text.trim();
        if let Some(err) = validate_text(&id, text, params.file.is_some()) {
            return err;
        }
        if let Some(err) = validate_label(&id, "to", params.to.as_deref()) {
            return err;
        }
        if self.no_session {
            return gram_unavailable(id);
        }

        // Defense-in-depth security boundary: `params.from` is `#[serde(skip)]`
        // and only populated internally for guest posts (local guest gate or
        // relayed guest post). Only authenticated owner posts may reply or
        // invoke the owner notification pipeline (especially `gitmoot --role owner`).
        let is_owner_post = params.from.is_none();

        let target_terminal_id = params.target_terminal_id.clone();
        let recipient_terminal_id = params
            .bind_recipient_occupant
            .then(|| params.target_terminal_id.clone())
            .flatten();
        let mut recipient_occupant = params
            .bind_recipient_occupant
            .then(|| params.target_occupant.clone())
            .flatten();
        // When a local guest post pins `target_terminal_id` (`check_live`),
        // validate the live terminal (and any pinned `target_occupant`) inside
        // the app loop so a rename or occupant replacement after the earlier
        // probe cannot commit the post/attachment to the wrong agent. Only
        // persist durable recipient bindings (`recipient_terminal_id` /
        // `recipient_occupant`) when `bind_recipient_occupant == true` (folder
        // shares); local single-agent shares (`bind_recipient_occupant == false`)
        // store ordinary name-addressed mail just like `master` so resuming the
        // granted session in a new terminal (or rolling back the daemon) keeps
        // full mailbox and attachment visibility. For relayed guest posts
        // (`!check_live`), keep the qualified `<alias>/<name>` and
        // `<alias>/<terminal_id>` / occupant validated by `GramRelayCall::Post`
        // or `GramRelayCall::BoundPost`.
        let explicit_to = if check_live {
            if let Some(tid) = target_terminal_id.as_deref() {
                let Some(terminal) = self.state.terminals.get(tid) else {
                    return encode_error(id, "guest_paused", "the shared agent is not running");
                };
                let Some(live_name) = terminal
                    .is_agent_terminal()
                    .then_some(terminal.agent_name.as_deref())
                    .flatten()
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                else {
                    return encode_error(id, "guest_paused", "the shared agent is not running");
                };
                let local_occ = OccupantIdentity {
                    terminal_id: tid.to_string(),
                    agent: terminal.effective_agent_label().map(str::to_string),
                    session: crate::app::creation::terminal_agent_session_info(terminal),
                    agent_incarnation: terminal.agent_incarnation_token(),
                };
                // When the caller pinned an expected occupant (e.g. a
                // single-agent guest grant), verify the live terminal still
                // hosts that exact occupant — allowing ordinary renames of the
                // same agent while rejecting a replacement agent of another
                // kind or different conversation.
                if let Some(expected) = params.target_occupant.as_ref() {
                    if !expected.matches_live(&local_occ, terminal.is_agent_terminal()) {
                        return encode_error(id, "guest_paused", "the shared agent is not running");
                    }
                }
                if params.bind_recipient_occupant && local_occ.has_verifiable_identity() {
                    recipient_occupant = Some(local_occ);
                }
                Some(live_name.to_string())
            } else {
                params
                    .to
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string)
            }
        } else {
            params
                .to
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
        };
        if !is_owner_post && params.reply_to.is_some() {
            return encode_error(id, "forbidden", "guests may not post gram replies");
        }
        let reply_to = match params.reply_to.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return encode_error(id, "invalid_params", "reply_to must not be blank");
                }
                Some(trimmed.to_string())
            }
            None => None,
        };
        if let Some(parent_id) = reply_to.as_deref() {
            if !gram_notify::is_valid_reply_to_id(parent_id) {
                return encode_error(
                    id,
                    "invalid_params",
                    "reply_to is not a valid gram message id",
                );
            }
        }

        let parent = if let Some(parent_id) = reply_to.as_deref() {
            let Some(found) = crate::persist::gram::load()
                .into_iter()
                .find(|item| item.id == parent_id)
            else {
                return encode_error(
                    id,
                    "gram_not_found",
                    format!("no gram message with id '{parent_id}'"),
                );
            };
            Some(found)
        } else {
            None
        };

        let is_relayed_parent = parent.as_ref().is_some_and(is_relayed_gram);
        if params.local_only && is_relayed_parent {
            return encode_error(
                id,
                "owner_forbidden",
                "owner browser sessions cannot reply to relayed remote grams",
            );
        }

        // Any explicit `to` (whether a direct post or a reply override) must
        // name a live agent, else it would persist an addressed message nobody
        // sees — a silent black hole.
        if let Some(target) = explicit_to.as_ref().filter(|_| check_live) {
            if params.local_only && target.contains('/') {
                return encode_error(
                    id,
                    "owner_forbidden",
                    "owner browser sessions cannot reply to relayed remote grams",
                );
            }
            if !self.is_live_agent_name(target) {
                let hint = if reply_to.is_some() {
                    "omit --to to reply to the original sender"
                } else {
                    "omit --to to post to the shared queue"
                };
                return encode_error(
                    id,
                    "invalid_params",
                    format!("no live agent named '{target}'; {hint}"),
                );
            }
        }

        let reply_ctx = self.gram_reply_context();
        let resolved_target = if let Some(target) = explicit_to.as_deref() {
            reply_ctx.resolve_explicit_target(target)
        } else if let Some(parent) = parent.as_ref() {
            reply_ctx.resolve_parent_target(parent)
        } else {
            ResolvedPostTarget::NoTarget {
                to: None,
                detail: "",
            }
        };

        if params.local_only && resolved_target.is_remote() {
            return encode_error(
                id,
                "owner_forbidden",
                "owner browser sessions cannot reply to relayed remote grams",
            );
        }

        let now_ms = super::unix_millis_now();
        // Fenced panes may store Gram mail, never trigger owner-authorized
        // local/federated prompts or `gitmoot --role owner` dispatch.
        // Explicit replies (`reply_to.is_some()`) notify by default unless the
        // caller opts out with `notify: Some(false)`. Direct posts without
        // `reply_to` preserve legacy mail-only behavior by default and notify
        // only when the caller explicitly opts in with `notify: Some(true)`.
        let allow_gitmoot = is_owner_post && !params.local_only && !params.caller_fenced;
        let default_notify = parent.is_some();
        let should_notify = is_owner_post
            && !params.caller_fenced
            && (parent.is_some() || explicit_to.is_some())
            && params.notify.unwrap_or(default_notify);
        let reply_preview = parent.as_ref().map(gram_notify::build_reply_preview);
        let resolved_to = resolved_target.to_label();
        // Reserve `recipient_identity` mailbox pinning (and `OWNER_ONLY_TO_SENTINEL`
        // on `to`) strictly for replies (`reply_to.is_some()`). Ordinary direct posts
        // (including guest posts) remain name-addressed (`recipient_identity: None`)
        // so legacy mail follows renames/session replacements and relayed guest posts
        // never fail reconciliation or attachment pulls on session drift.
        let recipient_identity = reply_to
            .is_some()
            .then(|| {
                resolved_target
                    .recipient_identity()
                    .filter(|occ| occ.has_verifiable_identity())
                    .cloned()
            })
            .flatten();
        let notify_runner = self.gram_notify_runner.clone();
        let runner_ready = notify_runner.as_ref().map(|runner| runner.is_running());
        let notify_plan = plan_post_notification(
            resolved_target,
            reply_to.is_some(),
            should_notify,
            allow_gitmoot,
            runner_ready,
            now_ms,
        );

        let initial_notification = match &notify_plan {
            PostNotificationPlan::None => None,
            PostNotificationPlan::Immediate(status) => Some(status.clone()),
            PostNotificationPlan::Dispatch(pending) => Some(StoredNotificationStatus {
                status: StoredNotificationState::Pending,
                target: Some(pending.display_target.clone()),
                via: None,
                detail: None,
                updated_unix_ms: now_ms,
                owner_pid: Some(std::process::id()),
                owner_socket: Some(crate::api::socket_path().to_string_lossy().into_owned()),
                owner_instance_id: Some(crate::api::server_boot_id().to_owned()),
            }),
        };

        let message_id = new_id();
        let store_id = crate::persist::machine::get_or_create();
        let store_dir = crate::persist::gram::store_dir();
        let file = match attach_file(&id, &message_id, params.file) {
            Ok(file) => file,
            Err(err) => return err,
        };
        // Persist `OWNER_ONLY_TO_SENTINEL` (`""`) on owner-only replies so an
        // older named daemon sharing `gram.json` (which ignores `reply_to`)
        // never treats them as unclaimed shared-queue work. Wire responses
        // project `""` back to `None`.
        let stored_to = match resolved_to {
            Some(label) => Some(label),
            None if reply_to.is_some() => {
                Some(crate::persist::gram::OWNER_ONLY_TO_SENTINEL.to_string())
            }
            None => None,
        };
        let item = GramItem {
            expired_file: None,
            id: message_id,
            direction: StoredDirection::OwnerToAgent,
            from: params.from.unwrap_or_else(|| "owner".to_string()),
            to: stored_to,
            text: text.to_string(),
            grabbed_by: None,
            grabbed_unix_ms: None,
            created_unix_ms: now_ms,
            // The owner's own message is not an unread inbox item for the owner.
            read_by_owner: true,
            file,
            origin_id: store_id.clone(),
            sender: None,
            relayed_from: None,
            relayed_pane_id: None,
            relayed_sender: None,
            recipient_identity,
            reply_to,
            reply_preview,
            notification: initial_notification,
            sender_default_session: None,
            sender_agent_name: None,
            posted_by_guest_id: params.posted_by_guest_id,
            recipient_terminal_id,
            recipient_occupant,
            local_received_unix_ms: None,
            recipient_bound_on_coordinator: false,
            bound_to: None,
        };

        match crate::persist::gram::append(item.clone()) {
            Ok(_) => {
                if let (PostNotificationPlan::Dispatch(pending), Some(runner)) =
                    (notify_plan, notify_runner)
                {
                    debug_assert!(
                        !(params.local_only
                            && matches!(pending.route, NotifyRoute::Federated { .. }))
                    );
                    debug_assert!(!params.caller_fenced);
                    runner.submit(GramNotifyJob {
                        store_dir,
                        message_id: item.id.clone(),
                        reply_to: item.reply_to.clone(),
                        text: item.text.clone(),
                        file_name: item.file.as_ref().map(|file| file.name.clone()),
                        allow_gitmoot,
                        target: pending,
                    });
                }
                encode_success(
                    id,
                    ResponseResult::GramSent {
                        // An owner post names no sender machine.
                        message: gram_item_to_info(
                            item,
                            &MachineLabels::new(),
                            if check_live { Some(&reply_ctx) } else { None },
                            params.local_only,
                        ),
                        store_id,
                        replayed: None,
                    },
                )
            }
            Err(err) => {
                crate::persist::gram_files::remove_message_files(&item.id);
                encode_error(id, "gram_store_save_failed", err.to_string())
            }
        }
    }

    pub(super) fn handle_gram_list(&mut self, id: String, params: GramListParams) -> String {
        self.handle_gram_list_for(id, params, None, true)
    }

    fn handle_gram_list_for(
        &mut self,
        id: String,
        params: GramListParams,
        forced_caller: Option<&OwnedAgentCaller>,
        include_reply_target: bool,
    ) -> String {
        if self.no_session {
            return gram_unavailable(id);
        }
        let limit = match params.limit {
            // An explicit zero would answer "nothing here" for a store that is not
            // empty, which a scrolling reader cannot tell from the end of the list.
            // A client asking for no messages is a bug worth surfacing.
            Some(0) => {
                return encode_error(
                    id,
                    "invalid_params",
                    "limit must be greater than zero; omit it to read the whole list",
                )
            }
            // Clamped rather than rejected: an over-eager client still gets a valid,
            // bounded page instead of an error it cannot act on.
            Some(requested) => Some(requested.min(GRAM_LIST_MAX_LIMIT)),
            None => None,
        };

        let items = crate::persist::gram::load();
        let filtered = match (forced_caller, params.caller_pane_id.as_deref()) {
            // A supplied caller pane selects the agent view. Failing open to the
            // owner view (as an earlier version did) would silently drop
            // `only_queue` and return a state-dependent answer; mirror
            // `pane.current`'s pane_not_found instead. (Not a confidentiality
            // boundary — the owner view is reachable by omitting the pane.)
            (None, Some(pane)) => {
                // `unread_only` is an owner-view filter with no meaning here; reject
                // the combination rather than silently ignore it.
                if params.unread_only {
                    return encode_error(
                        id,
                        "invalid_params",
                        "unread_only is only valid in the owner view; omit caller_pane_id",
                    );
                }
                let Some(caller) = self.caller_agent_context(pane) else {
                    return encode_error(
                        id,
                        "unknown_caller",
                        "caller_pane_id is not a known pane; omit it to read as the owner",
                    );
                };
                filter_agent_view(&items, caller.as_ref(), params.only_queue)
            }
            (None, None) => filter_owner_view(&items, params.only_queue, params.unread_only),
            (Some(caller), Some(_)) => {
                if params.unread_only {
                    return encode_error(
                        id,
                        "invalid_params",
                        "unread_only is only valid in the owner view",
                    );
                }
                filter_agent_view(&items, caller.as_ref(), params.only_queue)
            }
            (Some(_), None) => {
                return encode_error(id, "forbidden", "a remote caller must identify its pane")
            }
        };
        // Counted over the whole filtered list, BEFORE paging: the badge and the
        // Read-all affordance describe the inbox, not the window the client happens
        // to be holding.
        let unread_count = filtered.iter().filter(|item| is_unread(item)).count();
        let labels = self.gram_machine_labels();
        let is_owner_view = forced_caller.is_none() && params.caller_pane_id.is_none();
        let reply_ctx = (include_reply_target && is_owner_view).then(|| self.gram_reply_context());
        let local_only = params.local_only;
        // Store order is oldest-first; clients want newest-first.
        let mut messages: Vec<GramMessageInfo> = filtered
            .into_iter()
            .rev()
            .map(|item| gram_item_to_info(item, &labels, reply_ctx.as_ref(), local_only))
            .collect();
        let store_id = crate::persist::machine::get_or_create();
        // Over the FULL list, not the page, so a paging client can keep polling the
        // head for a few hundred bytes.
        let digest = list_digest(&store_id, &messages);
        // Conditional fetch. The digest covers the store id as well as the messages, so
        // a client that has been pointed at a DIFFERENT store can never be told
        // "unchanged" while holding another store's list.
        //
        // Head-only: a request with `before_id` asks for an older page the client does
        // not hold yet, so answering "unchanged" would starve its scroll.
        if params.before_id.is_none()
            && params.if_unchanged_digest.as_deref() == Some(digest.as_str())
        {
            return encode_success(id, ResponseResult::GramListUnchanged { store_id, digest });
        }
        // Paging happens after the audience filter and after the reverse, so a cursor
        // means the same thing — "the message after this one, going older" — in the
        // owner view and the agent view alike.
        if let Some(cursor) = params.before_id.as_deref() {
            match messages.iter().position(|message| message.id == cursor) {
                Some(index) => {
                    messages.drain(..=index);
                }
                // Never fall back to the head: a client whose cursor aged out of the
                // list (deleted message, switched filter) would otherwise be handed
                // page 1 again on every scroll, forever.
                None => return encode_error(id, "invalid_params", "before_id is not in this list"),
            }
        }
        let has_more = limit.is_some_and(|limit| messages.len() > limit);
        if let Some(limit) = limit {
            messages.truncate(limit);
        }
        encode_success(
            id,
            ResponseResult::GramList {
                messages,
                store_id,
                digest,
                has_more,
                unread_count,
                supports_bound_recipients: true,
            },
        )
    }

    pub(super) fn handle_gram_grab(&mut self, id: String, params: GramGrabParams) -> String {
        if let Some(err) = validate_label(&id, "grabbed_by", params.grabbed_by.as_deref()) {
            return err;
        }
        if self.no_session {
            return gram_unavailable(id);
        }

        // Claimant = explicit --as override, else the caller pane's identity.
        let who = params
            .grabbed_by
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .or_else(|| {
                params
                    .caller_pane_id
                    .as_deref()
                    .and_then(|pane| self.caller_identity(pane))
            });
        let Some(who) = who else {
            return encode_error(
                id,
                "unknown_caller",
                "could not resolve the grabbing agent; pass a valid caller_pane_id or grabbed_by",
            );
        };

        let target_id = params.id.clone();
        let now = super::unix_millis_now();
        // The claim runs under the store's advisory lock, and the app loop
        // serializes API requests, so this check-then-set is atomic across both
        // threads and processes — first grab wins, independent of identity. A lost
        // race changes nothing, so it does not rewrite the store.
        let outcome = crate::persist::gram::update_if_changed(move |items| {
            let result = (|| {
                let Some(item) = items.iter_mut().find(|item| item.id == target_id) else {
                    return Err(GrabError::NotFound);
                };
                if !item.is_shared_queue() {
                    return Err(GrabError::NotGrabbable);
                }
                if let Some(existing) = &item.grabbed_by {
                    return Err(GrabError::AlreadyGrabbed(existing.clone()));
                }
                item.grabbed_by = Some(who.clone());
                item.grabbed_unix_ms = Some(now);
                Ok(item.clone())
            })();
            let changed = result.is_ok();
            (result, changed)
        });

        match outcome {
            Ok((Ok(item), _)) => {
                let reply_ctx = self.gram_reply_context();
                encode_success(
                    id,
                    ResponseResult::GramGrabbed {
                        // A claimed queue item is an owner post: no sender machine.
                        message: gram_item_to_info(
                            item,
                            &MachineLabels::new(),
                            Some(&reply_ctx),
                            false,
                        ),
                    },
                )
            }
            Ok((Err(GrabError::NotFound), _)) => {
                encode_error(id, "not_found", "no gram message with that id")
            }
            Ok((Err(GrabError::NotGrabbable), _)) => encode_error(
                id,
                "not_grabbable",
                "that message is not a shared-queue item",
            ),
            Ok((Err(GrabError::AlreadyGrabbed(owner)), _)) => {
                encode_error(id, "already_grabbed", format!("already grabbed by {owner}"))
            }
            Err(err) => encode_error(id, "gram_store_save_failed", err.to_string()),
        }
    }

    pub(super) fn handle_gram_mark_read(
        &mut self,
        id: String,
        params: GramMarkReadParams,
    ) -> String {
        if self.no_session {
            return gram_unavailable(id);
        }

        let targets: Vec<String> = params.targets().map(str::to_string).collect();
        if targets.is_empty() {
            return encode_error(id, "invalid_params", "pass id or ids");
        }
        // Returns (found, changed): every id must exist before any is marked,
        // and a re-mark of already-read messages does not rewrite the store.
        let outcome = crate::persist::gram::update_if_changed(move |items| {
            if !targets
                .iter()
                .all(|target| items.iter().any(|item| &item.id == target))
            {
                return (false, false);
            }
            let mut changed = false;
            for item in items.iter_mut().filter(|item| targets.contains(&item.id)) {
                changed |= !item.read_by_owner;
                item.read_by_owner = true;
            }
            (true, changed)
        });
        match outcome {
            Ok((true, _)) => encode_success(id, ResponseResult::Ok {}),
            Ok((false, _)) => encode_error(id, "not_found", "no gram message with that id"),
            Err(err) => encode_error(id, "gram_store_save_failed", err.to_string()),
        }
    }

    pub(super) fn handle_gram_delete(&mut self, id: String, params: GramDeleteParams) -> String {
        if self.no_session {
            return gram_unavailable(id);
        }

        // Resolve the caller's authority. The owner's app sends no caller pane and
        // may delete anything; an agent supplies its pane and may delete only a
        // message it is involved in. A caller pane that names no live pane is an
        // error, mirroring `gram.list` — not a silent fall-through to owner power.
        let caller = match params.caller_pane_id.as_deref() {
            Some(pane) => match self.caller_agent_context(pane) {
                Some(caller) => Some(caller),
                None => {
                    return encode_error(
                        id,
                        "unknown_caller",
                        "caller_pane_id is not a known pane; omit it to delete as the owner",
                    );
                }
            },
            None => None,
        };

        self.handle_gram_delete_for(id, params.id, caller)
    }

    fn handle_gram_delete_for(
        &mut self,
        id: String,
        target_id: String,
        caller: Option<OwnedAgentCaller>,
    ) -> String {
        let outcome = crate::persist::gram::update_if_changed(move |items| {
            let caller_ref = caller.as_ref().map(OwnedAgentCaller::as_ref);
            apply_delete(items, &target_id, caller_ref)
        });

        match outcome {
            Ok((DeleteOutcome::Deleted, _)) => encode_success(id, ResponseResult::Ok {}),
            Ok((DeleteOutcome::NotFound, _)) => {
                encode_error(id, "not_found", "no gram message with that id")
            }
            Ok((DeleteOutcome::Forbidden, _)) => encode_error(
                id,
                "forbidden",
                "you can only delete a gram message you sent, grabbed, or that is addressed to you",
            ),
            Err(err) => encode_error(id, "gram_store_save_failed", err.to_string()),
        }
    }

    pub(super) fn handle_gram_upload_chunk(
        &mut self,
        id: String,
        params: GramUploadChunkParams,
    ) -> String {
        if self.no_session {
            return gram_unavailable(id);
        }
        // Single writer per upload_id, and the CLAIM is the check: a predicate read
        // before appending would leave the window open, since a stream can open
        // between the read and the write. A live `gram.upload.stream` channel appends
        // on the server thread with no lock, and an `offset: 0` chunk here would
        // TRUNCATE the staging file, discarding bytes that channel already acked. The
        // offset rule would make that loud rather than silent, but a second writer on
        // one upload is always a client bug: refuse it. Held only for this append.
        let Some(_claim) = crate::api::UploadClaim::acquire(&params.upload_id) else {
            return encode_error(
                id,
                "upload_in_progress",
                "another writer owns this upload_id",
            );
        };
        let bytes = match base64::engine::general_purpose::STANDARD
            .decode(params.data_base64.as_bytes())
        {
            Ok(bytes) => bytes,
            Err(_) => return encode_error(id, "invalid_params", "data_base64 is not valid base64"),
        };
        match crate::persist::gram_files::append_chunk(&params.upload_id, params.offset, &bytes) {
            Ok(()) => encode_success(id, ResponseResult::Ok {}),
            Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => {
                encode_error(id, "invalid_params", err.to_string())
            }
            Err(err) => encode_error(id, "gram_file_error", err.to_string()),
        }
    }

    /// `gram.upload.discard`: delete a staged upload the client will never attach,
    /// freeing its share of the staging budget now rather than at the 24 h sweep.
    /// Authority is the id itself: the owner may discard any staged upload, while a
    /// guest's and a relayed peer's ids are rewritten into their own namespace
    /// before they reach here, so neither can name another caller's upload.
    pub(super) fn handle_gram_upload_discard(
        &mut self,
        id: String,
        params: GramUploadDiscardParams,
    ) -> String {
        if self.no_session {
            return gram_unavailable(id);
        }
        // Deleting is a fourth writer on the staging file: a live stream's next
        // frame would fail its offset check against the vanished bytes, and a
        // finalize between its hash and its rename would fail with the bytes gone.
        // Refuse while any writer holds the id, exactly as `gram.upload_chunk` and
        // attach do.
        let Some(_claim) = crate::api::UploadClaim::acquire(&params.upload_id) else {
            return encode_error(
                id,
                "upload_in_progress",
                "another writer owns this upload_id; read the upload connection to EOF before discarding",
            );
        };
        match crate::persist::gram_files::discard_staged(&params.upload_id) {
            Ok(discarded) => encode_success(id, ResponseResult::GramUploadDiscarded { discarded }),
            Err(err) => encode_error(id, "gram_file_error", err.to_string()),
        }
    }

    /// Validates a streaming upload before the server thread starts reading frames.
    /// `no_session` is the ONLY app-owned state the per-chunk handler consults; every
    /// other step (base64 decode, `append_chunk`) is pure filesystem and runs on the
    /// server thread, so this is the whole app-side cost of a streamed upload.
    pub(super) fn handle_gram_upload_stream_open(
        &mut self,
        id: String,
        _params: GramUploadStreamParams,
    ) -> String {
        if self.no_session {
            return gram_unavailable(id);
        }
        encode_success(id, ResponseResult::Ok {})
    }

    pub(super) fn handle_gram_get_file(&mut self, id: String, params: GramGetFileParams) -> String {
        let caller = match self.gram_download_caller(&params) {
            Ok(caller) => caller,
            Err(error) => return encode_error_body(id, error),
        };
        gram_file_response(id, &params, caller.as_ref().map(OwnedAgentCaller::as_ref))
    }

    /// Answers `gram.get_file` (both full attachments and thumbnails) through
    /// `respond_to`: `no_session` and `caller_pane_id` are resolved here, while
    /// `gram::load()`, disk read, base64 encoding, and thumbnail rendering run
    /// on a worker thread so the main loop never stalls on disk or `.gram.lock`.
    /// Returns false for any other request.
    pub(crate) fn handle_deferred_gram_file_request(
        &self,
        request: Request,
        respond_to: Sender<String>,
    ) -> bool {
        let Method::GramGetFile(params) = request.method else {
            return false;
        };
        let id = request.id;
        let caller = match self.gram_download_caller(&params) {
            Ok(caller) => caller,
            Err(error) => {
                let _ = respond_to.send(encode_error_body(id, error));
                return true;
            }
        };
        let (pool, busy_code, busy_message, reader_label) = if params.thumbnail.is_some() {
            (
                &*GRAM_THUMBNAIL_POOL,
                "busy",
                "too many thumbnail requests in progress; retry shortly",
                "gram thumbnail reader",
            )
        } else {
            (
                &*FULL_GRAM_DOWNLOAD_POOL,
                "gram_file_busy",
                "too many full gram attachment downloads in progress; retry shortly",
                "gram file reader",
            )
        };
        let reply = respond_to.clone();
        let reply_id = id.clone();
        let work_id = reply_id.clone();
        match pool.submit(FullDownloadJob {
            id: reply_id,
            reply,
            work: Box::new(move || {
                gram_file_response(
                    work_id,
                    &params,
                    caller.as_ref().map(OwnedAgentCaller::as_ref),
                )
            }),
        }) {
            Ok(()) => {}
            Err(FullDownloadSubmitError::Busy) => {
                let _ = respond_to.send(encode_error(id, busy_code, busy_message));
            }
            Err(FullDownloadSubmitError::Spawn(err)) => {
                tracing::warn!(err = %err, reader = reader_label, "failed to spawn gram reader");
                let _ = respond_to.send(encode_error(
                    id,
                    "gram_file_error",
                    format!("could not start the file reader: {err}"),
                ));
            }
        }
        true
    }

    /// Resolve `no_session` and `caller_pane_id` on the app thread before
    /// handing the disk/base64/thumbnail work to a worker thread.
    fn gram_download_caller(
        &self,
        params: &GramGetFileParams,
    ) -> Result<Option<OwnedAgentCaller>, ErrorBody> {
        let error = |code: &str, message: &str| ErrorBody {
            code: code.into(),
            message: message.into(),
        };
        if self.no_session {
            return Err(error("gram_unavailable", GRAM_UNAVAILABLE));
        }
        match params.caller_pane_id.as_deref() {
            Some(pane) => Ok(Some(self.caller_agent_context(pane).ok_or_else(|| {
                error(
                    "unknown_caller",
                    "caller_pane_id is not a known pane; omit it to read as the owner",
                )
            })?)),
            None => Ok(None),
        }
    }
    pub(super) fn handle_gram_get_file_chunk(
        &mut self,
        id: String,
        params: GramGetFileChunkParams,
    ) -> String {
        if self.no_session {
            return gram_unavailable(id);
        }
        let caller = match params.caller_pane_id.as_deref() {
            Some(pane) => match self.caller_agent_context(pane) {
                Some(caller) => Some(caller),
                None => {
                    return encode_error(id, "unknown_caller", "caller_pane_id is not a known pane")
                }
            },
            None => None,
        };
        self.read_gram_file_chunk(id, &params.id, params.offset, caller.as_ref())
    }

    fn read_gram_file_chunk(
        &self,
        id: String,
        message_id: &str,
        offset: u64,
        caller: Option<&OwnedAgentCaller>,
    ) -> String {
        let Some(item) = crate::persist::gram::load()
            .into_iter()
            .find(|item| item.id == message_id)
        else {
            return encode_error(id, "not_found", "no gram message with that id");
        };
        if caller.is_some_and(|caller| !agent_can_see(&item, caller.as_ref())) {
            return encode_error(
                id,
                "forbidden",
                "you can only download a file on a message you can see",
            );
        }
        let Some(file) = item.file else {
            return encode_error(id, "no_file", "that message has no attached file");
        };
        if offset > file.size {
            return encode_error(id, "invalid_params", "file offset exceeds size");
        }
        match crate::persist::gram_files::read_message_file_chunk(
            &item.id,
            &file.name,
            offset,
            crate::persist::gram_files::MAX_CHUNK_BYTES as u64,
        ) {
            Ok(bytes) => encode_success(
                id,
                ResponseResult::GramFileChunk {
                    name: file.name,
                    mime: file.mime,
                    size: file.size,
                    sha256: file.sha256,
                    offset,
                    data_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
                },
            ),
            Err(err) => encode_error(id, "gram_file_error", format!("failed to read file: {err}")),
        }
    }

    /// Resolve the label to record as `from` for an agent->owner message: an
    /// explicit override, else the caller pane's identity, else "agent". An
    /// explicit `from` overrides attribution entirely (the message is then
    /// attributed to that label, not the caller), which the CLI help notes.
    fn resolve_sender(&self, from: Option<&str>, caller_pane_id: Option<&str>) -> String {
        from.map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .or_else(|| caller_pane_id.and_then(|pane| self.caller_identity(pane)))
            .unwrap_or_else(|| "agent".to_string())
    }

    /// Resolve a public pane id (an agent's `HERDR_PANE_ID`) to its identity: the
    /// per-agent name if set (durable across restart / live-handoff, since it is
    /// snapshotted and restored), else the pane's public id. `None` only when the
    /// pane id names no known pane. See the module header for the name-semantics
    /// this identity carries.
    fn caller_identity(&self, caller_pane_id: &str) -> Option<String> {
        let (ws_idx, pane_id) = self.parse_pane_id(caller_pane_id)?;
        let terminal_id = self.state.workspaces.get(ws_idx)?.terminal_id(pane_id)?;
        self.state
            .terminals
            .get(terminal_id)
            .and_then(|terminal| terminal.agent_name.clone())
            .filter(|name| !name.trim().is_empty())
            .or_else(|| self.public_pane_id(ws_idx, pane_id))
    }

    /// Resolve a local caller pane to both its display identity and live
    /// runtime [`OccupantIdentity`] (plus whether the pane is currently running
    /// an agent) so pinned replies can enforce occupant matching.
    fn caller_agent_context(&self, caller_pane_id: &str) -> Option<OwnedAgentCaller> {
        let (ws_idx, pane_id) = self.parse_pane_id(caller_pane_id)?;
        let terminal_id = self.state.workspaces.get(ws_idx)?.terminal_id(pane_id)?;
        let terminal = self.state.terminals.get(terminal_id)?;
        let identity = terminal
            .agent_name
            .clone()
            .filter(|name| !name.trim().is_empty())
            .or_else(|| self.public_pane_id(ws_idx, pane_id))?;
        let occupant = OccupantIdentity {
            terminal_id: terminal_id.to_string(),
            agent: terminal.effective_agent_label().map(str::to_string),
            session: crate::app::creation::terminal_agent_session_info(terminal),
            agent_incarnation: terminal.agent_incarnation_token(),
        };
        Some(OwnedAgentCaller {
            identity,
            occupant: Some((occupant, terminal.is_agent_terminal())),
        })
    }

    /// The terminal, agent kind, harness session, and incarnation behind a
    /// caller pane, recorded on the Gram it sends so a guest's view follows
    /// the agent, not a reusable name. Attribution only (not authenticated to
    /// the connecting process on the local API socket); relayed sends always
    /// store `None`.
    fn caller_sender(&self, caller_pane_id: &str) -> Option<OccupantIdentity> {
        let (ws_idx, pane_id) = self.parse_pane_id(caller_pane_id)?;
        let terminal_id = self.state.workspaces.get(ws_idx)?.terminal_id(pane_id)?;
        let terminal = self.state.terminals.get(terminal_id)?;
        Some(OccupantIdentity {
            terminal_id: terminal_id.to_string(),
            agent: terminal.effective_agent_label().map(str::to_string),
            session: crate::app::creation::terminal_agent_session_info(terminal),
            agent_incarnation: terminal.agent_incarnation_token(),
        })
    }

    /// Whether some live terminal has this exact unique agent name. Used to reject
    /// a direct `gram.post` to a nonexistent agent instead of black-holing it.
    fn is_live_agent_name(&self, name: &str) -> bool {
        self.state
            .terminals
            .values()
            .any(|terminal| terminal.agent_name.as_deref() == Some(name))
            || {
                #[cfg(unix)]
                {
                    name.contains('/')
                        && self
                            .federation
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .merged_agents()
                            .iter()
                            .any(|agent| {
                                agent.name.as_deref() == Some(name)
                                    && agent.reachability
                                        == Some(
                                            crate::api::federation_store::Reachability::Reachable,
                                        )
                                    && agent
                                        .machine_id
                                        .as_deref()
                                        .is_some_and(crate::api::gram_relay::gram_reachable)
                            })
                }
                #[cfg(not(unix))]
                {
                    false
                }
            }
    }

    /// Deliver one gram alert to registered devices that opted into gram push.
    /// A sibling of `emit_apns_agent_notifications`: detached, best-effort, guarded
    /// by `crate::push::may_deliver`. The alert deep-links to the app's Gram page, so
    /// it carries no pane/workspace id (the payload's `gram` marker signals this).
    fn emit_apns_gram_message(&self, item: &GramItem) {
        if self.no_session || !crate::push::may_deliver(&self.state.push_config) {
            return;
        }
        let labels = self.gram_machine_labels();
        #[cfg(unix)]
        let folder_member_occupants = self.live_folder_member_occupants();
        crate::push::dispatch(
            self.state.push_config.clone(),
            vec![gram_push_notification(
                item,
                sender_machine_label(item, &labels),
                #[cfg(unix)]
                folder_member_occupants,
                #[cfg(unix)]
                true,
            )],
        );
    }

    /// Display label of each federated machine by routing alias, resolved from
    /// peer presentation independently of cached roster contents (with fallback
    /// to cached agents/workspaces when a peer was seeded without a
    /// presentation). A machine whose label is only its alias has none.
    fn gram_machine_labels(&self) -> MachineLabels {
        self.federation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .peer_labels()
    }

    /// Snapshot live local and federated agents once so both `gram.list`
    /// (`reply_target`) and `gram.post` (reply/direct target resolution) share
    /// one consistent view of pane occupants and federation reachability.
    fn gram_reply_context(&self) -> GramReplyContext {
        let mut terminals_by_id = std::collections::HashMap::new();
        let mut local_by_name_or_pane = std::collections::HashMap::new();
        for (ws_idx, ws) in self.state.workspaces.iter().enumerate() {
            for tab in &ws.tabs {
                for pane_id in tab.layout.pane_ids() {
                    let Some(terminal_id) = tab.terminal_id(pane_id) else {
                        continue;
                    };
                    let Some(terminal) = self.state.terminals.get(terminal_id) else {
                        continue;
                    };
                    let public_pane = self.public_pane_id(ws_idx, pane_id);
                    let agent_name = terminal
                        .agent_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|name| !name.is_empty())
                        .map(str::to_string);
                    let is_agent = terminal.is_agent_terminal();
                    let display = agent_name
                        .clone()
                        .or_else(|| public_pane.clone())
                        .unwrap_or_else(|| terminal_id.to_string());
                    let snap = LocalAgentSnapshot {
                        terminal_id: terminal_id.to_string(),
                        display,
                        agent_name: agent_name.clone(),
                        pane_id: public_pane.clone(),
                        is_agent,
                        agent_label: terminal.effective_agent_label().map(str::to_string),
                        session: crate::app::creation::terminal_agent_session_info(terminal),
                        agent_incarnation: terminal.agent_incarnation_token(),
                    };
                    terminals_by_id.insert(terminal_id.to_string(), snap.clone());
                    if is_agent {
                        if let Some(name) = agent_name {
                            local_by_name_or_pane.insert(name, snap.clone());
                        }
                        if let Some(pane) = public_pane {
                            local_by_name_or_pane.insert(pane, snap);
                        }
                    }
                }
            }
        }

        let mut remote_by_terminal = std::collections::HashMap::new();
        let mut remote_by_pane = std::collections::HashMap::new();
        let mut remote_by_name = std::collections::HashMap::new();
        {
            let store = self
                .federation
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for agent in store.merged_agents() {
                let reachable = agent.reachability
                    == Some(crate::api::federation_store::Reachability::Reachable);
                let display = agent.name.clone().unwrap_or_else(|| agent.pane_id.clone());
                let snap = RemoteAgentSnapshot {
                    display,
                    pane_id: agent.pane_id.clone(),
                    terminal_id: agent.terminal_id.clone(),
                    agent_label: agent.agent.clone(),
                    session: agent.agent_session.clone(),
                    agent_incarnation: agent.agent_incarnation.clone(),
                    reachable,
                };
                if !snap.terminal_id.is_empty()
                    && (reachable || !remote_by_terminal.contains_key(&snap.terminal_id))
                {
                    remote_by_terminal.insert(snap.terminal_id.clone(), snap.clone());
                }
                if reachable || !remote_by_pane.contains_key(&snap.pane_id) {
                    remote_by_pane.insert(snap.pane_id.clone(), snap.clone());
                }
                if let Some(name) = agent.name {
                    if reachable || !remote_by_name.contains_key(&name) {
                        remote_by_name.insert(name, snap);
                    }
                }
            }
        }

        GramReplyContext {
            terminals_by_id,
            local_by_name_or_pane,
            remote_by_terminal,
            remote_by_pane,
            remote_by_name,
        }
    }
}

fn is_relayed_gram(item: &GramItem) -> bool {
    item.relayed_from.is_some()
        || item.relayed_pane_id.is_some()
        || item.relayed_sender.is_some()
        || (item.sender.is_none() && item.id.starts_with("relay-"))
}

#[derive(Clone)]
struct LocalAgentSnapshot {
    terminal_id: String,
    display: String,
    agent_name: Option<String>,
    pane_id: Option<String>,
    is_agent: bool,
    agent_label: Option<String>,
    session: Option<crate::api::schema::AgentSessionInfo>,
    agent_incarnation: Option<String>,
}

impl LocalAgentSnapshot {
    fn occupant(&self) -> OccupantIdentity {
        OccupantIdentity {
            terminal_id: self.terminal_id.clone(),
            agent: self.agent_label.clone(),
            session: self.session.clone(),
            agent_incarnation: self.agent_incarnation.clone(),
        }
    }

    /// Verify the pane still hosts the same terminal, agent kind, and harness
    /// session (or incarnation) via the unified [`OccupantIdentity::matches_live`] rule.
    fn matches_occupant(&self, expected: &OccupantIdentity) -> bool {
        expected.matches_live(&self.occupant(), self.is_agent)
    }
}

#[derive(Clone)]
struct RemoteAgentSnapshot {
    display: String,
    pane_id: String,
    terminal_id: String,
    agent_label: Option<String>,
    session: Option<crate::api::schema::AgentSessionInfo>,
    agent_incarnation: Option<String>,
    reachable: bool,
}

impl RemoteAgentSnapshot {
    fn occupant(&self) -> OccupantIdentity {
        OccupantIdentity {
            terminal_id: self.terminal_id.clone(),
            agent: self.agent_label.clone(),
            session: self.session.clone(),
            agent_incarnation: self.agent_incarnation.clone(),
        }
    }

    /// Verify the remote pane still matches `expected` via the single unified
    /// [`OccupantIdentity::matches_live`] rule.
    fn matches_occupant(&self, expected: &OccupantIdentity) -> bool {
        expected.matches_live(&self.occupant(), true)
    }

    fn peer_and_target(&self) -> Option<(String, String)> {
        let (alias, target) = self.pane_id.split_once('/')?;
        if alias.is_empty() || target.is_empty() {
            return None;
        }
        Some((alias.to_string(), target.to_string()))
    }
}

enum ResolvedPostTarget {
    /// Live local agent pane (ready for Gitmoot lookup + local `agent.prompt`).
    Local {
        display: String,
        agent_name: Option<String>,
        pane_id: Option<String>,
        expected_occupant: Option<OccupantIdentity>,
        missing_pane_detail: &'static str,
    },
    /// Reachable federated remote agent pane.
    Remote {
        display: String,
        peer_alias: String,
        remote_target: String,
        expected_occupant: Option<OccupantIdentity>,
    },
    /// No live local pane, but `role` looks like a Gitmoot role candidate.
    RoleCandidate {
        to: Option<String>,
        role: String,
        missing_pane_state: StoredNotificationState,
        missing_pane_detail: &'static str,
    },
    /// Known agent target that is currently offline, unreachable, or replaced.
    Offline {
        /// Stored in `GramItem::to` (`None` on occupant/session mismatch or
        /// gone terminal so a replacement session with the same agent name
        /// cannot read the reply in `gram.list --mine`).
        to: Option<String>,
        /// Target label surfaced in `notification.target` for the owner UI.
        notification_target: Option<String>,
        is_remote: bool,
        detail: &'static str,
    },
    /// Message has no agent target (script/cron sender or shared queue).
    NoTarget {
        to: Option<String>,
        detail: &'static str,
    },
}

impl ResolvedPostTarget {
    fn to_label(&self) -> Option<String> {
        match self {
            Self::Local { display, .. } | Self::Remote { display, .. } => Some(display.clone()),
            Self::RoleCandidate { to, .. }
            | Self::Offline { to, .. }
            | Self::NoTarget { to, .. } => to.clone(),
        }
    }

    fn recipient_identity(&self) -> Option<&OccupantIdentity> {
        match self {
            Self::Local {
                expected_occupant, ..
            }
            | Self::Remote {
                expected_occupant, ..
            } => expected_occupant.as_ref(),
            Self::RoleCandidate { .. } | Self::Offline { .. } | Self::NoTarget { .. } => None,
        }
    }

    fn is_remote(&self) -> bool {
        matches!(
            self,
            Self::Remote { .. }
                | Self::Offline {
                    is_remote: true,
                    ..
                }
        )
    }
}

enum PostNotificationPlan {
    None,
    Immediate(StoredNotificationStatus),
    Dispatch(PendingNotifyTarget),
}

fn notification_status(
    status: StoredNotificationState,
    target: Option<String>,
    detail: Option<&str>,
    now_ms: u64,
) -> StoredNotificationStatus {
    StoredNotificationStatus {
        status,
        target,
        via: None,
        detail: detail.map(str::to_string),
        updated_unix_ms: now_ms,
        owner_pid: None,
        owner_socket: None,
        owner_instance_id: None,
    }
}

fn plan_post_notification(
    target: ResolvedPostTarget,
    is_reply: bool,
    should_notify: bool,
    allow_gitmoot: bool,
    runner_ready: Option<bool>,
    now_ms: u64,
) -> PostNotificationPlan {
    if !should_notify {
        return PostNotificationPlan::None;
    }
    let dispatch_or_unavailable = |pending: PendingNotifyTarget| match runner_ready {
        Some(true) => PostNotificationPlan::Dispatch(pending),
        Some(false) => PostNotificationPlan::Immediate(notification_status(
            StoredNotificationState::Failed,
            Some(pending.display_target),
            Some("server is shutting down; notification not sent"),
            now_ms,
        )),
        None => PostNotificationPlan::Immediate(notification_status(
            StoredNotificationState::Failed,
            Some(pending.display_target),
            Some("notification dispatcher unavailable"),
            now_ms,
        )),
    };
    match target {
        ResolvedPostTarget::Local {
            display,
            agent_name,
            pane_id,
            expected_occupant,
            missing_pane_detail,
        } => dispatch_or_unavailable(PendingNotifyTarget {
            display_target: display,
            route: NotifyRoute::Local {
                agent_name,
                pane_id,
                expected_occupant,
                missing_pane_detail: missing_pane_detail.to_string(),
            },
        }),
        ResolvedPostTarget::Remote {
            display,
            peer_alias,
            remote_target,
            expected_occupant,
        } => {
            if is_reply
                && expected_occupant
                    .as_ref()
                    .is_none_or(|occ| !occ.has_verifiable_identity())
            {
                return PostNotificationPlan::Immediate(notification_status(
                    StoredNotificationState::Failed,
                    Some(display),
                    Some(
                        "remote peer did not provide a verifiable agent identity for pinned reply delivery; nothing was sent",
                    ),
                    now_ms,
                ));
            }
            dispatch_or_unavailable(PendingNotifyTarget {
                display_target: display,
                route: NotifyRoute::Federated {
                    peer_alias,
                    remote_target,
                    expected_occupant,
                },
            })
        }
        ResolvedPostTarget::RoleCandidate {
            role,
            missing_pane_state,
            missing_pane_detail,
            ..
        } => {
            if allow_gitmoot {
                dispatch_or_unavailable(PendingNotifyTarget {
                    display_target: role.clone(),
                    route: NotifyRoute::InboxOnly {
                        role,
                        missing_pane_state,
                        missing_pane_detail: missing_pane_detail.to_string(),
                    },
                })
            } else {
                let target =
                    (missing_pane_state != StoredNotificationState::NoTarget).then_some(role);
                PostNotificationPlan::Immediate(notification_status(
                    missing_pane_state,
                    target,
                    Some(missing_pane_detail),
                    now_ms,
                ))
            }
        }
        ResolvedPostTarget::Offline {
            notification_target,
            detail,
            ..
        } => PostNotificationPlan::Immediate(notification_status(
            StoredNotificationState::AgentOffline,
            notification_target,
            Some(detail),
            now_ms,
        )),
        ResolvedPostTarget::NoTarget { detail, .. } => {
            PostNotificationPlan::Immediate(notification_status(
                StoredNotificationState::NoTarget,
                None,
                Some(detail),
                now_ms,
            ))
        }
    }
}

/// Precomputed live agent directory shared by `gram.list` (`reply_target`) and
/// `gram.post` (reply/direct target resolution) so the two cannot disagree.
struct GramReplyContext {
    terminals_by_id: std::collections::HashMap<String, LocalAgentSnapshot>,
    local_by_name_or_pane: std::collections::HashMap<String, LocalAgentSnapshot>,
    remote_by_terminal: std::collections::HashMap<String, RemoteAgentSnapshot>,
    remote_by_pane: std::collections::HashMap<String, RemoteAgentSnapshot>,
    remote_by_name: std::collections::HashMap<String, RemoteAgentSnapshot>,
}

impl GramReplyContext {
    fn lookup_local_agent(&self, target: &str) -> Option<&LocalAgentSnapshot> {
        self.local_by_name_or_pane.get(target).or_else(|| {
            self.terminals_by_id
                .get(target)
                .filter(|snap| snap.is_agent)
        })
    }

    fn remote_matches_alias(snap: &RemoteAgentSnapshot, alias: &str) -> bool {
        snap.pane_id
            .strip_prefix(alias)
            .is_some_and(|rest| rest.starts_with('/'))
    }

    fn lookup_remote_agent(&self, name_or_pane: &str) -> Option<&RemoteAgentSnapshot> {
        self.remote_by_name
            .get(name_or_pane)
            .or_else(|| self.remote_by_pane.get(name_or_pane))
    }

    /// Resolve a target specified explicitly by name or pane id (`to: Some(...)`).
    fn resolve_explicit_target(&self, target: &str) -> ResolvedPostTarget {
        if let Some(snap) = self.lookup_local_agent(target) {
            return ResolvedPostTarget::Local {
                display: snap.display.clone(),
                agent_name: snap.agent_name.clone(),
                pane_id: snap.pane_id.clone().or_else(|| Some(target.to_string())),
                expected_occupant: Some(snap.occupant()),
                missing_pane_detail: "target agent is offline",
            };
        }

        if target.contains('/') {
            if let Some(remote) = self.lookup_remote_agent(target) {
                if remote.reachable {
                    if let Some((peer_alias, remote_target)) = remote.peer_and_target() {
                        let occupant = remote.occupant();
                        return ResolvedPostTarget::Remote {
                            display: remote.display.clone(),
                            peer_alias,
                            remote_target,
                            expected_occupant: occupant
                                .has_verifiable_identity()
                                .then_some(occupant),
                        };
                    }
                }
                return ResolvedPostTarget::Offline {
                    to: Some(remote.display.clone()),
                    notification_target: Some(remote.display.clone()),
                    is_remote: true,
                    detail: "remote agent is offline or unreachable",
                };
            }
            return ResolvedPostTarget::Offline {
                to: Some(target.to_string()),
                notification_target: Some(target.to_string()),
                is_remote: true,
                detail: "remote agent is offline or unreachable",
            };
        }

        if gram_notify::is_valid_gitmoot_role_candidate(target) {
            return ResolvedPostTarget::RoleCandidate {
                to: Some(target.to_string()),
                role: target.to_string(),
                missing_pane_state: StoredNotificationState::AgentOffline,
                missing_pane_detail: "target agent is offline",
            };
        }

        ResolvedPostTarget::Offline {
            to: Some(target.to_string()),
            notification_target: Some(target.to_string()),
            is_remote: false,
            detail: "target agent is offline",
        }
    }

    fn resolve_pinned_local_occupant(
        &self,
        expected: &OccupantIdentity,
        display: Option<String>,
    ) -> ResolvedPostTarget {
        if let Some(snap) = self.terminals_by_id.get(expected.terminal_id.trim()) {
            if !snap.is_agent {
                return ResolvedPostTarget::Offline {
                    to: None,
                    notification_target: Some(snap.display.clone()),
                    is_remote: false,
                    detail: "originating pane is no longer running an agent",
                };
            }
            if !snap.matches_occupant(expected) {
                return ResolvedPostTarget::Offline {
                    to: None,
                    notification_target: display,
                    is_remote: false,
                    detail: "originating pane now hosts a different agent or session",
                };
            }
            return ResolvedPostTarget::Local {
                display: snap.display.clone(),
                agent_name: snap.agent_name.clone(),
                pane_id: snap.pane_id.clone(),
                expected_occupant: Some(snap.occupant()),
                missing_pane_detail: "originating pane is no longer running",
            };
        }
        // Originating terminal is gone: do not set `to` to a name that a
        // replacement session could reuse, and never guess another pane from
        // caller-supplied `from`.
        ResolvedPostTarget::Offline {
            to: None,
            notification_target: display,
            is_remote: false,
            detail: "originating pane is no longer running",
        }
    }

    fn resolve_pinned_remote_occupant(
        &self,
        alias: &str,
        expected: &OccupantIdentity,
        pane_id_hint: Option<&str>,
        display: Option<String>,
    ) -> ResolvedPostTarget {
        if !expected.has_verifiable_identity() {
            return ResolvedPostTarget::Offline {
                to: None,
                notification_target: display,
                is_remote: true,
                detail: "originating remote pane now hosts a different agent or session",
            };
        }
        let by_terminal = (!expected.terminal_id.trim().is_empty())
            .then(|| {
                self.remote_by_terminal
                    .get(expected.terminal_id.trim())
                    .filter(|snap| Self::remote_matches_alias(snap, alias))
            })
            .flatten();
        let by_pane = pane_id_hint
            .and_then(|pane| self.remote_by_pane.get(pane))
            .filter(|snap| Self::remote_matches_alias(snap, alias));

        if let Some(remote) = by_terminal.or(by_pane) {
            if !remote.reachable {
                return ResolvedPostTarget::Offline {
                    to: None,
                    notification_target: display,
                    is_remote: true,
                    detail: "remote agent is offline or unreachable",
                };
            }
            if remote.matches_occupant(expected) {
                if let Some((peer_alias, remote_target)) = remote.peer_and_target() {
                    return ResolvedPostTarget::Remote {
                        display: remote.display.clone(),
                        peer_alias,
                        remote_target,
                        expected_occupant: Some(remote.occupant()),
                    };
                }
            }
            return ResolvedPostTarget::Offline {
                to: None,
                notification_target: display,
                is_remote: true,
                detail: "originating remote pane now hosts a different agent or session",
            };
        }
        ResolvedPostTarget::Offline {
            to: None,
            notification_target: display,
            is_remote: true,
            detail: "remote agent is offline or unreachable",
        }
    }

    /// Resolve the reply target of `parent`.
    ///
    /// Priority for `agent_to_owner`:
    /// 1. Immutable `parent.sender` (`terminal_id` + matching agent kind/session)
    /// 2. Relayed peer (`parent.relayed_from` + verified `parent.relayed_sender`)
    /// 3. Live local/federated agent (or candidate Gitmoot role) for `parent.from`
    /// 4. Fallback `no_target` / `agent_offline`
    ///
    /// For `owner_to_agent`:
    /// 1. Persisted `parent.recipient_identity` (strict occupant match, never
    ///    falling back to reusable display name `parent.to`)
    /// 2. Legacy/unpinned `parent.effective_to().or(parent.grabbed_by)`
    fn resolve_parent_target(&self, parent: &GramItem) -> ResolvedPostTarget {
        match parent.direction {
            StoredDirection::AgentToOwner => {
                if let Some(sender) = parent.sender.as_ref() {
                    let display = (!parent.from.is_empty() && parent.from != "owner")
                        .then(|| parent.from.clone());
                    return self.resolve_pinned_local_occupant(sender, display);
                }

                if let Some(alias) = parent.relayed_from.as_deref() {
                    let display = (!parent.from.is_empty()).then(|| parent.from.clone());
                    let Some(relayed_sender) = parent.relayed_sender.as_ref() else {
                        return ResolvedPostTarget::Offline {
                            to: None,
                            notification_target: display,
                            is_remote: true,
                            detail:
                                "originating remote pane now hosts a different agent or session",
                        };
                    };
                    return self.resolve_pinned_remote_occupant(
                        alias,
                        relayed_sender,
                        parent.relayed_pane_id.as_deref(),
                        display,
                    );
                }

                if self.lookup_local_agent(&parent.from).is_some()
                    || (parent.from.contains('/')
                        && self.lookup_remote_agent(&parent.from).is_some())
                {
                    return self.resolve_explicit_target(&parent.from);
                }

                let display = (!parent.from.is_empty() && parent.from != "owner")
                    .then(|| parent.from.clone());
                if gram_notify::is_valid_gitmoot_role_candidate(&parent.from) {
                    return ResolvedPostTarget::RoleCandidate {
                        to: display,
                        role: parent.from.clone(),
                        missing_pane_state: StoredNotificationState::NoTarget,
                        missing_pane_detail: "no live agent or fleet role matched sender",
                    };
                }
                ResolvedPostTarget::NoTarget {
                    to: display,
                    detail: "sender has no live agent target",
                }
            }
            StoredDirection::OwnerToAgent => {
                if let Some(expected) = parent.recipient_identity.as_ref() {
                    let display = parent.effective_to().map(str::to_string);
                    let remote_alias = expected
                        .terminal_id
                        .trim()
                        .split_once('/')
                        .map(|(alias, _)| alias)
                        .or_else(|| {
                            parent
                                .effective_to()
                                .and_then(|to| to.split_once('/').map(|(alias, _)| alias))
                        });
                    if let Some(alias) = remote_alias {
                        return self.resolve_pinned_remote_occupant(alias, expected, None, display);
                    }
                    return self.resolve_pinned_local_occupant(expected, display);
                }
                if let Some(target) = parent.effective_to().or(parent.grabbed_by.as_deref()) {
                    self.resolve_explicit_target(target)
                } else {
                    ResolvedPostTarget::NoTarget {
                        to: None,
                        detail: "replied message has no target agent",
                    }
                }
            }
        }
    }

    fn reply_target(&self, item: &GramItem, local_only: bool) -> Option<String> {
        if local_only && is_relayed_gram(item) {
            return None;
        }
        match self.resolve_parent_target(item) {
            ResolvedPostTarget::Local { display, .. } => Some(display),
            ResolvedPostTarget::Remote { display, .. } => (!local_only).then_some(display),
            ResolvedPostTarget::RoleCandidate { .. }
            | ResolvedPostTarget::Offline { .. }
            | ResolvedPostTarget::NoTarget { .. } => None,
        }
    }
}

/// Federated machines' display labels by routing alias.
type MachineLabels = std::collections::HashMap<String, String>;

/// The label of the federated machine a relayed Gram came from: resolved from
/// `relayed_from`, or (for legacy records stored before `relayed_from` existed)
/// a `relay-` id with `sender: None` and `<alias>/<name>` in `from`. `None` for
/// local Grams (even when `--from` carries `<alias>/...`), owner posts, or an
/// alias without a label.
fn sender_machine_label<'a>(item: &GramItem, labels: &'a MachineLabels) -> Option<&'a str> {
    if item.direction != StoredDirection::AgentToOwner {
        return None;
    }
    let alias = if let Some(alias) = item.relayed_from.as_deref() {
        alias
    } else if item.sender.is_none() && item.id.starts_with("relay-") {
        let (alias, name) = item.from.split_once('/')?;
        if name.is_empty() {
            return None;
        }
        alias
    } else {
        return None;
    };
    labels.get(alias).map(String::as_str)
}

/// The alert for a new Gram to the owner. It deep-links to the app's Gram
/// page, so it carries no pane or workspace id. A Gram from a labeled
/// federated machine names it the way remote agent alerts do:
/// "llm-opt on Jerry's Mac Studio".
pub(crate) fn gram_push_notification(
    item: &GramItem,
    machine_label: Option<&str>,
    #[cfg(unix)] folder_member_occupants: Option<
        std::collections::BTreeMap<String, Vec<crate::persist::agent_groups::FolderMemberOccupant>>,
    >,
    #[cfg(unix)] folder_eligible: bool,
) -> crate::push::PushNotification {
    let sender = match machine_label {
        Some(label) => {
            let name = item
                .from
                .split_once('/')
                .map_or(item.from.as_str(), |(_, name)| name);
            format!("{name} on {label}")
        }
        None => item.from.clone(),
    };
    let title =
        super::sanitized_notification_text(&sender, 80).unwrap_or_else(|| "New gram".to_string());
    let mut body = super::sanitized_notification_text(&item.text, 240).unwrap_or_default();
    // Note an attachment so a file-only (or captioned) gram reads sensibly on
    // the lock screen. The name is already a sanitized basename.
    if let Some(file) = &item.file {
        let hint = format!("📎 {}", file.name);
        body = if body.is_empty() {
            hint
        } else {
            format!("{body}\n{hint}")
        };
    }
    crate::push::PushNotification {
        turn_origin: None,
        title,
        body,
        pane_id: String::new(),
        workspace_id: String::new(),
        kind: crate::push::PushKind::Gram,
        #[cfg(unix)]
        guest_scope: Some(crate::guest::push::GuestScope::Gram {
            from: item.from.clone(),
            sender: item.sender.clone(),
            sender_agent_name: item.sender_agent_name.clone(),
            gram_id: item.id.clone(),
            created_unix_ms: item.guest_cutoff_unix_ms(),
            sender_default_session: item.sender_default_session == Some(true),
            folder_member_occupants,
            folder_eligible,
        }),
        ask_source: None,
        ask: None,
    }
}

/// A peer cannot collide with another peer's staging upload, even by reusing
/// the same client-chosen upload id.
#[cfg(unix)]
fn relay_upload_id(alias: &str, upload_id: &str) -> String {
    use sha2::{Digest as _, Sha256};
    format!(
        "relay-{:x}",
        Sha256::digest(format!("{alias}\\0{upload_id}"))
    )
}

/// Reject an over-long message, and an empty one unless a file is attached (a
/// file with no caption is fine). Returns the encoded error response, or `None`
/// when the text is acceptable.
fn validate_text(id: &str, text: &str, allow_empty: bool) -> Option<String> {
    if text.is_empty() && !allow_empty {
        return Some(encode_error(
            id.to_string(),
            "invalid_params",
            "text is empty",
        ));
    }
    if text.len() > MAX_TEXT_BYTES {
        return Some(encode_error(
            id.to_string(),
            "invalid_params",
            format!("text exceeds {MAX_TEXT_BYTES} bytes; send large content as a file"),
        ));
    }
    None
}

/// Assemble a staged upload onto `message_id`, returning its metadata for the
/// record. No file → `Ok(None)`. A bad upload (missing/oversized/invalid id or
/// name) returns an encoded error response so the caller can return it directly.
fn attach_file(
    request_id: &str,
    message_id: &str,
    upload: Option<GramFileUpload>,
) -> Result<Option<GramFile>, String> {
    let Some(upload) = upload else {
        return Ok(None);
    };
    if upload.name.trim().is_empty() {
        return Err(encode_error(
            request_id.to_string(),
            "invalid_params",
            "file.name is empty",
        ));
    }
    // The mime is caller-supplied and persisted in gram.json, which the store's
    // byte budget does NOT count (it budgets text). Cap it so a caller cannot
    // smuggle large data through this field and bloat the store past its budget.
    if let Some(err) = validate_mime(request_id, &upload.mime) {
        return Err(err);
    }
    // Finalize is the THIRD writer on a staging file, and it is no longer serialized
    // against appends: before streaming, every chunk ran on this single-threaded app
    // loop, so a finalize could not overlap one. Now appends run on the API server
    // thread, and `finalize` reads the size, hashes the file, then renames it — so a
    // frame landing between the size read and the hash records a sha256 taken over
    // MORE bytes than the recorded size. That is silent corruption of the integrity
    // fields a client verifies a download against, and it is the hazard this lock
    // exists for.
    //
    // A frame arriving after the RENAME is NOT part of it: staging and message paths
    // are `gram-files/.staging/<upload_id>` and `gram-files/<message_id>/<name>`, and
    // the second is not derivable from an upload_id, so a late append creates a fresh
    // orphaned staging file rather than writing into the attachment. Do not widen or
    // narrow this lock on the strength of that; the size/hash window is the reason.
    //
    // The claim is HELD ACROSS the whole sequence, not merely consulted before it: a
    // check that releases the lock and then finalizes still admits a stream that
    // opens in between, which is the same corruption with a narrower window.
    let Some(_claim) = crate::api::UploadClaim::acquire(&upload.upload_id) else {
        return Err(encode_error(
            request_id.to_string(),
            "upload_in_progress",
            // Names the actual wait condition. A client that merely closed its write
            // half has NOT waited: the claim lives until the daemon's serve thread
            // observes that EOF, and it is released before the socket, so reading the
            // upload connection to EOF is the synchronization point.
            "another writer owns this upload_id; read the upload connection to EOF before attaching",
        ));
    };
    match crate::persist::gram_files::finalize(message_id, &upload.upload_id, &upload.name) {
        Ok(finalized) => {
            if upload
                .sha256
                .as_deref()
                .is_some_and(|hash| hash != finalized.sha256.as_str())
            {
                crate::persist::gram_files::remove_message_files(message_id);
                return Err(encode_error(
                    request_id.to_string(),
                    "hash_mismatch",
                    "uploaded bytes do not match the source SHA-256",
                ));
            }
            Ok(Some(GramFile {
                name: finalized.name,
                size: finalized.size,
                mime: upload.mime,
                sha256: finalized.sha256,
            }))
        }
        // A malformed upload (unknown id, empty or oversized staging, bad name) is
        // the caller's mistake; anything else is a real I/O failure.
        Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => Err(encode_error(
            request_id.to_string(),
            "invalid_params",
            err.to_string(),
        )),
        Err(err) => Err(encode_error(
            request_id.to_string(),
            "gram_file_error",
            err.to_string(),
        )),
    }
}

/// Reject a persisted `mime` longer than [`MAX_MIME_BYTES`], so a caller cannot
/// smuggle large data through the one attachment field the store's text budget
/// does not count. Separate from [`validate_label`] because mime has its own,
/// larger bound.
fn validate_mime(id: &str, mime: &str) -> Option<String> {
    if mime.len() > MAX_MIME_BYTES {
        return Some(encode_error(
            id.to_string(),
            "invalid_params",
            format!("file.mime exceeds {MAX_MIME_BYTES} bytes"),
        ));
    }
    None
}

/// Reject a persisted label override (`from`, `to`, `grabbed_by`) longer than
/// [`MAX_LABEL_BYTES`], so a caller cannot bypass the text budget through them.
/// Measured after trimming, matching what the handlers persist.
fn validate_label(id: &str, field: &str, value: Option<&str>) -> Option<String> {
    match value.map(str::trim) {
        Some(value) if value.len() > MAX_LABEL_BYTES => Some(encode_error(
            id.to_string(),
            "invalid_params",
            format!("{field} exceeds {MAX_LABEL_BYTES} bytes"),
        )),
        _ => None,
    }
}

fn gram_unavailable(id: String) -> String {
    encode_error(id, "gram_unavailable", GRAM_UNAVAILABLE)
}

const GRAM_UNAVAILABLE: &str = "gram requires the shared herdrup server";

/// The reply to `gram.get_file` (full attachment or thumbnail). Loads the gram
/// store, checks agent visibility, and reads/encodes the attachment off the app
/// thread.
fn gram_file_response(
    id: String,
    params: &GramGetFileParams,
    caller: Option<AgentCaller<'_>>,
) -> String {
    let Some(item) = crate::persist::gram::load()
        .into_iter()
        .find(|item| item.id == params.id)
    else {
        return encode_error(id, "not_found", "no gram message with that id");
    };
    if caller.is_some_and(|caller| !agent_can_see(&item, caller)) {
        return encode_error(
            id,
            "forbidden",
            "you can only download a file on a message you can see",
        );
    }
    let Some(file) = item.file else {
        return encode_error(id, "no_file", "that message has no attached file");
    };
    if let Some(thumbnail) = params.thumbnail {
        return gram_thumbnail_response(id, item.id, file, thumbnail.max_px);
    }
    match crate::persist::gram_files::read_message_file(&item.id, &file.name) {
        Ok(bytes) => {
            let data_base64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
            encode_success(
                id,
                ResponseResult::GramFileContent {
                    name: file.name,
                    mime: file.mime,
                    size: file.size,
                    data_base64,
                },
            )
        }
        Err(err) => encode_error(id, "gram_file_error", format!("failed to read file: {err}")),
    }
}

/// The reply to `gram.get_file {thumbnail}` for the attachment `file` of
/// `message_id`. Decodes the image on a miss, so it runs off the app thread
/// where it can.
fn gram_thumbnail_response(id: String, message_id: String, file: GramFile, max_px: u32) -> String {
    let load = || crate::persist::gram_files::read_message_file(&message_id, &file.name);
    match crate::gram_thumbnail::file_thumbnail(&file, max_px, load, true) {
        Ok(result) => encode_success(id, result),
        Err(error) => encode_error_body(id, error),
    }
}

fn stored_reply_preview_to_wire(preview: StoredReplyPreview) -> GramReplyPreview {
    GramReplyPreview {
        id: preview.id,
        from: preview.from,
        text_excerpt: preview.text_excerpt,
        has_file: preview.has_file,
    }
}

fn stored_notification_to_wire(status: StoredNotificationStatus) -> GramNotificationStatus {
    GramNotificationStatus {
        status: match status.status {
            StoredNotificationState::Pending => GramNotificationState::Pending,
            StoredNotificationState::DeliveredInbox => GramNotificationState::DeliveredInbox,
            StoredNotificationState::DeliveredPrompt => GramNotificationState::DeliveredPrompt,
            StoredNotificationState::AgentBlocked => GramNotificationState::AgentBlocked,
            StoredNotificationState::AgentOffline => GramNotificationState::AgentOffline,
            StoredNotificationState::NoTarget => GramNotificationState::NoTarget,
            StoredNotificationState::Failed => GramNotificationState::Failed,
            StoredNotificationState::Uncertain => GramNotificationState::Uncertain,
        },
        target: status.target,
        via: status.via,
        detail: status.detail,
        updated_unix_ms: status.updated_unix_ms,
    }
}

fn gram_item_to_info(
    item: GramItem,
    labels: &MachineLabels,
    reply_ctx: Option<&GramReplyContext>,
    local_only: bool,
) -> GramMessageInfo {
    let machine_label = sender_machine_label(&item, labels).map(str::to_owned);
    let reply_target = reply_ctx.and_then(|ctx| ctx.reply_target(&item, local_only));
    // `store_gram_post` refuses these whatever recipient the reply names.
    let reply_allowed = (local_only && is_relayed_gram(&item)).then_some(false);
    GramMessageInfo {
        id: item.id,
        direction: match item.direction {
            StoredDirection::AgentToOwner => GramDirection::AgentToOwner,
            StoredDirection::OwnerToAgent => GramDirection::OwnerToAgent,
        },
        from: item.from,
        to: item.to.filter(|value| !value.is_empty()),
        text: item.text,
        grabbed_by: item.grabbed_by,
        grabbed_unix_ms: item.grabbed_unix_ms,
        created_unix_ms: item.created_unix_ms,
        read_by_owner: item.read_by_owner,
        file: item.file.map(|file| GramFileInfo {
            name: file.name,
            size: file.size,
            mime: file.mime,
            sha256: file.sha256,
        }),
        expired_file: item.expired_file.map(|file| GramFileInfo {
            name: file.name,
            size: file.size,
            mime: file.mime,
            sha256: file.sha256,
        }),
        origin_id: item.origin_id,
        machine_label,
        reply_to: item.reply_to,
        reply_preview: item.reply_preview.map(stored_reply_preview_to_wire),
        notification: item.notification.map(stored_notification_to_wire),
        reply_target,
        reply_allowed,
    }
}

fn addressed_to_caller(item: &GramItem, caller: AgentCaller<'_>) -> bool {
    if item.direction != StoredDirection::OwnerToAgent {
        return false;
    }
    if let Some(expected) = item.recipient_identity.as_ref() {
        return caller
            .occupant
            .is_some_and(|(actual, is_agent)| expected.matches_live(actual, is_agent));
    }
    if let Some(expected) = item.recipient_occupant.as_ref() {
        return caller
            .occupant
            .is_some_and(|(actual, is_agent)| expected.matches_live(actual, is_agent));
    }
    if let Some(expected_terminal_id) = item
        .recipient_terminal_id
        .as_deref()
        .map(str::trim)
        .filter(|tid| !tid.is_empty())
    {
        return caller.occupant.is_some_and(|(actual, is_agent)| {
            is_agent && actual.terminal_id.trim() == expected_terminal_id
        });
    }
    item.effective_to() == Some(caller.identity)
}

/// Whether an agent caller may delete a message: it sent it, it is addressed to
/// it, or it grabbed it. The owner (no caller pane) bypasses this check entirely.
/// This is the same "involved in it" relation the agent view uses for membership,
/// minus the shared open queue — an agent should not be able to delete unclaimed
/// work it never touched out from under the owner.
fn agent_may_delete(item: &GramItem, caller: AgentCaller<'_>) -> bool {
    let sent_by_me =
        item.direction == StoredDirection::AgentToOwner && item.from == caller.identity;
    let addressed_to_me = addressed_to_caller(item, caller);
    let grabbed_by_me = item.grabbed_by.as_deref() == Some(caller.identity);
    sent_by_me || addressed_to_me || grabbed_by_me
}

/// Decide and apply a delete against the in-memory list. `caller` is `None` for
/// the owner (may delete any message) or `Some(caller)` (may delete only a message
/// it is involved in). Returns the outcome plus whether the list changed, matching
/// [`crate::persist::gram::update_if_changed`]'s mutation contract — the store is
/// rewritten only on an actual removal. Pure over the list so the find/authorize/
/// remove logic is unit-tested without an App or the store.
fn apply_delete(
    items: &mut Vec<GramItem>,
    id: &str,
    caller: Option<AgentCaller<'_>>,
) -> (DeleteOutcome, bool) {
    let Some(pos) = items.iter().position(|item| item.id == id) else {
        return (DeleteOutcome::NotFound, false);
    };
    if let Some(caller) = caller {
        if !agent_may_delete(&items[pos], caller) {
            return (DeleteOutcome::Forbidden, false);
        }
    }
    items.remove(pos);
    (DeleteOutcome::Deleted, true)
}

/// Whether a message belongs in an agent's view: the shared ungrabbed queue, an
/// item addressed to it, one it grabbed, or one it sent. This is the audience
/// boundary — an agent may list and download the files of what it can see, but not
/// another agent's direct message (which is how a secret is sent). The owner (no
/// caller pane) can see everything.
fn agent_can_see(item: &GramItem, caller: AgentCaller<'_>) -> bool {
    let addressed_to_me = addressed_to_caller(item, caller);
    let grabbed_by_me = item.grabbed_by.as_deref() == Some(caller.identity);
    let sent_by_relayed_occupant = item.direction == StoredDirection::AgentToOwner
        && item.relayed_from.as_deref().is_some_and(|alias| {
            caller
                .identity
                .split_once('/')
                .is_some_and(|(caller_alias, _)| caller_alias == alias)
        })
        && item.relayed_sender.as_ref().is_some_and(|expected| {
            caller
                .occupant
                .is_some_and(|(actual, is_agent)| expected.matches_live(actual, is_agent))
        });
    let sent_by_me = item.direction == StoredDirection::AgentToOwner
        && (item.from == caller.identity || sent_by_relayed_occupant);
    item.is_open_shared_queue() || addressed_to_me || grabbed_by_me || sent_by_me
}

/// The agent's view: the shared ungrabbed queue, items addressed to it, items it
/// grabbed, and its own sent messages. `only_queue` narrows to just the shared,
/// still-open queue so an agent can quickly scan available work.
fn filter_agent_view(
    items: &[GramItem],
    caller: AgentCaller<'_>,
    only_queue: bool,
) -> Vec<GramItem> {
    items
        .iter()
        .filter(|item| {
            if only_queue {
                return item.is_open_shared_queue();
            }
            agent_can_see(item, caller)
        })
        .cloned()
        .collect()
}

/// The owner's view: the shared open queue (`only_queue`), just unread
/// agent->owner messages (`unread_only`), or everything.
fn filter_owner_view(items: &[GramItem], only_queue: bool, unread_only: bool) -> Vec<GramItem> {
    items
        .iter()
        .filter(|item| {
            if only_queue {
                return item.is_open_shared_queue();
            }
            if unread_only {
                return is_unread(item);
            }
            true
        })
        .cloned()
        .collect()
}

/// An agent->owner message the owner has not read yet — the thing the app's badge
/// counts. Shared by the `unread_only` filter and the whole-list `unread_count`, so
/// the count can never drift from the filter.
fn is_unread(item: &GramItem) -> bool {
    item.direction == StoredDirection::AgentToOwner && !item.read_by_owner
}

/// Fingerprint of a `gram.list` answer, for conditional polling.
///
/// Hashed over the SERIALIZED payload rather than a hand-picked set of fields: the
/// digest then changes exactly when the reply would differ, and a new field on
/// `GramMessageInfo` cannot silently fall outside it. The store id is mixed in so a
/// client pointed at a different store is never told "unchanged" for a list it does
/// not hold.
fn list_digest(store_id: &str, messages: &[GramMessageInfo]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(store_id.as_bytes());
    hasher.update(b"\0");
    match serde_json::to_vec(messages) {
        Ok(bytes) => hasher.update(&bytes),
        // Cannot happen for these types, and must not be papered over with a
        // constant: mix in the error so the digest is at least unique per failure
        // rather than equal across unrelated answers.
        Err(err) => hasher.update(format!("serialize_error:{err}").as_bytes()),
    }
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner_shared(id: &str) -> GramItem {
        GramItem {
            expired_file: None,
            id: id.to_string(),
            direction: StoredDirection::OwnerToAgent,
            from: "owner".to_string(),
            to: None,
            text: "shared task".to_string(),
            grabbed_by: None,
            grabbed_unix_ms: None,
            created_unix_ms: 1,
            read_by_owner: true,
            file: None,
            origin_id: "machine_test".to_string(),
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

    #[test]
    fn agent_view_shows_queue_direct_grabs_and_own_sends() {
        let mut direct = owner_shared("direct");
        direct.to = Some("alpha".to_string());
        let mut grabbed_by_me = owner_shared("mine");
        grabbed_by_me.grabbed_by = Some("alpha".to_string());
        let mut grabbed_by_other = owner_shared("theirs");
        grabbed_by_other.grabbed_by = Some("beta".to_string());
        let mut my_send = owner_shared("sent");
        my_send.direction = StoredDirection::AgentToOwner;
        my_send.from = "alpha".to_string();
        my_send.to = None;

        let items = vec![
            owner_shared("open"),
            direct,
            grabbed_by_me,
            grabbed_by_other,
            my_send,
        ];
        let ids: Vec<String> = filter_agent_view(&items, AgentCaller::named("alpha"), false)
            .into_iter()
            .map(|item| item.id)
            .collect();
        assert!(ids.contains(&"open".to_string()));
        assert!(ids.contains(&"direct".to_string()));
        assert!(ids.contains(&"mine".to_string()));
        assert!(ids.contains(&"sent".to_string()));
        // A shared item grabbed by another agent is hidden.
        assert!(!ids.contains(&"theirs".to_string()));
    }

    #[test]
    fn agent_view_only_queue_is_shared_and_open() {
        let mut grabbed = owner_shared("grabbed");
        grabbed.grabbed_by = Some("beta".to_string());
        let items = vec![owner_shared("open"), grabbed];
        let ids: Vec<String> = filter_agent_view(&items, AgentCaller::named("alpha"), true)
            .into_iter()
            .map(|item| item.id)
            .collect();
        assert_eq!(ids, vec!["open".to_string()]);
    }

    #[test]
    fn owner_view_default_unread_and_queue() {
        let mut unread = owner_shared("unread");
        unread.direction = StoredDirection::AgentToOwner;
        unread.read_by_owner = false;
        let mut read = owner_shared("read");
        read.direction = StoredDirection::AgentToOwner;
        read.read_by_owner = true;
        let mut grabbed = owner_shared("grabbed");
        grabbed.grabbed_by = Some("beta".to_string());

        let items = vec![owner_shared("open"), unread, read, grabbed];

        // Default: everything.
        assert_eq!(filter_owner_view(&items, false, false).len(), 4);
        // unread_only: just the unread agent->owner message.
        let unread_ids: Vec<String> = filter_owner_view(&items, false, true)
            .into_iter()
            .map(|item| item.id)
            .collect();
        assert_eq!(unread_ids, vec!["unread".to_string()]);
        // only_queue: just the shared, still-open item (not the grabbed one).
        let queue_ids: Vec<String> = filter_owner_view(&items, true, false)
            .into_iter()
            .map(|item| item.id)
            .collect();
        assert_eq!(queue_ids, vec!["open".to_string()]);
    }

    #[test]
    fn agent_may_delete_only_own_involvement() {
        // A shared, still-open queue item the agent never touched: not deletable
        // by an agent (only the owner may remove unclaimed work).
        assert!(!agent_may_delete(
            &owner_shared("open"),
            AgentCaller::named("alpha")
        ));

        let mut direct = owner_shared("direct");
        direct.to = Some("alpha".to_string());
        assert!(agent_may_delete(&direct, AgentCaller::named("alpha")));
        assert!(!agent_may_delete(&direct, AgentCaller::named("beta")));

        let mut grabbed = owner_shared("grabbed");
        grabbed.grabbed_by = Some("alpha".to_string());
        assert!(agent_may_delete(&grabbed, AgentCaller::named("alpha")));
        assert!(!agent_may_delete(&grabbed, AgentCaller::named("beta")));

        let mut sent = owner_shared("sent");
        sent.direction = StoredDirection::AgentToOwner;
        sent.from = "alpha".to_string();
        assert!(agent_may_delete(&sent, AgentCaller::named("alpha")));
        assert!(!agent_may_delete(&sent, AgentCaller::named("beta")));
    }

    #[test]
    fn apply_delete_owner_removes_any_message() {
        let mut items = vec![owner_shared("a"), owner_shared("b")];
        let (outcome, changed) = apply_delete(&mut items, "a", None);
        assert!(matches!(outcome, DeleteOutcome::Deleted));
        assert!(changed);
        assert_eq!(
            items.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
            vec!["b"]
        );
    }

    #[test]
    fn apply_delete_agent_only_its_own() {
        let mut direct = owner_shared("direct");
        direct.to = Some("alpha".to_string());
        let mut items = vec![owner_shared("open"), direct];

        // A shared item the agent never touched: forbidden, list unchanged.
        let (outcome, changed) =
            apply_delete(&mut items, "open", Some(AgentCaller::named("alpha")));
        assert!(matches!(outcome, DeleteOutcome::Forbidden));
        assert!(!changed);
        assert_eq!(items.len(), 2);

        // A message addressed to the agent: removed.
        let (outcome, changed) =
            apply_delete(&mut items, "direct", Some(AgentCaller::named("alpha")));
        assert!(matches!(outcome, DeleteOutcome::Deleted));
        assert!(changed);
        assert_eq!(
            items.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
            vec!["open"]
        );
    }

    #[test]
    fn agent_can_see_matches_view_membership() {
        // Shared open queue: visible to any agent.
        assert!(agent_can_see(
            &owner_shared("open"),
            AgentCaller::named("alpha")
        ));

        // A direct message is visible only to its addressee — the audience wall
        // that keeps a secret sent to one agent from another.
        let mut direct = owner_shared("direct");
        direct.to = Some("alpha".to_string());
        assert!(agent_can_see(&direct, AgentCaller::named("alpha")));
        assert!(!agent_can_see(&direct, AgentCaller::named("beta")));

        let mut grabbed = owner_shared("grabbed");
        grabbed.grabbed_by = Some("alpha".to_string());
        assert!(agent_can_see(&grabbed, AgentCaller::named("alpha")));
        assert!(!agent_can_see(&grabbed, AgentCaller::named("beta")));

        let mut sent = owner_shared("sent");
        sent.direction = StoredDirection::AgentToOwner;
        sent.from = "alpha".to_string();
        assert!(agent_can_see(&sent, AgentCaller::named("alpha")));
        assert!(!agent_can_see(&sent, AgentCaller::named("beta")));
    }

    #[test]
    fn apply_delete_missing_id_is_not_found_and_no_change() {
        let mut items = vec![owner_shared("a")];
        let (outcome, changed) = apply_delete(&mut items, "nope", None);
        assert!(matches!(outcome, DeleteOutcome::NotFound));
        assert!(!changed);
        assert_eq!(items.len(), 1);
    }

    #[test]
    fn validate_text_rejects_empty_and_oversized() {
        assert!(validate_text("id", "", false).is_some());
        // Empty is allowed when a file is attached (a caption-less file).
        assert!(validate_text("id", "", true).is_none());
        assert!(validate_text("id", "hello", false).is_none());
        let big = "x".repeat(MAX_TEXT_BYTES + 1);
        assert!(validate_text("id", &big, false).is_some());
        // Even with a file, an over-long caption is rejected.
        assert!(validate_text("id", &big, true).is_some());
        let ok = "x".repeat(MAX_TEXT_BYTES);
        assert!(validate_text("id", &ok, false).is_none());
    }

    #[test]
    fn validate_label_caps_length() {
        assert!(validate_label("id", "from", None).is_none());
        assert!(validate_label("id", "from", Some("alpha")).is_none());
        let big = "x".repeat(MAX_LABEL_BYTES + 1);
        assert!(validate_label("id", "grabbed_by", Some(&big)).is_some());
    }

    #[test]
    fn validate_mime_caps_length() {
        assert!(validate_mime("id", "image/png").is_none());
        assert!(validate_mime("id", &"x".repeat(MAX_MIME_BYTES)).is_none());
        assert!(validate_mime("id", &"x".repeat(MAX_MIME_BYTES + 1)).is_some());
    }

    #[test]
    fn gram_item_to_info_carries_origin_id_to_the_wire() {
        let mut item = owner_shared("m1");
        item.origin_id = "machine_abc123".to_string();
        assert_eq!(
            gram_item_to_info(item, &MachineLabels::new(), None, false).origin_id,
            "machine_abc123"
        );
    }

    #[test]
    fn wire_message_without_origin_id_decodes_to_empty() {
        // A message serialized by an older daemon has no origin_id; it must still
        // decode (empty), so the app keeps rendering old grams. See issue #98.
        let legacy = serde_json::json!({
            "id": "gram-1-2-3",
            "direction": "agent_to_owner",
            "from": "alpha",
            "text": "hi",
            "created_unix_ms": 1u64,
        });
        let info: GramMessageInfo = serde_json::from_value(legacy).unwrap();
        assert_eq!(info.origin_id, "");
    }

    #[test]
    fn gram_send_stamps_and_returns_the_stable_store_origin_id() {
        // Redirect config-home to a throwaway dir so the send writes to a temp
        // store (never the real ~/.config/herdr/gram.json) and machine::get_or_create
        // mints a temp id. nextest runs each test in its own process, so the
        // machine-id OnceLock and this env var stay isolated to this test.
        let _guard = crate::config::test_config_env_lock().lock().unwrap();
        let prev_xdg = std::env::var_os("XDG_CONFIG_HOME");
        let tmp = std::env::temp_dir().join(format!(
            "herdr-gram-origin-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        std::env::set_var("XDG_CONFIG_HOME", &tmp);

        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &crate::config::Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );

        let send = |app: &mut App, req: &str| -> serde_json::Value {
            let raw = app.handle_gram_send(
                req.to_string(),
                GramSendParams {
                    text: "ping".to_string(),
                    caller_pane_id: None,
                    from: Some("tester".to_string()),
                    file: None,
                    caller_occupant: None,
                },
            );
            serde_json::from_str(&raw).unwrap()
        };

        let first = send(&mut app, "req-1");
        let store_id = first["result"]["store_id"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let origin_id = first["result"]["message"]["origin_id"]
            .as_str()
            .unwrap_or("");
        // The mint site actually stamped the stable install id (not an empty string
        // or the volatile pid), and it is echoed on the send response envelope.
        assert!(store_id.starts_with("machine_"), "store_id: {store_id:?}");
        assert_eq!(
            origin_id, store_id,
            "message.origin_id must equal the store it landed in"
        );

        // A second send carries the SAME origin_id — the stability the pid lacked
        // (a restart would have changed the pid segment; the store id does not).
        let second = send(&mut app, "req-2");
        assert_eq!(
            second["result"]["message"]["origin_id"]
                .as_str()
                .unwrap_or(""),
            store_id
        );

        match prev_xdg {
            Some(value) => std::env::set_var("XDG_CONFIG_HOME", value),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn owner_discards_a_staged_upload_but_never_a_posted_one() {
        let _guard = crate::config::test_config_env_lock().lock().unwrap();
        let prev_xdg = std::env::var_os("XDG_CONFIG_HOME");
        let tmp = std::env::temp_dir().join(format!(
            "herdr-gram-discard-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        std::env::set_var("XDG_CONFIG_HOME", &tmp);
        let staging = crate::config::config_dir()
            .join("gram-files")
            .join(".staging");

        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &crate::config::Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );
        let upload = |app: &mut App, upload_id: &str| {
            let raw = app.handle_gram_upload_chunk(
                "u".into(),
                serde_json::from_value(serde_json::json!(
                    {"upload_id": upload_id, "offset": 0, "data_base64": "aGVsbG8="}
                ))
                .unwrap(),
            );
            let reply: serde_json::Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(reply["result"]["type"], "ok", "{reply}");
        };
        let discard = |app: &mut App, upload_id: &str| -> serde_json::Value {
            let raw = app.handle_gram_upload_discard(
                "d".into(),
                GramUploadDiscardParams {
                    upload_id: upload_id.into(),
                },
            );
            serde_json::from_str(&raw).unwrap()
        };
        let post = |app: &mut App, upload_id: &str| -> serde_json::Value {
            let raw = app.handle_gram_post(
                "p".into(),
                serde_json::from_value(serde_json::json!(
                    {"text": "notes", "file": {"upload_id": upload_id, "name": "a.txt", "mime": "text/plain"}}
                ))
                .unwrap(),
            );
            serde_json::from_str(&raw).unwrap()
        };

        // A staged upload is deleted, and can no longer be attached.
        upload(&mut app, "up-removed");
        assert!(staging.join("up-removed").exists());
        let discarded = discard(&mut app, "up-removed");
        assert_eq!(discarded["result"]["type"], "gram_upload_discarded");
        assert_eq!(discarded["result"]["discarded"], true, "{discarded}");
        assert!(!staging.join("up-removed").exists());
        let refused = post(&mut app, "up-removed");
        assert_eq!(refused["error"]["code"], "invalid_params", "{refused}");
        assert!(
            refused["error"]["message"]
                .as_str()
                .unwrap()
                .contains("no staged upload"),
            "{refused}"
        );

        // Unknown and already-discarded ids are a normal `false`, not an error.
        assert_eq!(
            discard(&mut app, "up-removed")["result"]["discarded"],
            false
        );
        assert_eq!(
            discard(&mut app, "never-uploaded")["result"]["discarded"],
            false
        );

        // A posted upload was consumed: discarding it is `false` and the
        // message keeps its file.
        upload(&mut app, "up-posted");
        let posted = post(&mut app, "up-posted");
        let message_id = posted["result"]["message"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(discard(&mut app, "up-posted")["result"]["discarded"], false);
        let file: serde_json::Value = serde_json::from_str(&app.handle_gram_get_file(
            "g".into(),
            GramGetFileParams {
                id: message_id,
                caller_pane_id: None,
                thumbnail: None,
            },
        ))
        .unwrap();
        assert_eq!(file["result"]["data_base64"], "aGVsbG8=", "{file}");

        // A live writer on the id keeps its bytes.
        upload(&mut app, "up-streaming");
        let claim = crate::api::UploadClaim::acquire("up-streaming").unwrap();
        let busy = discard(&mut app, "up-streaming");
        assert_eq!(busy["error"]["code"], "upload_in_progress", "{busy}");
        assert!(staging.join("up-streaming").exists());
        drop(claim);
        assert_eq!(
            discard(&mut app, "up-streaming")["result"]["discarded"],
            true
        );

        match prev_xdg {
            Some(value) => std::env::set_var("XDG_CONFIG_HOME", value),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn get_file_thumbnail_returns_a_cached_preview_dropped_with_the_message() {
        let _guard = crate::config::test_config_env_lock().lock().unwrap();
        let prev_config = std::env::var_os("XDG_CONFIG_HOME");
        let prev_state = std::env::var_os("XDG_STATE_HOME");
        let tmp =
            std::env::temp_dir().join(format!("herdr-gram-thumbnail-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::env::set_var("XDG_CONFIG_HOME", tmp.join("config"));
        std::env::set_var("XDG_STATE_HOME", tmp.join("state"));

        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &crate::config::Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );
        let post = |app: &mut App, upload_id: &str, bytes: &[u8], name: &str, mime: &str| {
            let raw = app.handle_gram_upload_chunk(
                "u".into(),
                serde_json::from_value(serde_json::json!({
                    "upload_id": upload_id,
                    "offset": 0,
                    "data_base64": base64::engine::general_purpose::STANDARD.encode(bytes),
                }))
                .unwrap(),
            );
            assert!(raw.contains("\"ok\""), "{raw}");
            let raw = app.handle_gram_post(
                "p".into(),
                serde_json::from_value(serde_json::json!(
                    {"text": "", "file": {"upload_id": upload_id, "name": name, "mime": mime}}
                ))
                .unwrap(),
            );
            let reply: serde_json::Value = serde_json::from_str(&raw).unwrap();
            reply["result"]["message"].clone()
        };
        let thumbnail = |app: &mut App, message_id: &str, max_px: u32| -> serde_json::Value {
            let raw = app.handle_gram_get_file(
                "t".into(),
                serde_json::from_value(serde_json::json!(
                    {"id": message_id, "thumbnail": {"max_px": max_px}}
                ))
                .unwrap(),
            );
            serde_json::from_str(&raw).unwrap()
        };

        let photo = crate::gram_thumbnail::tests::jpeg_of(1600, 1200);
        let message = post(&mut app, "up-photo", &photo, "photo.jpg", "image/jpeg");
        let message_id = message["id"].as_str().unwrap().to_string();
        let sha256 = message["file"]["sha256"].as_str().unwrap().to_string();

        let reply = thumbnail(&mut app, &message_id, 256);
        let result = &reply["result"];
        assert_eq!(result["type"], "gram_file_thumbnail", "{reply}");
        assert_eq!(result["name"], "photo.jpg");
        assert_eq!(result["size"], photo.len() as u64);
        assert_eq!(result["sha256"], sha256.as_str());
        assert_eq!(
            (result["width"].as_u64(), result["height"].as_u64()),
            (Some(256), Some(192))
        );
        let jpeg = base64::engine::general_purpose::STANDARD
            .decode(result["data_base64"].as_str().unwrap())
            .unwrap();
        assert_eq!(result["thumbnail_size"], jpeg.len() as u64);
        assert_eq!(crate::gram_thumbnail::jpeg_size(&jpeg), Some((256, 192)));

        // Cached by hash and size: served again without the source file.
        let cached = crate::config::state_dir()
            .join("gram-thumbs")
            .join(&sha256)
            .join("256.jpg");
        assert_eq!(std::fs::read(&cached).unwrap(), jpeg);
        std::fs::remove_dir_all(
            crate::config::config_dir()
                .join("gram-files")
                .join(&message_id),
        )
        .unwrap();
        assert_eq!(thumbnail(&mut app, &message_id, 256), reply);
        // A size not cached yet needs the file, which is gone now.
        assert_eq!(
            thumbnail(&mut app, &message_id, 128)["error"]["code"],
            "gram_file_error"
        );
        // An out-of-range size is clamped, onto the cached 16 px minimum here.
        crate::persist::gram_thumbs::put(&sha256, 16, &jpeg);
        assert_eq!(
            thumbnail(&mut app, &message_id, 1)["result"]["type"],
            "gram_file_thumbnail"
        );

        // Not an image: no preview, and the caller fetches the file.
        let notes = post(&mut app, "up-notes", b"hello", "a.txt", "text/plain");
        let reply = thumbnail(&mut app, notes["id"].as_str().unwrap(), 256);
        assert_eq!(reply["error"]["code"], "thumbnail_unavailable", "{reply}");

        // Deleting the only message holding the image drops its previews.
        let deleted = app.handle_gram_delete(
            "d".into(),
            serde_json::from_value(serde_json::json!({"id": message_id})).unwrap(),
        );
        assert!(deleted.contains("\"ok\""), "{deleted}");
        assert!(!cached.exists(), "a deleted image leaves no preview behind");

        // Deleted while its preview renders: the render read the image first
        // and still answers, but leaves no preview behind.
        let message = post(&mut app, "up-again", &photo, "photo.jpg", "image/jpeg");
        let message_id = message["id"].as_str().unwrap().to_string();
        let file = crate::persist::gram::load()
            .into_iter()
            .find(|item| item.id == message_id)
            .and_then(|item| item.file)
            .unwrap();
        let load = || {
            let bytes = crate::persist::gram_files::read_message_file(&message_id, &file.name);
            let deleted = app.handle_gram_delete(
                "d".into(),
                serde_json::from_value(serde_json::json!({"id": message_id})).unwrap(),
            );
            assert!(deleted.contains("\"ok\""), "{deleted}");
            bytes
        };
        let reply = crate::gram_thumbnail::file_thumbnail(&file, 256, load, true);
        assert!(reply.is_ok(), "{reply:?}");
        assert!(!cached.exists(), "a deleted image leaves no preview behind");

        for (key, prev) in [
            ("XDG_CONFIG_HOME", prev_config),
            ("XDG_STATE_HOME", prev_state),
        ] {
            match prev {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Runs `test` on an app whose config and state dirs are a fresh temp dir,
    /// under the env lock.
    fn with_gram_dirs(tag: &str, test: impl FnOnce(&mut App)) {
        let _guard = crate::config::test_config_env_lock().lock().unwrap();
        let tmp = std::env::temp_dir().join(format!("herdr-gram-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let prev: Vec<_> = [("XDG_CONFIG_HOME", "config"), ("XDG_STATE_HOME", "state")]
            .into_iter()
            .map(|(key, dir)| {
                let prev = std::env::var_os(key);
                std::env::set_var(key, tmp.join(dir));
                (key, prev)
            })
            .collect();
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &crate::config::Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );
        test(&mut app);
        for (key, prev) in prev {
            match prev {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Posts `image` as the owner's attachment: its message id, and its file.
    fn post_image(app: &mut App, upload_id: &str, image: &[u8]) -> (String, GramFile) {
        let raw = app.handle_gram_upload_chunk(
            "u".into(),
            serde_json::from_value(serde_json::json!({
                "upload_id": upload_id,
                "offset": 0,
                "data_base64": base64::engine::general_purpose::STANDARD.encode(image),
            }))
            .unwrap(),
        );
        assert!(raw.contains("\"ok\""), "{raw}");
        let raw = app.handle_gram_post(
            "p".into(),
            serde_json::from_value(serde_json::json!({
                "text": "",
                "file": {"upload_id": upload_id, "name": "photo.jpg", "mime": "image/jpeg"},
            }))
            .unwrap(),
        );
        let reply: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let message_id = reply["result"]["message"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let file = crate::persist::gram::load()
            .into_iter()
            .find(|item| item.id == message_id)
            .and_then(|item| item.file)
            .unwrap();
        (message_id, file)
    }

    fn cached_preview(sha256: &str, max_px: u32) -> std::path::PathBuf {
        crate::config::state_dir()
            .join("gram-thumbs")
            .join(sha256)
            .join(format!("{max_px}.jpg"))
    }

    /// Named daemons share the Gram store and the preview cache. A render that
    /// read an image before another daemon deleted it caches no preview after.
    #[test]
    fn a_render_caches_no_preview_of_an_image_another_daemon_deleted_meanwhile() {
        const DELETE: &str = "HERDR_GRAM_THUMBNAIL_TEST_DELETE";
        if let Some(message_id) = std::env::var_os(DELETE) {
            // The other daemon: its own process, on the dirs the test set.
            let message_id = message_id.into_string().unwrap();
            let (outcome, _) = crate::persist::gram::update_if_changed(|items| {
                apply_delete(items, &message_id, None)
            })
            .unwrap();
            assert!(matches!(outcome, DeleteOutcome::Deleted));
            println!("deleted by another process");
            return;
        }
        with_gram_dirs("thumbnail-daemons", |app| {
            let photo = crate::gram_thumbnail::tests::jpeg_of(640, 480);
            let (message_id, file) = post_image(app, "up-photo", &photo);
            let read = || crate::persist::gram_files::read_message_file(&message_id, &file.name);
            assert!(crate::gram_thumbnail::file_thumbnail(&file, 128, read, true).is_ok());
            assert!(cached_preview(&file.sha256, 128).exists());

            let read_then_delete_elsewhere = || {
                let bytes = read();
                let other = std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "app::api::gram::tests::a_render_caches_no_preview_of_an_image_another_daemon_deleted_meanwhile",
                        "--nocapture",
                    ])
                    .env(DELETE, &message_id)
                    .output()
                    .unwrap();
                assert!(other.status.success(), "{other:?}");
                assert!(
                    String::from_utf8_lossy(&other.stdout).contains("deleted by another process")
                );
                bytes
            };
            let reply =
                crate::gram_thumbnail::file_thumbnail(&file, 256, read_then_delete_elsewhere, true);
            assert!(reply.is_ok(), "{reply:?}");
            assert!(!cached_preview(&file.sha256, 128).exists());
            assert!(
                !cached_preview(&file.sha256, 256).exists(),
                "a deleted image leaves no preview behind"
            );

            // Posted again, the same image is cached again.
            let (message_id, file) = post_image(app, "up-again", &photo);
            let read = || crate::persist::gram_files::read_message_file(&message_id, &file.name);
            assert!(crate::gram_thumbnail::file_thumbnail(&file, 256, read, true).is_ok());
            assert!(cached_preview(&file.sha256, 256).exists());
        });
    }

    /// A delete drops the bytes under the store lock with the message, so a
    /// render let in before the delete that reads only after it finds no image
    /// and caches nothing.
    #[test]
    fn a_render_reading_after_a_delete_finds_no_image_and_caches_nothing() {
        with_gram_dirs("thumbnail-delete-order", |app| {
            let photo = crate::gram_thumbnail::tests::jpeg_of(640, 480);
            let (message_id, file) = post_image(app, "up-photo", &photo);
            // The store update `gram.delete` makes.
            let (outcome, _) = crate::persist::gram::update_if_changed(|items| {
                apply_delete(items, &message_id, None)
            })
            .unwrap();
            assert!(matches!(outcome, DeleteOutcome::Deleted));
            let read = || crate::persist::gram_files::read_message_file(&message_id, &file.name);
            assert!(read().is_err(), "the bytes go with the message");
            let reply = crate::gram_thumbnail::file_thumbnail(&file, 256, read, true);
            assert!(
                matches!(&reply, Err(error) if error.code == "gram_file_error"),
                "{reply:?}"
            );
            assert!(!cached_preview(&file.sha256, 256).exists());
        });
    }

    /// The digest must be a function of the ANSWER, so an unchanged store yields the
    /// same fingerprint on every call. Without this the conditional poll never matches
    /// and the whole store ships every 6 seconds, which is the bug being fixed.
    #[test]
    fn list_digest_is_stable_for_the_same_answer() {
        let messages = vec![gram_item_to_info(
            owner_shared("g1"),
            &MachineLabels::new(),
            None,
            false,
        )];
        assert_eq!(
            list_digest("store-1", &messages),
            list_digest("store-1", &messages)
        );
    }

    #[test]
    fn deferred_gram_get_file_answers_full_attachment_on_worker_thread() {
        with_gram_dirs("deferred-full-file", |app| {
            let payload = b"full gram attachment payload for worker thread";
            let (message_id, _file) = post_image(app, "up-full", payload);
            let (tx, rx) = std::sync::mpsc::channel();
            let handled = app.handle_deferred_gram_file_request(
                Request {
                    id: "gf-1".into(),
                    method: Method::GramGetFile(GramGetFileParams {
                        id: message_id,
                        caller_pane_id: None,
                        thumbnail: None,
                    }),
                },
                tx,
            );
            assert!(
                handled,
                "full gram.get_file (thumbnail: None) must be deferred to a worker thread"
            );
            let raw = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(parsed["result"]["type"], "gram_file_content", "{parsed}");
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(parsed["result"]["data_base64"].as_str().unwrap())
                .unwrap();
            assert_eq!(decoded, payload);
        });
    }

    #[test]
    fn full_gram_download_pool_bounds_concurrency_off_calling_thread() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let pool = FullDownloadPool::new("herdr-gram-file-test", 2, 4);
        let caller_tid = std::thread::current().id();
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));

        let submit_job = |idx: usize| {
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            let done_tx = done_tx.clone();
            let started_tx = started_tx.clone();
            let release_rx = Arc::clone(&release_rx);
            let (reply_tx, _reply_rx) = std::sync::mpsc::channel();
            pool.submit(FullDownloadJob {
                id: format!("job-{idx}"),
                reply: reply_tx,
                work: Box::new(move || {
                    assert_ne!(
                        std::thread::current().id(),
                        caller_tid,
                        "download must run off the app thread"
                    );
                    let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
                    peak.fetch_max(cur, Ordering::AcqRel);
                    let _ = started_tx.send(idx);
                    if idx < 2 {
                        let _ = release_rx.lock().unwrap().recv();
                    }
                    if idx == 2 {
                        active.fetch_sub(1, Ordering::AcqRel);
                        panic!("simulated worker panic to verify permit release");
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    active.fetch_sub(1, Ordering::AcqRel);
                    let _ = done_tx.send(idx);
                    String::new()
                }),
            })
        };

        // Start 2 workers that block holding both concurrency permits.
        submit_job(0).unwrap();
        submit_job(1).unwrap();
        let _ = started_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        let _ = started_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();

        // Fill all 4 queued slots while both workers remain busy.
        for idx in 2..6 {
            submit_job(idx).unwrap();
        }

        // Queue is now full (4 queued jobs waiting behind 2 active workers): 7th must be rejected immediately.
        let (busy_tx, _busy_rx) = std::sync::mpsc::channel();
        assert!(matches!(
            pool.submit(FullDownloadJob {
                id: "busy".into(),
                reply: busy_tx,
                work: Box::new(String::new),
            }),
            Err(FullDownloadSubmitError::Busy)
        ));

        // Release both blocked workers and confirm all 5 non-panicking jobs finish.
        release_tx.send(()).unwrap();
        release_tx.send(()).unwrap();
        let mut completed = Vec::new();
        for _ in 0..5 {
            completed.push(
                done_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap(),
            );
        }
        completed.sort_unstable();
        assert_eq!(completed, vec![0, 1, 3, 4, 5]);
        assert!(
            peak.load(Ordering::Acquire) <= 2,
            "peak concurrent full downloads must stay bounded at 2, got {}",
            peak.load(Ordering::Acquire)
        );
    }

    #[test]
    fn deferred_gram_thumbnail_bounds_reader_threads_when_gram_lock_is_held() {
        with_gram_dirs("deferred-thumb-lock", |app| {
            let photo = crate::gram_thumbnail::tests::jpeg_of(640, 480);
            let (message_id, _file) = post_image(app, "up-thumb-lock", &photo);

            let lock_path = crate::config::config_dir().join(".gram.lock");
            let lock_file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&lock_path)
                .unwrap();
            lock_file.lock().unwrap();

            let make_req = |req_id: String| Request {
                id: req_id,
                method: Method::GramGetFile(GramGetFileParams {
                    id: message_id.clone(),
                    caller_pane_id: None,
                    thumbnail: Some(crate::api::schema::GramThumbnailParams { max_px: 128 }),
                }),
            };

            let mut admitted_rxs = Vec::new();
            for i in 0..MAX_CONCURRENT_GRAM_THUMBNAILS {
                let (tx, rx) = std::sync::mpsc::channel();
                assert!(app.handle_deferred_gram_file_request(make_req(format!("w-{i}")), tx));
                admitted_rxs.push(rx);
            }

            // Wait until all worker threads have dequeued their job and are blocked on `.gram.lock`.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while std::time::Instant::now() < deadline {
                let (active, queued) = GRAM_THUMBNAIL_POOL.stats_for_test();
                if active == MAX_CONCURRENT_GRAM_THUMBNAILS && queued == 0 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert_eq!(
                GRAM_THUMBNAIL_POOL.stats_for_test(),
                (MAX_CONCURRENT_GRAM_THUMBNAILS, 0)
            );

            // Fill all queued admission slots without spawning additional reader threads.
            for i in 0..MAX_QUEUED_GRAM_THUMBNAILS {
                let (tx, rx) = std::sync::mpsc::channel();
                assert!(app.handle_deferred_gram_file_request(make_req(format!("q-{i}")), tx));
                admitted_rxs.push(rx);
            }
            assert_eq!(
                GRAM_THUMBNAIL_POOL.stats_for_test(),
                (MAX_CONCURRENT_GRAM_THUMBNAILS, MAX_QUEUED_GRAM_THUMBNAILS)
            );

            // Excess requests must reject immediately with `busy` while `.gram.lock` is still held,
            // never spawning extra reader threads.
            for i in 0..5 {
                let (tx, rx) = std::sync::mpsc::channel();
                assert!(app.handle_deferred_gram_file_request(make_req(format!("b-{i}")), tx));
                let raw = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
                let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
                assert_eq!(
                    parsed["error"]["code"], "busy",
                    "excess thumbnail request must be rejected before spawning a reader thread: {parsed}"
                );
            }
            assert_eq!(
                GRAM_THUMBNAIL_POOL.stats_for_test().0,
                MAX_CONCURRENT_GRAM_THUMBNAILS,
                "active thumbnail reader threads must remain bounded"
            );

            // Release `.gram.lock` and verify every admitted request finishes cleanly.
            drop(lock_file);
            for rx in admitted_rxs {
                let raw = rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
                let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
                assert_eq!(
                    parsed["result"]["type"], "gram_file_thumbnail",
                    "admitted thumbnail request must succeed after lock release: {parsed}"
                );
            }
        });
    }

    /// ...and a function of the CONTENT, so any change the client would render also
    /// changes the digest. Hashing the serialized payload is what buys this for every
    /// field at once, including ones added later.
    #[test]
    fn list_digest_changes_with_content_and_with_the_store() {
        let base = vec![gram_item_to_info(
            owner_shared("g1"),
            &MachineLabels::new(),
            None,
            false,
        )];
        let mut read = owner_shared("g1");
        read.read_by_owner = false;
        let flipped = vec![gram_item_to_info(read, &MachineLabels::new(), None, false)];
        let two = vec![
            gram_item_to_info(owner_shared("g1"), &MachineLabels::new(), None, false),
            gram_item_to_info(owner_shared("g2"), &MachineLabels::new(), None, false),
        ];

        let digest = list_digest("store-1", &base);
        assert_ne!(
            digest,
            list_digest("store-1", &flipped),
            "a read flag change"
        );
        assert_ne!(digest, list_digest("store-1", &two), "a new message");
        assert_ne!(digest, list_digest("store-2", &base), "a different store");
    }

    /// End to end through the real dispatch: a matching digest answers
    /// `gram_list_unchanged` and carries NO messages, and a stale one answers in full.
    /// The "no messages" half is the point — an answer that still shipped the list
    /// would save nothing.
    #[test]
    fn conditional_list_answers_unchanged_only_while_the_digest_matches() {
        let _guard = crate::config::test_config_env_lock().lock().unwrap();
        let prev_xdg = std::env::var_os("XDG_CONFIG_HOME");
        let tmp = std::env::temp_dir().join(format!(
            "herdr-gram-digest-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        std::env::set_var("XDG_CONFIG_HOME", &tmp);

        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &crate::config::Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );
        let list = |app: &mut App, digest: Option<&str>| -> serde_json::Value {
            let raw = app.handle_gram_list(
                "req".to_string(),
                GramListParams {
                    caller_pane_id: None,
                    only_queue: false,
                    unread_only: false,
                    if_unchanged_digest: digest.map(str::to_string),
                    limit: None,
                    before_id: None,
                    caller_occupant: None,
                    local_only: false,
                },
            );
            serde_json::from_str(&raw).unwrap()
        };

        // Seed one message so the answer is not trivially empty.
        app.handle_gram_send(
            "seed".to_string(),
            GramSendParams {
                text: "ping".to_string(),
                caller_pane_id: None,
                from: Some("tester".to_string()),
                file: None,
                caller_occupant: None,
            },
        );

        let full = list(&mut app, None);
        assert_eq!(full["result"]["type"], "gram_list");
        assert_eq!(full["result"]["messages"].as_array().unwrap().len(), 1);
        let digest = full["result"]["digest"].as_str().unwrap().to_string();

        // Omitting the parameter must ALWAYS produce a full list: an old client that
        // knows nothing about digests can never be answered "unchanged".
        assert_eq!(list(&mut app, None)["result"]["type"], "gram_list");

        let unchanged = list(&mut app, Some(&digest));
        assert_eq!(unchanged["result"]["type"], "gram_list_unchanged");
        assert!(
            unchanged["result"]["messages"].is_null(),
            "an unchanged answer must not carry the list it just saved sending"
        );
        assert_eq!(unchanged["result"]["digest"], digest.as_str());

        // A stale digest is answered in full.
        let stale = list(&mut app, Some("not-the-digest"));
        assert_eq!(stale["result"]["type"], "gram_list");
        assert_eq!(stale["result"]["messages"].as_array().unwrap().len(), 1);

        // And a real change invalidates the digest the client holds.
        app.handle_gram_send(
            "seed-2".to_string(),
            GramSendParams {
                text: "second".to_string(),
                caller_pane_id: None,
                from: Some("tester".to_string()),
                file: None,
                caller_occupant: None,
            },
        );
        let after = list(&mut app, Some(&digest));
        assert_eq!(
            after["result"]["type"], "gram_list",
            "a store that moved must not be reported unchanged"
        );
        assert_eq!(after["result"]["messages"].as_array().unwrap().len(), 2);

        match prev_xdg {
            Some(value) => std::env::set_var("XDG_CONFIG_HOME", value),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Seed a private gram store, then read it through the real handler. Paging is
    /// only observable end to end — the cut depends on the audience filter and the
    /// newest-first reverse — so these tests go through `handle_gram_list` and its
    /// encoded answer rather than a helper in isolation.
    fn with_gram_store<T>(items: &[GramItem], body: impl FnOnce(&mut App) -> T) -> T {
        let _guard = crate::config::test_config_env_lock().lock();
        let prev_xdg = std::env::var_os("XDG_CONFIG_HOME");
        let tmp = std::env::temp_dir().join(format!(
            "herdr-gram-page-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        std::env::set_var("XDG_CONFIG_HOME", &tmp);

        for item in items {
            crate::persist::gram::append(item.clone()).unwrap();
        }
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &crate::config::Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );
        let outcome = body(&mut app);

        match prev_xdg {
            Some(value) => std::env::set_var("XDG_CONFIG_HOME", value),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
        let _ = std::fs::remove_dir_all(&tmp);
        outcome
    }

    fn list(app: &mut App, params: GramListParams) -> serde_json::Value {
        serde_json::from_str(&app.handle_gram_list("req".to_string(), params)).unwrap()
    }

    fn page(app: &mut App, limit: Option<usize>, before_id: Option<&str>) -> serde_json::Value {
        list(
            app,
            GramListParams {
                limit,
                before_id: before_id.map(str::to_string),
                ..Default::default()
            },
        )
    }

    fn page_ids(answer: &serde_json::Value) -> Vec<String> {
        answer["result"]["messages"]
            .as_array()
            .expect("a gram_list answer carries messages")
            .iter()
            .map(|message| message["id"].as_str().unwrap().to_string())
            .collect()
    }

    /// Oldest-first, the order the store keeps.
    fn seeded(count: usize) -> Vec<GramItem> {
        (0..count)
            .map(|index| {
                let mut item = owner_shared(&format!("g{index}"));
                item.created_unix_ms = index as u64 + 1;
                item
            })
            .collect()
    }

    /// The compatibility floor: an old client that sends no paging parameters must
    /// get exactly what it got before they existed — every message, newest first —
    /// and `has_more` false, since an unpaged answer already reaches the oldest.
    #[test]
    fn list_without_paging_params_returns_the_whole_list_newest_first() {
        let items = seeded(4);
        let answer = with_gram_store(&items, |app| page(app, None, None));
        assert_eq!(answer["result"]["type"], "gram_list");
        assert_eq!(page_ids(&answer), vec!["g3", "g2", "g1", "g0"]);
        assert_eq!(answer["result"]["has_more"], false);
    }

    #[test]
    fn limit_cuts_the_newest_page_and_reports_more() {
        let items = seeded(5);
        let answer = with_gram_store(&items, |app| page(app, Some(2), None));
        assert_eq!(page_ids(&answer), vec!["g4", "g3"]);
        assert_eq!(answer["result"]["has_more"], true);
    }

    /// A limit past the end is not an edge case for the client to special-case: it
    /// gets the whole list and is told there is nothing older.
    #[test]
    fn limit_larger_than_the_list_returns_everything_with_no_more() {
        let items = seeded(3);
        let answer = with_gram_store(&items, |app| page(app, Some(50), None));
        assert_eq!(page_ids(&answer), vec!["g2", "g1", "g0"]);
        assert_eq!(answer["result"]["has_more"], false);
    }

    /// Walking the cursor is the actual scroll the app performs: every page strictly
    /// older than the last id it holds, no id twice, and the walk terminates covering
    /// the list exactly once. A cursor that were inclusive, or an off-by-one on the
    /// reverse, shows up here as a duplicate or a hole.
    #[test]
    fn walking_before_id_covers_the_list_exactly_once() {
        let items = seeded(7);
        let walked = with_gram_store(&items, |app| {
            let mut seen: Vec<String> = Vec::new();
            let mut cursor: Option<String> = None;
            loop {
                let answer = page(app, Some(3), cursor.as_deref());
                let ids = page_ids(&answer);
                assert!(!ids.is_empty(), "a page with has_more must not be empty");
                for id in &ids {
                    assert!(!seen.contains(id), "page repeated {id}");
                }
                seen.extend(ids.iter().cloned());
                if answer["result"]["has_more"] == false {
                    break;
                }
                cursor = ids.last().cloned();
            }
            seen
        });
        assert_eq!(walked, vec!["g6", "g5", "g4", "g3", "g2", "g1", "g0"]);
    }

    /// A cursor that is not in the list is an error, never a silent page 1: falling
    /// back to the head would re-deliver the newest page on every scroll, so the
    /// reader could never reach older messages.
    #[test]
    fn unknown_before_id_is_rejected() {
        let items = seeded(3);
        let answer = with_gram_store(&items, |app| page(app, Some(2), Some("g-nope")));
        assert_eq!(answer["error"]["code"], "invalid_params");
        assert_eq!(
            answer["error"]["message"], "before_id is not in this list",
            "the client needs to know its cursor aged out, not get page 1 back"
        );
    }

    /// A `before_id` that exists but was filtered OUT of this audience is just as
    /// unusable as one that never existed — it must not silently anchor at the head.
    #[test]
    fn before_id_outside_the_filtered_list_is_rejected() {
        let mut items = seeded(3);
        let mut unread = owner_shared("only-unread");
        unread.direction = StoredDirection::AgentToOwner;
        unread.read_by_owner = false;
        items.push(unread);

        let answer = with_gram_store(&items, |app| {
            list(
                app,
                GramListParams {
                    unread_only: true,
                    before_id: Some("g1".to_string()),
                    ..Default::default()
                },
            )
        });
        assert_eq!(answer["error"]["code"], "invalid_params");
    }

    /// Zero is rejected rather than answered with an empty page: a reader cannot tell
    /// an empty page from the end of the list, so it would simply stop scrolling.
    #[test]
    fn zero_limit_is_rejected() {
        let items = seeded(2);
        let answer = with_gram_store(&items, |app| page(app, Some(0), None));
        assert_eq!(answer["error"]["code"], "invalid_params");
        assert!(answer["result"].is_null());
    }

    /// ...but an over-large limit is CLAMPED, not rejected: an over-eager client
    /// still gets a valid bounded page it can page onward from.
    #[test]
    fn limit_above_the_cap_is_clamped_not_rejected() {
        let items = seeded(GRAM_LIST_MAX_LIMIT + 3);
        let answer = with_gram_store(&items, |app| page(app, Some(GRAM_LIST_MAX_LIMIT * 4), None));
        assert_eq!(answer["result"]["type"], "gram_list");
        assert_eq!(
            answer["result"]["messages"].as_array().unwrap().len(),
            GRAM_LIST_MAX_LIMIT
        );
        assert_eq!(
            answer["result"]["has_more"], true,
            "a clamped page must still admit that older messages remain"
        );
    }

    /// The badge and Read-all read the inbox, not the window: unread messages that
    /// fall entirely outside page 1 must still be counted. Here every unread message
    /// is older than the page, so a count taken over the page would report zero.
    #[test]
    fn unread_count_covers_the_whole_filtered_list_not_the_page() {
        let mut items: Vec<GramItem> = (0..3)
            .map(|index| {
                let mut unread = owner_shared(&format!("old-unread-{index}"));
                unread.direction = StoredDirection::AgentToOwner;
                unread.read_by_owner = false;
                unread.created_unix_ms = index as u64 + 1;
                unread
            })
            .collect();
        items.extend((0..4).map(|index| {
            let mut item = owner_shared(&format!("new-read-{index}"));
            item.created_unix_ms = index as u64 + 10;
            item
        }));

        let answer = with_gram_store(&items, |app| page(app, Some(2), None));
        assert_eq!(page_ids(&answer), vec!["new-read-3", "new-read-2"]);
        assert_eq!(answer["result"]["unread_count"], 3);
    }

    /// Conditional fetch is HEAD-only. With a cursor the client is asking for a page
    /// it does not hold, so a matching digest must not short-circuit it; without one,
    /// the unchanged answer still works. The digest itself stays a fingerprint of the
    /// full list, so the same value keeps working for the cheap head poll.
    #[test]
    fn digest_short_circuits_the_head_but_never_an_older_page() {
        let items = seeded(5);
        with_gram_store(&items, |app| {
            let head = page(app, Some(2), None);
            let digest = head["result"]["digest"].as_str().unwrap().to_string();

            let unchanged = list(
                app,
                GramListParams {
                    limit: Some(2),
                    if_unchanged_digest: Some(digest.clone()),
                    ..Default::default()
                },
            );
            assert_eq!(unchanged["result"]["type"], "gram_list_unchanged");

            let older = list(
                app,
                GramListParams {
                    limit: Some(2),
                    before_id: Some("g3".to_string()),
                    if_unchanged_digest: Some(digest.clone()),
                    ..Default::default()
                },
            );
            assert_eq!(
                older["result"]["type"], "gram_list",
                "an older page must be answered even while the head is unchanged"
            );
            assert_eq!(page_ids(&older), vec!["g2", "g1"]);

            // The digest a paging client polls with is the FULL list's, so it does not
            // move when the page size does.
            let wider = page(app, Some(4), None);
            assert_eq!(wider["result"]["digest"].as_str().unwrap(), digest);
        });
    }

    /// The agent view pages on the same terms, over its own audience: the cursor
    /// indexes the filtered list, so an item the agent cannot see is neither a page
    /// entry nor a usable anchor.
    #[test]
    fn agent_view_pages_over_its_own_audience() {
        let mut items = seeded(4);
        let mut other = owner_shared("addressed-elsewhere");
        other.to = Some("someone-else".to_string());
        other.created_unix_ms = 99;
        items.push(other);

        let (first, second) = with_gram_store(&items, |app| {
            app.state.workspaces = vec![crate::workspace::Workspace::test_new("gram-paging")];
            app.state.ensure_test_terminals();
            let pane_id = app.state.workspaces[0].tabs[0].root_pane;
            let caller = app.public_pane_id(0, pane_id).unwrap();

            let first = list(
                app,
                GramListParams {
                    caller_pane_id: Some(caller.clone()),
                    limit: Some(2),
                    ..Default::default()
                },
            );
            let cursor = page_ids(&first).last().unwrap().clone();
            let second = list(
                app,
                GramListParams {
                    caller_pane_id: Some(caller),
                    limit: Some(2),
                    before_id: Some(cursor),
                    ..Default::default()
                },
            );
            (first, second)
        });

        // The direct message to another agent is invisible here, so it is not the
        // newest entry the way it would be in the owner view.
        assert_eq!(page_ids(&first), vec!["g3", "g2"]);
        assert_eq!(first["result"]["has_more"], true);
        assert_eq!(page_ids(&second), vec!["g1", "g0"]);
        assert_eq!(second["result"]["has_more"], false);
    }

    /// Paging did not open a back door for the owner-only filter: `unread_only` with a
    /// caller pane is still rejected rather than quietly ignored.
    #[test]
    fn unread_only_with_a_caller_pane_is_still_rejected() {
        let items = seeded(2);
        let answer = with_gram_store(&items, |app| {
            app.state.workspaces = vec![crate::workspace::Workspace::test_new("gram-unread")];
            app.state.ensure_test_terminals();
            let pane_id = app.state.workspaces[0].tabs[0].root_pane;
            let caller = app.public_pane_id(0, pane_id).unwrap();
            list(
                app,
                GramListParams {
                    caller_pane_id: Some(caller),
                    unread_only: true,
                    limit: Some(1),
                    ..Default::default()
                },
            )
        });
        assert_eq!(answer["error"]["code"], "invalid_params");
    }

    /// A federated machine's agent as the coordinator caches it, stamped with
    /// the machine's label.
    fn labeled_peer_agent(alias: &str, label: &str) -> crate::api::schema::AgentInfo {
        serde_json::from_value(serde_json::json!({
            "terminal_id": format!("{alias}/t1"),
            "name": format!("{alias}/llm-opt"),
            "agent": "omp",
            "agent_status": "idle",
            "workspace_id": format!("{alias}/w1"),
            "tab_id": format!("{alias}/w1:t1"),
            "pane_id": format!("{alias}/w1-1"),
            "focused": false,
            "revision": 1,
            "machine_id": alias,
            "machine_label": label,
            "reachability": "reachable",
        }))
        .unwrap()
    }

    #[test]
    fn owner_list_labels_only_grams_relayed_from_a_labeled_machine() {
        const STUDIO: &str = "8195b6326f748f4da1945364a4e205b9";
        let sent = |id: &str, from: &str, relayed_from: Option<&str>| GramItem {
            direction: StoredDirection::AgentToOwner,
            from: from.to_string(),
            to: None,
            read_by_owner: false,
            relayed_from: relayed_from.map(str::to_string),
            ..owner_shared(id)
        };
        let mut post = owner_shared("post");
        post.to = Some(format!("{STUDIO}/llm-opt"));
        let items = [
            sent("relayed", &format!("{STUDIO}/llm-opt"), Some(STUDIO)),
            // Legacy relayed record (no `relayed_from` field yet, `relay-` id, `sender: None`).
            sent("relay-legacy", &format!("{STUDIO}/llm-opt"), None),
            sent(
                "unknown",
                "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f/llm-opt",
                Some("0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"),
            ),
            // An explicit peer without a display label is labeled by its alias.
            sent("bare", "home/builder", Some("home")),
            sent("local", "llm-local", None),
            // A local `--from <peer>/custom` override must NOT inherit a peer label (#279).
            sent("gram-local-slash", &format!("{STUDIO}/custom"), None),
            post,
        ];
        let answer = with_gram_store(&items, |app| {
            {
                let mut store = app.federation.lock().unwrap();
                for (alias, label) in [(STUDIO, "Jerry's Mac Studio"), ("home", "home")] {
                    store.set_peer(
                        alias,
                        crate::api::federation_store::PeerCacheEntry::reachable(
                            vec![labeled_peer_agent(alias, label)],
                            std::time::Instant::now(),
                        ),
                    );
                }
            }
            list(app, GramListParams::default())
        });
        let messages = answer["result"]["messages"].as_array().unwrap();
        let mut labels: Vec<_> = messages
            .iter()
            .map(|message| {
                (
                    message["id"].as_str().unwrap(),
                    message["from"].as_str().unwrap(),
                    message
                        .get("machine_label")
                        .and_then(|label| label.as_str()),
                )
            })
            .collect();
        labels.sort_unstable();
        assert_eq!(
            labels,
            [
                ("bare", "home/builder", None),
                (
                    "gram-local-slash",
                    "8195b6326f748f4da1945364a4e205b9/custom",
                    None
                ),
                ("local", "llm-local", None),
                ("post", "owner", None),
                (
                    "relay-legacy",
                    "8195b6326f748f4da1945364a4e205b9/llm-opt",
                    Some("Jerry's Mac Studio")
                ),
                (
                    "relayed",
                    "8195b6326f748f4da1945364a4e205b9/llm-opt",
                    Some("Jerry's Mac Studio")
                ),
                ("unknown", "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f/llm-opt", None),
            ],
            "{answer}"
        );
    }

    #[test]
    fn peer_presentation_resolves_gram_machine_label_with_empty_or_unpolled_roster() {
        const STUDIO: &str = "8195b6326f748f4da1945364a4e205b9";
        let relayed = GramItem {
            direction: StoredDirection::AgentToOwner,
            from: format!("{STUDIO}/llm-opt"),
            to: None,
            read_by_owner: false,
            relayed_from: Some(STUDIO.to_string()),
            ..owner_shared("relay-old")
        };

        // 1. Peer presentation recorded before any poll succeeds (no PeerCacheEntry).
        // 2. Peer entry exists with empty agents and workspaces.
        // 3. Label rename updates machine_label with empty roster; removal drops it.
        with_gram_store(&[relayed], |app| {
            {
                let mut store = app.federation.lock().unwrap();
                store.update_peer_presentation(STUDIO, Some(STUDIO), "Jerry's Mac Studio");
            }
            let before_poll = list(app, GramListParams::default());
            assert_eq!(
                before_poll["result"]["messages"][0]["machine_label"], "Jerry's Mac Studio",
                "unpolled labeled peer must resolve machine_label: {before_poll}"
            );

            {
                let mut store = app.federation.lock().unwrap();
                store.set_peer(
                    STUDIO,
                    crate::api::federation_store::PeerCacheEntry::reachable(
                        Vec::new(),
                        std::time::Instant::now(),
                    ),
                );
            }
            let empty_roster = list(app, GramListParams::default());
            assert_eq!(
                empty_roster["result"]["messages"][0]["machine_label"], "Jerry's Mac Studio",
                "empty cached roster must keep presentation label: {empty_roster}"
            );

            {
                let mut store = app.federation.lock().unwrap();
                store.update_peer_presentation(STUDIO, Some(STUDIO), "Renamed Studio");
            }
            let renamed = list(app, GramListParams::default());
            assert_eq!(
                renamed["result"]["messages"][0]["machine_label"],
                "Renamed Studio"
            );

            {
                let mut store = app.federation.lock().unwrap();
                store.remove_peer(STUDIO);
            }
            let removed = list(app, GramListParams::default());
            assert!(
                removed["result"]["messages"][0]
                    .get("machine_label")
                    .is_none(),
                "removed peer must drop machine_label: {removed}"
            );

            // 4. End-to-end via FederationPeerManager::reconcile before any poll
            // succeeds: a configured labeled peer with no cached entry resolves
            // its label immediately, and dropping it clears the label.
            let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
            let manager = crate::api::federation_manager::FederationPeerManager::new(
                std::sync::Arc::clone(&app.federation),
                crate::api::EventHub::default(),
                std::sync::Arc::clone(&running),
            );
            manager.reconcile(&[crate::config::FederationPeer {
                alias: STUDIO.to_string(),
                display_label: Some("Manager Studio".to_string()),
                endpoint: None,
                profile_id: Some(STUDIO.to_string()),
                remote_session: None,
                token_file: None,
                expected_node_id: None,
                capability: crate::config::CapabilityTier::Admin,
            }]);
            let reconciled = list(app, GramListParams::default());
            assert_eq!(
                reconciled["result"]["messages"][0]["machine_label"], "Manager Studio",
                "reconciled peer must resolve machine_label before any poll: {reconciled}"
            );
            manager.reconcile(&[]);
            let cleared = list(app, GramListParams::default());
            assert!(
                cleared["result"]["messages"][0]
                    .get("machine_label")
                    .is_none(),
                "evicted peer must clear machine_label: {cleared}"
            );
            running.store(false, std::sync::atomic::Ordering::Release);
            manager.join_all();
        });
    }

    #[test]
    fn local_gram_send_with_peer_prefix_from_omits_machine_label_and_push_attribution() {
        with_gram_store(&[], |app| {
            app.state.workspaces = vec![crate::workspace::Workspace::test_new("gram-local-from")];
            app.state.ensure_test_terminals();
            let pane_id = app.state.workspaces[0].tabs[0].root_pane;
            let caller = app.public_pane_id(0, pane_id).unwrap();
            app.federation
                .lock()
                .unwrap()
                .update_peer_presentation("home", None, "Home Box");
            app.state.push_config = crate::config::PushConfig {
                mode: crate::config::PushMode::Direct,
                enabled: true,
                key_path: Some("/tmp/AuthKey.p8".to_string()),
                key_id: Some("ABC123DEFG".to_string()),
                team_id: Some("TEAM123456".to_string()),
                topic: Some("app.herdr.ios".to_string()),
                ..crate::config::PushConfig::default()
            };
            let capture = crate::push::test_sink::Capture::install();

            for (req_id, caller_pane_id) in [("local-no-pane", None), ("local-pane", Some(caller))]
            {
                let sent: serde_json::Value = serde_json::from_str(&app.handle_gram_send(
                    req_id.into(),
                    GramSendParams {
                        text: format!("hello {req_id}"),
                        caller_pane_id,
                        from: Some("home/custom".to_string()),
                        file: None,
                        caller_occupant: None,
                    },
                ))
                .unwrap();
                let message = &sent["result"]["message"];
                assert_eq!(message["from"], "home/custom", "{sent}");
                assert!(
                    message.get("machine_label").is_none(),
                    "local gram.send must omit machine_label even when from matches a peer prefix: {sent}"
                );
            }

            let alerts = capture.take().alerts;
            assert_eq!(alerts.len(), 2, "{alerts:?}");
            for alert in alerts {
                assert_eq!(
                    alert.title, "home/custom",
                    "local push must not attribute to peer label"
                );
            }

            let listed = list(app, GramListParams::default());
            for message in listed["result"]["messages"].as_array().unwrap() {
                assert_eq!(message["from"], "home/custom");
                assert!(
                    message.get("machine_label").is_none(),
                    "gram.list must omit machine_label for local gram: {listed}"
                );
            }
        });
    }

    #[cfg(unix)]
    mod relay_reload {
        use super::*;

        const PEER: &str = "8195b6326f748f4da1945364a4e205b9";
        const COORDINATOR: &str = "machine_f872cca4c7743d39c1fad1fa5a74a087";

        /// Every test here repoints `XDG_CONFIG_HOME` and the config path and
        /// reloads the process-wide relay policy, so it holds the config env
        /// lock for its whole run. Without it, under `cargo test` threads it
        /// swaps the config home out from under the other env-locked tests.
        /// Serialized, each test also starts from an empty policy (see
        /// [`app_with_config_file`]), not the one the previous test left.
        fn env_lock() -> std::sync::MutexGuard<'static, ()> {
            crate::config::test_config_env_lock()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }

        fn app_with_config_file() -> (App, std::path::PathBuf) {
            let tmp = std::env::temp_dir().join(format!(
                "herdr-gram-relay-reload-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&tmp).unwrap();
            std::env::set_var("XDG_CONFIG_HOME", &tmp);
            std::env::remove_var(crate::api::gram_relay::PEERS_ENV);
            std::env::remove_var(crate::api::gram_relay::SOCKET_ENV);
            crate::api::gram_relay::apply_config(&crate::config::Config::default().gram_relay);
            let path = tmp.join("config.toml");
            std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);
            let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
            let app = App::new(
                &crate::config::Config::default(),
                crate::app::AppPolicy::TEST,
                None,
                api_rx,
                crate::api::EventHub::default(),
            );
            (app, path)
        }

        fn reload(
            app: &mut App,
            path: &std::path::Path,
            toml: &str,
        ) -> crate::config::ConfigReloadStatus {
            std::fs::write(path, toml).unwrap();
            app.apply_config_from_disk(false).status
        }

        fn relay_list(app: &mut App) -> serde_json::Value {
            serde_json::from_str(&app.handle_gram_relay(
                "relay".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::List(GramListParams {
                        caller_pane_id: None,
                        only_queue: false,
                        unread_only: false,
                        if_unchanged_digest: None,
                        limit: None,
                        before_id: None,
                        caller_occupant: None,
                        local_only: false,
                    }),
                },
            ))
            .unwrap()
        }

        fn status(app: &App) -> serde_json::Value {
            serde_json::from_str::<serde_json::Value>(&app.handle_gram_relay_status("s".into()))
                .unwrap()["result"]
                .clone()
        }

        #[test]
        fn reload_grants_then_revokes_a_peer_without_restart() {
            let _env = env_lock();
            let (mut app, path) = app_with_config_file();
            assert_eq!(relay_list(&mut app)["error"]["code"], "forbidden");

            reload(
                &mut app,
                &path,
                &format!("[gram_relay]\npeers = [\"{PEER}\"]\n"),
            );
            let granted = relay_list(&mut app);
            assert_ne!(granted["error"]["code"], "forbidden", "{granted}");
            assert_eq!(status(&app)["coordinator"]["source"], "config");
            assert_eq!(
                status(&app)["coordinator"]["effective"],
                serde_json::json!([PEER])
            );

            reload(&mut app, &path, "");
            assert_eq!(relay_list(&mut app)["error"]["code"], "forbidden");
            assert_eq!(
                status(&app)["coordinator"]["effective"],
                serde_json::Value::Null
            );
        }

        #[test]
        fn explicit_empty_peers_revoke_a_peer_the_legacy_env_still_names() {
            let _env = env_lock();
            let (mut app, path) = app_with_config_file();
            std::env::set_var(crate::api::gram_relay::PEERS_ENV, PEER);
            reload(
                &mut app,
                &path,
                &format!("[gram_relay]\npeers = [\"{PEER}\"]\n"),
            );
            assert_ne!(relay_list(&mut app)["error"]["code"], "forbidden");
            assert_eq!(status(&app)["coordinator"]["source"], "config");

            reload(&mut app, &path, "[gram_relay]\npeers = []\n");
            assert_eq!(relay_list(&mut app)["error"]["code"], "forbidden");
            let coordinator = status(&app)["coordinator"].clone();
            assert_eq!(coordinator["configured"], serde_json::json!([]));
            assert_eq!(coordinator["environment"], "present");
            assert_eq!(coordinator["effective"], serde_json::Value::Null);
            assert_eq!(coordinator["error"], "conflict");
            std::env::remove_var(crate::api::gram_relay::PEERS_ENV);
        }

        #[test]
        fn invalid_reload_keeps_the_previous_effective_setting() {
            let _env = env_lock();
            let (mut app, path) = app_with_config_file();
            reload(
                &mut app,
                &path,
                &format!("[gram_relay]\npeers = [\"{PEER}\"]\ncoordinator_machine_id = \"{COORDINATOR}\"\n"),
            );
            let before = status(&app)["remote"]["effective_socket"].clone();
            assert!(before.is_string());

            let outcome = reload(
                &mut app,
                &path,
                "[gram_relay]\npeers = []\ncoordinator_machine_id = \"not-a-machine\"\n",
            );
            assert_eq!(outcome, crate::config::ConfigReloadStatus::Partial);
            assert_ne!(relay_list(&mut app)["error"]["code"], "forbidden");
            let after = status(&app);
            assert_eq!(after["remote"]["effective_socket"], before);
            assert_eq!(after["remote"]["error"], "invalid_config");
            assert_eq!(after["coordinator"]["error"], "invalid_config");
            assert!(after["remote"]["message"]
                .as_str()
                .unwrap()
                .contains("coordinator_machine_id"));
        }

        #[test]
        fn remote_socket_follows_reload() {
            let _env = env_lock();
            let (mut app, path) = app_with_config_file();
            let own = crate::persist::machine::get_or_create();
            reload(
                &mut app,
                &path,
                &format!("[gram_relay]\ncoordinator_machine_id = \"{COORDINATOR}\"\n"),
            );
            let expected = crate::api::gram_relay::reverse_socket_path(COORDINATOR, &own);
            assert_eq!(
                crate::api::gram_relay::policy().remote_socket(),
                Some(expected.clone())
            );
            let remote = status(&app)["remote"].clone();
            assert_eq!(remote["effective_socket"], expected.display().to_string());
            assert_eq!(remote["environment"], "absent");
            assert_eq!(remote["accepting"], false);

            reload(&mut app, &path, "");
            assert_eq!(crate::api::gram_relay::policy().remote_socket(), None);
            assert_eq!(status(&app)["remote"]["accepting"], serde_json::Value::Null);
        }

        /// A coordinator allowing `PEER`, whose roster has `llm-opt` in pane
        /// `w1-1` and `other-agent` in `w1-2`, merged as the coordinator's
        /// federation poll merges them: every name and id `PEER/`-qualified.
        fn coordinator() -> App {
            coordinator_with_config().0
        }

        /// [`coordinator`] with its config file, for a test that reloads it.
        fn coordinator_with_config() -> (App, std::path::PathBuf) {
            let (mut app, path) = app_with_config_file();
            reload(
                &mut app,
                &path,
                &format!("[gram_relay]\npeers = [\"{PEER}\"]\n"),
            );
            cache_peer(
                &mut app,
                PEER,
                "Jerrys-Mac-Studio",
                &[("w1-1", "llm-opt"), ("w1-2", "other-agent")],
            );
            (app, path)
        }

        /// Cache saved peer `alias`'s reachable roster of `(pane, name)`
        /// agents as the coordinator's federation poll merges it.
        fn cache_peer(app: &mut App, alias: &str, label: &str, roster: &[(&str, &str)]) {
            let presentation = crate::api::federation_manager::PeerPresentation {
                profile_id: Some(alias.into()),
                label: label.into(),
            };
            let agents = roster
                .iter()
                .map(|(pane, name)| {
                    let local = serde_json::from_value(serde_json::json!({
                        "terminal_id": format!("term_65c2c15717c84.{pane}"),
                        "name": name,
                        "agent": "omp",
                        "agent_status": "idle",
                        "workspace_id": "w1",
                        "tab_id": "w1:t1",
                        "pane_id": pane,
                        "focused": false,
                        "revision": 1,
                    }))
                    .unwrap();
                    crate::api::prefix_remote_agent(alias, &presentation, local).unwrap()
                })
                .collect();
            app.federation.lock().unwrap().set_peer(
                alias,
                crate::api::federation_store::PeerCacheEntry::reachable(
                    agents,
                    std::time::Instant::now(),
                ),
            );
        }

        /// A saved peer the coordinator caches but the relay policy never names.
        const UNLISTED_PEER: &str = "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f";

        /// [`coordinator`] that also caches `UNLISTED_PEER`, running `builder`.
        fn coordinator_with_unlisted_peer() -> (App, std::path::PathBuf) {
            let (mut app, path) = coordinator_with_config();
            cache_peer(&mut app, UNLISTED_PEER, "Build box", &[("w1-1", "builder")]);
            (app, path)
        }

        /// Each `agent.list` row's name and `gram_reachable`, sorted by name.
        fn gram_reachable_rows(app: &mut App) -> Vec<(String, serde_json::Value)> {
            let list: serde_json::Value = serde_json::from_str(&app.handle_agent_list(
                "l".into(),
                crate::api::schema::AgentListParams { local_only: false },
            ))
            .unwrap();
            assert_eq!(
                list["result"]["origin_capabilities"]["gram_reachable"], true,
                "{list}"
            );
            let mut rows: Vec<_> = list["result"]["agents"]
                .as_array()
                .unwrap()
                .iter()
                .map(|agent| {
                    (
                        agent["name"].as_str().unwrap_or_default().to_owned(),
                        agent["gram_reachable"].clone(),
                    )
                })
                .collect();
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            rows
        }

        fn post_to(app: &mut App, to: &str) -> serde_json::Value {
            serde_json::from_str(&app.handle_gram_post(
                "p".into(),
                serde_json::from_value(serde_json::json!({"text": "notes", "to": to})).unwrap(),
            ))
            .unwrap()
        }

        #[test]
        fn agent_list_says_which_peers_gram_post_can_reach() {
            let _env = env_lock();
            let (mut app, _path) = coordinator_with_unlisted_peer();
            assert_eq!(
                gram_reachable_rows(&mut app),
                vec![
                    (format!("{UNLISTED_PEER}/builder"), serde_json::json!(false)),
                    (format!("{PEER}/llm-opt"), serde_json::json!(true)),
                    (format!("{PEER}/other-agent"), serde_json::json!(true)),
                ]
            );
        }

        #[test]
        fn gram_reachable_follows_reload() {
            let _env = env_lock();
            let (mut app, path) = coordinator_with_unlisted_peer();
            reload(
                &mut app,
                &path,
                &format!("[gram_relay]\npeers = [\"{PEER}\", \"{UNLISTED_PEER}\"]\n"),
            );
            assert!(
                gram_reachable_rows(&mut app)
                    .iter()
                    .all(|(_, reachable)| reachable == true),
                "{:?}",
                gram_reachable_rows(&mut app)
            );

            reload(&mut app, &path, "");
            assert!(
                gram_reachable_rows(&mut app)
                    .iter()
                    .all(|(_, reachable)| reachable == false),
                "{:?}",
                gram_reachable_rows(&mut app)
            );
        }

        /// The field only reports the check `gram.post` already makes: a post
        /// to a row marked unreachable is rejected exactly as before.
        #[test]
        fn gram_post_accepts_exactly_the_rows_marked_gram_reachable() {
            let _env = env_lock();
            let (mut app, _path) = coordinator_with_unlisted_peer();
            let unlisted = format!("{UNLISTED_PEER}/builder");
            let rejected = post_to(&mut app, &unlisted);
            assert_eq!(rejected["error"]["code"], "invalid_params", "{rejected}");
            assert_eq!(
                rejected["error"]["message"],
                format!("no live agent named '{unlisted}'; omit --to to post to the shared queue")
            );
            for (name, reachable) in gram_reachable_rows(&mut app) {
                let answer = post_to(&mut app, &name);
                assert_eq!(
                    answer["result"]["type"] == "gram_sent",
                    reachable == true,
                    "{name}: {answer}"
                );
            }
        }

        fn relay(app: &mut App, call: serde_json::Value) -> serde_json::Value {
            let call: GramRelayCall = serde_json::from_value(call).unwrap();
            serde_json::from_str(&app.handle_gram_relay(
                "relay".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call,
                },
            ))
            .unwrap()
        }

        fn guest_post(to: &str, guest: &str) -> serde_json::Value {
            serde_json::json!({"kind": "post", "params": {"text": "notes", "to": to, "guest": guest}})
        }

        #[test]
        fn a_relayed_guest_post_reaches_the_remote_agent_with_its_file() {
            let _env = env_lock();
            let mut app = coordinator();
            let staged = relay(
                &mut app,
                serde_json::json!({"kind": "upload_chunk", "params": {"upload_id": "guest-g-up", "offset": 0, "data_base64": "aGVsbG8="}}),
            );
            assert_eq!(staged["result"]["type"], "ok", "{staged}");
            let posted = relay(
                &mut app,
                serde_json::json!({"kind": "post", "params": {"text": "notes", "to": "llm-opt", "guest": "plotarmordev", "file": {"upload_id": "guest-g-up", "name": "a.txt", "mime": "text/plain"}}}),
            );
            let message = &posted["result"]["message"];
            assert_eq!(message["direction"], "owner_to_agent", "{posted}");
            // Addressed as the coordinator names that machine's agent.
            assert_eq!(message["to"], format!("{PEER}/llm-opt"));
            let id = message["id"].as_str().unwrap();

            let listed = relay(
                &mut app,
                serde_json::json!({"kind": "list", "params": {"caller_pane_id": "w1-1"}}),
            );
            let found = listed["result"]["messages"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["id"] == id)
                .cloned()
                .unwrap_or_else(|| panic!("the agent lists the guest's post: {listed}"));
            assert_eq!(found["from"], "plotarmordev (via HerdrUp)");
            let chunk = relay(
                &mut app,
                serde_json::json!({"kind": "get_file_chunk", "params": {"id": id, "offset": 0, "caller_pane_id": "w1-1"}}),
            );
            assert_eq!(chunk["result"]["data_base64"], "aGVsbG8=", "{chunk}");

            let others = relay(
                &mut app,
                serde_json::json!({"kind": "list", "params": {"caller_pane_id": "w1-2"}}),
            );
            assert!(
                !others.to_string().contains(id),
                "another agent does not see it: {others}"
            );
        }

        #[test]
        fn relayed_posts_are_only_guest_posts_to_the_peers_own_agents() {
            let _env = env_lock();
            let mut app = coordinator();
            for call in [
                guest_post("llm-opt", ""),
                guest_post("llm-opt", "owner (via HerdrUp)"),
                guest_post("not-on-the-peer", "plotarmordev"),
                guest_post("", "plotarmordev"),
                // The remote names its own agent; a qualified name is not one.
                guest_post(&format!("{PEER}/llm-opt"), "plotarmordev"),
            ] {
                let answer = relay(&mut app, call.clone());
                assert_eq!(answer["error"]["code"], "forbidden", "{call} -> {answer}");
            }
            let answer = relay(&mut app, guest_post("other-agent", "friend"));
            assert_eq!(answer["result"]["type"], "gram_sent", "{answer}");
        }

        #[test]
        fn a_relayed_gram_carries_its_machine_label_to_lists_and_the_owner_push() {
            let _env = env_lock();
            let mut app = coordinator();
            app.state.push_config = crate::config::PushConfig {
                mode: crate::config::PushMode::Direct,
                enabled: true,
                key_path: Some("/tmp/AuthKey.p8".to_string()),
                key_id: Some("ABC123DEFG".to_string()),
                team_id: Some("TEAM123456".to_string()),
                topic: Some("app.herdr.ios".to_string()),
                ..crate::config::PushConfig::default()
            };
            let capture = crate::push::test_sink::Capture::install();

            let sent = relay(
                &mut app,
                serde_json::json!({"kind": "send", "params": {"text": "build done", "caller_pane_id": "w1-1"}}),
            );
            let message = &sent["result"]["message"];
            assert_eq!(message["from"], format!("{PEER}/llm-opt"), "{sent}");
            assert_eq!(message["machine_label"], "Jerrys-Mac-Studio", "{sent}");
            let id = message["id"].as_str().unwrap();

            let alerts = capture.take().alerts;
            assert_eq!(alerts.len(), 1, "{alerts:?}");
            assert_eq!(alerts[0].title, "llm-opt on Jerrys-Mac-Studio");
            assert_eq!(alerts[0].body, "build done");

            let owner: serde_json::Value = serde_json::from_str(
                &app.handle_gram_list("owner".into(), GramListParams::default()),
            )
            .unwrap();
            let agent = relay(
                &mut app,
                serde_json::json!({"kind": "list", "params": {"caller_pane_id": "w1-1"}}),
            );
            for answer in [owner, agent] {
                let listed = answer["result"]["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|item| item["id"] == id)
                    .cloned()
                    .unwrap_or_else(|| panic!("the relayed Gram is listed: {answer}"));
                assert_eq!(listed["from"], format!("{PEER}/llm-opt"));
                assert_eq!(listed["machine_label"], "Jerrys-Mac-Studio", "{answer}");
            }
        }
    }

    #[test]
    fn full_download_pool_catches_job_panic_and_continues_draining_queue() {
        let pool = FullDownloadPool::new("herdr-gram-file-test", 1, 4);
        let (tx1, rx1) = std::sync::mpsc::channel();
        let (tx2, rx2) = std::sync::mpsc::channel();

        pool.submit(FullDownloadJob {
            id: "panic-job".into(),
            reply: tx1,
            work: Box::new(|| panic!("simulated gram reader panic")),
        })
        .unwrap();
        pool.submit(FullDownloadJob {
            id: "ok-job".into(),
            reply: tx2,
            work: Box::new(|| encode_success("ok-job".into(), ResponseResult::Ok {})),
        })
        .unwrap();

        let err_reply: serde_json::Value = serde_json::from_str(
            &rx1.recv_timeout(std::time::Duration::from_secs(5))
                .expect("panicking job must return error response instead of stranding caller"),
        )
        .unwrap();
        assert_eq!(err_reply["error"]["code"], "gram_file_error");

        let ok_reply: serde_json::Value = serde_json::from_str(
            &rx2.recv_timeout(std::time::Duration::from_secs(5))
                .expect("worker must survive panicking job and complete queued job"),
        )
        .unwrap();
        assert_eq!(ok_reply["result"]["type"], "ok");
    }

    #[test]
    fn full_download_pool_fails_stranded_queued_jobs_when_spawn_fails_with_zero_workers() {
        fn failing_spawn(_pool: &Arc<FullDownloadPool>) -> std::io::Result<()> {
            Err(std::io::Error::other("simulated thread limit"))
        }

        let pool = FullDownloadPool::with_spawner("herdr-gram-file-test", 1, 2, failing_spawn);
        let (tx_queued, rx_queued) = std::sync::mpsc::channel();
        let (tx_new, _rx_new) = std::sync::mpsc::channel();

        // Simulate a queued job remaining when worker recovery triggers with a failing spawner.
        {
            let mut state = pool.state.lock().unwrap();
            state.active_workers = 1;
            state.queue.push_back(FullDownloadJob {
                id: "stranded-1".into(),
                reply: tx_queued,
                work: Box::new(|| unreachable!("should fail instead of running")),
            });
        }
        drop(FullDownloadWorkerGuard {
            pool: Arc::clone(&pool),
            finished_normally: false,
        });

        let stranded_reply: serde_json::Value = serde_json::from_str(
            &rx_queued
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("stranded queued job must fail immediately on spawn recovery error"),
        )
        .unwrap();
        assert_eq!(stranded_reply["error"]["code"], "gram_file_error");
        assert!(pool.state.lock().unwrap().queue.is_empty());

        // Subsequent submission also surfaces Spawn error and leaves queue empty.
        let err = pool
            .submit(FullDownloadJob {
                id: "new-1".into(),
                reply: tx_new,
                work: Box::new(|| unreachable!()),
            })
            .unwrap_err();
        assert!(matches!(err, FullDownloadSubmitError::Spawn(_)));
        assert!(pool.state.lock().unwrap().queue.is_empty());
    }

    struct RecordingNotifyRunner {
        jobs: Mutex<Vec<GramNotifyJob>>,
        outcome: Option<StoredNotificationStatus>,
    }

    impl RecordingNotifyRunner {
        fn recording_only() -> Arc<Self> {
            Arc::new(Self {
                jobs: Mutex::new(Vec::new()),
                outcome: None,
            })
        }

        fn settling_with(outcome: StoredNotificationStatus) -> Arc<Self> {
            Arc::new(Self {
                jobs: Mutex::new(Vec::new()),
                outcome: Some(outcome),
            })
        }

        fn jobs(&self) -> Vec<GramNotifyJob> {
            self.jobs.lock().unwrap().clone()
        }
    }

    impl gram_notify::GramNotifyRunner for RecordingNotifyRunner {
        fn submit(&self, job: GramNotifyJob) {
            if let Some(status) = &self.outcome {
                let _ = crate::persist::gram::update_notification_in(
                    &job.store_dir,
                    &job.message_id,
                    status.clone(),
                );
            }
            self.jobs.lock().unwrap().push(job);
        }
    }

    fn setup_two_named_agent_panes(app: &mut App, first: &str, second: &str) -> (String, String) {
        let mut workspace = crate::workspace::Workspace::test_new("gram-reply-ws");
        let p1 = workspace.tabs[0].root_pane;
        let p2 = workspace.test_split(ratatui::layout::Direction::Horizontal);
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        let t1 = app.state.workspaces[0].terminal_id(p1).unwrap().clone();
        let t2 = app.state.workspaces[0].terminal_id(p2).unwrap().clone();
        app.state
            .terminals
            .get_mut(&t1)
            .unwrap()
            .set_agent_name(first.to_string());
        app.state
            .terminals
            .get_mut(&t2)
            .unwrap()
            .set_agent_name(second.to_string());
        let pub1 = app.public_pane_id(0, p1).unwrap();
        let pub2 = app.public_pane_id(0, p2).unwrap();
        (pub1, pub2)
    }

    #[test]
    fn wire_gram_message_info_decodes_legacy_and_unknown_notification_state() {
        let legacy = serde_json::json!({
            "id": "gram-1",
            "direction": "owner_to_agent",
            "from": "owner",
            "text": "hi",
            "created_unix_ms": 1u64,
        });
        let info: GramMessageInfo = serde_json::from_value(legacy).unwrap();
        assert!(info.reply_to.is_none());
        assert!(info.reply_preview.is_none());
        assert!(info.notification.is_none());
        assert!(info.reply_target.is_none());

        let future = serde_json::json!({
            "id": "gram-2",
            "direction": "owner_to_agent",
            "from": "owner",
            "text": "hi",
            "created_unix_ms": 2u64,
            "notification": {
                "status": "some_future_state",
                "updated_unix_ms": 3u64
            }
        });
        let info: GramMessageInfo = serde_json::from_value(future).unwrap();
        assert_eq!(
            info.notification.unwrap().status,
            GramNotificationState::Unknown
        );
    }

    #[test]
    fn reply_to_uses_immutable_sender_terminal_id_across_spoofed_from_and_rename() {
        with_gram_dirs("reply-sender-immutable", |app| {
            let (pane1, _pane2) = setup_two_named_agent_panes(app, "real-agent", "spoofed-name");
            let runner = RecordingNotifyRunner::settling_with(StoredNotificationStatus {
                status: StoredNotificationState::DeliveredInbox,
                target: Some("renamed-agent".into()),
                via: Some("gitmoot".into()),
                detail: Some("message 55".into()),
                updated_unix_ms: 999,
                owner_pid: None,
                owner_socket: None,
                owner_instance_id: None,
            });
            app.set_gram_notify_runner(
                Arc::clone(&runner) as Arc<dyn gram_notify::GramNotifyRunner>
            );

            // Agent in pane1 sends a Gram with a spoofed `--from spoofed-name`
            // (matching pane2's name!).
            let sent: serde_json::Value = serde_json::from_str(&app.handle_gram_send(
                "s1".into(),
                GramSendParams {
                    text: "need approval for deploy".into(),
                    caller_pane_id: Some(pane1.clone()),
                    from: Some("spoofed-name".into()),
                    file: None,
                    caller_occupant: None,
                },
            ))
            .unwrap();
            let parent_id = sent["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();

            // Rename pane1's agent from `real-agent` to `renamed-agent`.
            let t1 = app.state.workspaces[0]
                .terminal_id(app.state.workspaces[0].tabs[0].root_pane)
                .unwrap()
                .clone();
            app.state
                .terminals
                .get_mut(&t1)
                .unwrap()
                .set_agent_name("renamed-agent".into());

            // `gram.list` advertises `reply_target == "renamed-agent"`, NOT `"spoofed-name"`.
            let before_list = list(app, GramListParams::default());
            let before_digest = before_list["result"]["digest"]
                .as_str()
                .unwrap()
                .to_string();
            assert_eq!(
                before_list["result"]["messages"][0]["reply_target"], "renamed-agent",
                "{before_list}"
            );

            // Owner replies to the message.
            let reply_resp: serde_json::Value = serde_json::from_str(
                &app.handle_gram_post(
                    "p1".into(),
                    serde_json::from_value(serde_json::json!({
                        "text": "approved, go ahead",
                        "reply_to": parent_id,
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
            let msg = &reply_resp["result"]["message"];
            assert_eq!(msg["reply_to"], parent_id);
            assert_eq!(msg["to"], "renamed-agent");
            assert_eq!(msg["reply_preview"]["id"], parent_id);
            assert_eq!(msg["reply_preview"]["from"], "spoofed-name");
            assert_eq!(
                msg["reply_preview"]["text_excerpt"],
                "need approval for deploy"
            );
            assert_eq!(msg["reply_preview"]["has_file"], false);
            // Initial wire response reports `pending` before background completion.
            assert_eq!(msg["notification"]["status"], "pending");

            // Notifier received the exact originating pane1 + renamed agent name.
            let jobs = runner.jobs();
            assert_eq!(jobs.len(), 1);
            match &jobs[0].target.route {
                NotifyRoute::Local {
                    agent_name,
                    pane_id,
                    ..
                } => {
                    assert_eq!(pane_id.as_deref(), Some(pane1.as_str()));
                    assert_eq!(agent_name.as_deref(), Some("renamed-agent"));
                }
                other => panic!("expected Local route, got {other:?}"),
            }
            assert!(jobs[0].allow_gitmoot);

            // Persisted store now holds the settled `delivered_inbox` status,
            // and `gram.list` returns it with a changed digest.
            let after_list = list(app, GramListParams::default());
            assert_ne!(after_list["result"]["digest"], before_digest);
            let newest = &after_list["result"]["messages"][0];
            assert_eq!(newest["notification"]["status"], "delivered_inbox");
            assert_eq!(newest["notification"]["via"], "gitmoot");
            assert_eq!(newest["notification"]["detail"], "message 55");
        });
    }

    #[test]
    fn reply_to_missing_id_fails_and_offline_or_script_sender_still_persists() {
        with_gram_dirs("reply-offline-script", |app| {
            let runner = RecordingNotifyRunner::recording_only();
            app.set_gram_notify_runner(
                Arc::clone(&runner) as Arc<dyn gram_notify::GramNotifyRunner>
            );

            // 1. Unknown `reply_to` is rejected with `gram_not_found`.
            let missing: serde_json::Value = serde_json::from_str(
                &app.handle_gram_post(
                    "p-missing".into(),
                    serde_json::from_value(serde_json::json!({
                        "text": "hello",
                        "reply_to": "gram-does-not-exist",
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
            assert_eq!(missing["error"]["code"], "gram_not_found", "{missing}");

            // 2. Malformed `reply_to` (whitespace/control chars) is rejected with `invalid_params`.
            let malformed: serde_json::Value = serde_json::from_str(
                &app.handle_gram_post(
                    "p-bad".into(),
                    serde_json::from_value(serde_json::json!({
                        "text": "hello",
                        "reply_to": "gram-1; rm -rf /",
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
            assert_eq!(malformed["error"]["code"], "invalid_params", "{malformed}");

            // 3. Parent whose originating terminal is now gone -> persists with `agent_offline`.
            let mut gone_parent = owner_shared("gram-gone-agent");
            gone_parent.direction = StoredDirection::AgentToOwner;
            gone_parent.from = "old-worker".into();
            gone_parent.text = "finished run".into();
            gone_parent.sender = Some(crate::persist::gram::GramSender {
                terminal_id: "t_no_longer_exists".into(),
                agent: Some("claude".into()),
                session: None,
                agent_incarnation: Some("boot-gone:1".into()),
            });
            crate::persist::gram::append(gone_parent).unwrap();

            // 4. Parent from a non-agent systemd script (no sender, non-role label).
            let mut script_parent = owner_shared("gram-script");
            script_parent.direction = StoredDirection::AgentToOwner;
            script_parent.from = "nightly backup/cron".into();
            script_parent.text = "backup ok".into();
            crate::persist::gram::append(script_parent).unwrap();

            // Neither message has a live `reply_target` in `gram.list`.
            let listed = list(app, GramListParams::default());
            for message in listed["result"]["messages"].as_array().unwrap() {
                assert!(
                    message.get("reply_target").is_none(),
                    "offline/script item must omit reply_target: {message}"
                );
            }

            // Replying to the gone agent still persists with immediate `agent_offline`.
            let offline_reply: serde_json::Value = serde_json::from_str(
                &app.handle_gram_post(
                    "p-offline".into(),
                    serde_json::from_value(serde_json::json!({
                        "text": "noted",
                        "reply_to": "gram-gone-agent",
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
            assert_eq!(
                offline_reply["result"]["type"], "gram_sent",
                "{offline_reply}"
            );
            assert_eq!(
                offline_reply["result"]["message"]["notification"]["status"], "agent_offline",
                "{offline_reply}"
            );
            assert_eq!(
                offline_reply["result"]["message"]["reply_preview"]["id"],
                "gram-gone-agent"
            );

            // Replying to the script still persists with immediate `no_target`.
            let script_reply: serde_json::Value = serde_json::from_str(
                &app.handle_gram_post(
                    "p-script".into(),
                    serde_json::from_value(serde_json::json!({
                        "text": "thanks",
                        "reply_to": "gram-script",
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
            assert_eq!(
                script_reply["result"]["message"]["notification"]["status"], "no_target",
                "{script_reply}"
            );
            assert!(
                runner.jobs().is_empty(),
                "immediate offline/no_target should not dispatch background jobs"
            );
        });
    }

    #[test]
    fn direct_at_agent_post_notifies_and_guest_post_never_notifies_or_replies() {
        with_gram_dirs("direct-and-guest-notify", |app| {
            let (pane1, _) = setup_two_named_agent_panes(app, "alpha", "beta");
            let runner = RecordingNotifyRunner::recording_only();
            app.set_gram_notify_runner(
                Arc::clone(&runner) as Arc<dyn gram_notify::GramNotifyRunner>
            );

            // Legacy direct owner `@alpha` post (`reply_to: None, notify: None`)
            // preserves mail-only behavior: no notification status and zero jobs!
            let legacy_direct: serde_json::Value = serde_json::from_str(
                &app.handle_gram_post(
                    "p-legacy-direct".into(),
                    serde_json::from_value(serde_json::json!({
                        "text": "quiet operational note",
                        "to": "alpha",
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
            assert_eq!(
                legacy_direct["result"]["type"], "gram_sent",
                "{legacy_direct}"
            );
            assert!(
                legacy_direct["result"]["message"]
                    .get("notification")
                    .is_none(),
                "legacy direct post without notify=true must remain mail-only: {legacy_direct}"
            );
            assert!(
                runner.jobs().is_empty(),
                "legacy direct post must NOT submit a PTY prompt or gitmoot job"
            );

            // Direct owner `@alpha` post explicitly opting in with `notify: true`
            // triggers notification.
            let direct: serde_json::Value = serde_json::from_str(
                &app.handle_gram_post(
                    "p-direct".into(),
                    serde_json::from_value(serde_json::json!({
                        "text": "check CI",
                        "to": "alpha",
                        "notify": true,
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
            assert_eq!(direct["result"]["type"], "gram_sent", "{direct}");
            assert_eq!(
                direct["result"]["message"]["notification"]["status"],
                "pending"
            );
            assert_eq!(runner.jobs().len(), 1);
            assert_eq!(runner.jobs()[0].reply_to, None);
            match &runner.jobs()[0].target.route {
                NotifyRoute::Local {
                    agent_name,
                    pane_id,
                    ..
                } => {
                    assert_eq!(pane_id.as_deref(), Some(pane1.as_str()));
                    assert_eq!(agent_name.as_deref(), Some("alpha"));
                }
                other => panic!("expected Local route, got {other:?}"),
            }
            assert!(runner.jobs()[0].allow_gitmoot);

            // Opting out with `notify: false` skips notification.
            let silent: serde_json::Value = serde_json::from_str(
                &app.handle_gram_post(
                    "p-silent".into(),
                    serde_json::from_value(serde_json::json!({
                        "text": "quiet note",
                        "to": "alpha",
                        "notify": false,
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
            assert!(silent["result"]["message"].get("notification").is_none());
            assert_eq!(runner.jobs().len(), 1);

            // Guest post (`params.from: Some(...)`) NEVER triggers notification,
            // even if `notify: Some(true)` were passed internally.
            let guest_direct: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "p-guest".into(),
                GramPostParams {
                    text: "guest hello".into(),
                    to: Some("alpha".into()),
                    file: None,
                    reply_to: None,
                    notify: Some(true),
                    from: Some("alice (via HerdrUp)".into()),
                    posted_by_guest_id: None,
                    target_terminal_id: None,
                    target_occupant: None,
                    bind_recipient_occupant: false,
                    local_only: false,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            assert_eq!(
                guest_direct["result"]["type"], "gram_sent",
                "{guest_direct}"
            );
            assert!(guest_direct["result"]["message"]
                .get("notification")
                .is_none());
            assert_eq!(
                runner.jobs().len(),
                1,
                "guest post must never invoke owner notification pipeline"
            );

            // Guest post with `reply_to` is rejected in `store_gram_post` too.
            let guest_reply: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "p-guest-reply".into(),
                GramPostParams {
                    text: "guest reply".into(),
                    to: Some("alpha".into()),
                    file: None,
                    reply_to: Some("gram-1".into()),
                    notify: Some(true),
                    from: Some("alice (via HerdrUp)".into()),
                    posted_by_guest_id: None,
                    target_terminal_id: None,
                    target_occupant: None,
                    bind_recipient_occupant: false,
                    local_only: false,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            assert_eq!(guest_reply["error"]["code"], "forbidden", "{guest_reply}");
            assert_eq!(runner.jobs().len(), 1);
        });
    }

    #[cfg(unix)]
    #[test]
    fn relayed_remote_gram_persists_pane_id_and_reply_targets_federated_peer_after_rename() {
        let _env = crate::config::test_config_env_lock().lock().unwrap();
        let prev_xdg = std::env::var_os("XDG_CONFIG_HOME");
        let prev_peers = std::env::var_os(crate::api::gram_relay::PEERS_ENV);
        let prev_socket = std::env::var_os(crate::api::gram_relay::SOCKET_ENV);
        let tmp = std::env::temp_dir().join(format!(
            "herdr-gram-relay-reply-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("herdr")).unwrap();
        std::env::set_var("XDG_CONFIG_HOME", &tmp);
        std::env::remove_var(crate::api::gram_relay::PEERS_ENV);
        std::env::remove_var(crate::api::gram_relay::SOCKET_ENV);

        const PEER: &str = "8195b6326f748f4da1945364a4e205b9";
        let mut relay_cfg = crate::config::Config::default().gram_relay;
        relay_cfg.peers = Some(vec![PEER.to_string()]);
        crate::api::gram_relay::apply_config(&relay_cfg);

        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &crate::config::Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );
        let runner = RecordingNotifyRunner::recording_only();
        app.set_gram_notify_runner(Arc::clone(&runner) as Arc<dyn gram_notify::GramNotifyRunner>);

        let make_remote_agent = |name: &str,
                                 terminal_id: &str,
                                 agent_kind: &str,
                                 session_id: &str|
         -> crate::api::schema::AgentInfo {
            serde_json::from_value(serde_json::json!({
                "pane_id": format!("{PEER}/ws1:p7"),
                "terminal_id": format!("{PEER}/{terminal_id}"),
                "workspace_id": format!("{PEER}/ws1"),
                "tab_id": format!("{PEER}/tab1"),
                "name": format!("{PEER}/{name}"),
                "agent": agent_kind,
                "agent_session": {
                    "source": "herdr",
                    "agent": agent_kind,
                    "kind": "id",
                    "value": session_id,
                },
                "agent_status": "idle",
                "focused": false,
                "revision": 1,
                "machine_id": PEER,
                "machine_label": "Mac Studio",
                "reachability": "reachable",
            }))
            .unwrap()
        };

        {
            let mut store = app.federation.lock().unwrap();
            store.set_peer(
                PEER,
                crate::api::federation_store::PeerCacheEntry::reachable(
                    vec![make_remote_agent(
                        "old-remote-name",
                        "t_7",
                        "claude",
                        "sess-remote-1",
                    )],
                    std::time::Instant::now(),
                ),
            );
        }

        let claude_occupant = OccupantIdentity {
            terminal_id: "t_7".into(),
            agent: Some("claude".into()),
            session: Some(crate::api::schema::AgentSessionInfo {
                source: "herdr".into(),
                agent: "claude".into(),
                kind: crate::agent_resume::AgentSessionRefKind::Id,
                value: "sess-remote-1".into(),
            }),
            agent_incarnation: Some("boot-peer:1".into()),
        };
        let codex_occupant = OccupantIdentity {
            terminal_id: "t_7".into(),
            agent: Some("codex".into()),
            session: Some(crate::api::schema::AgentSessionInfo {
                source: "herdr".into(),
                agent: "codex".into(),
                kind: crate::agent_resume::AgentSessionRefKind::Id,
                value: "sess-remote-2".into(),
            }),
            agent_incarnation: Some("boot-peer:2".into()),
        };

        // Peer relays a `gram.send` from `ws1:p7` carrying live `caller_occupant`.
        let relayed_send: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
            "relay-req-1".into(),
            GramRelayParams {
                peer_alias: PEER.into(),
                call: GramRelayCall::Send(GramSendParams {
                    text: "remote build ready".into(),
                    caller_pane_id: Some("ws1:p7".into()),
                    from: None,
                    file: None,
                    caller_occupant: Some(claude_occupant.clone()),
                }),
            },
        ))
        .unwrap();
        let parent_id = relayed_send["result"]["message"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("expected gram_sent: {relayed_send}"))
            .to_string();
        assert!(
            relayed_send["result"]["message"]
                .get("reply_target")
                .is_none(),
            "restricted Gram relay Send must never emit reply_target: {relayed_send}"
        );

        // Restricted Gram relay List must also never emit `reply_target`.
        let relayed_list: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
            "relay-list-1".into(),
            GramRelayParams {
                peer_alias: PEER.into(),
                call: GramRelayCall::List(GramListParams {
                    caller_pane_id: Some("ws1:p7".into()),
                    ..Default::default()
                }),
            },
        ))
        .unwrap();
        for msg in relayed_list["result"]["messages"].as_array().unwrap() {
            assert!(
                msg.get("reply_target").is_none(),
                "restricted Gram relay List must never emit reply_target: {msg}"
            );
        }

        // Confirm `relayed_pane_id` and `relayed_sender` were persisted in
        // `gram.json`, while local `sender` stays `None` (guest isolation).
        let stored_parent = crate::persist::gram::load()
            .into_iter()
            .find(|item| item.id == parent_id)
            .unwrap();
        assert!(stored_parent.sender.is_none());
        assert_eq!(
            stored_parent.relayed_pane_id.as_deref(),
            Some(format!("{PEER}/ws1:p7").as_str())
        );
        let relayed_sender = stored_parent.relayed_sender.as_ref().unwrap();
        assert_eq!(relayed_sender.terminal_id, format!("{PEER}/t_7"));
        assert_eq!(relayed_sender.agent.as_deref(), Some("claude"));
        assert_eq!(
            relayed_sender.session.as_ref().map(|s| s.value.as_str()),
            Some("sess-remote-1")
        );

        // (a) Remote agent renames on the peer machine keeping the same
        // terminal, agent kind, and session -> still resolves to renamed agent.
        {
            let mut store = app.federation.lock().unwrap();
            store.set_peer(
                PEER,
                crate::api::federation_store::PeerCacheEntry::reachable(
                    vec![make_remote_agent(
                        "new-remote-name",
                        "t_7",
                        "claude",
                        "sess-remote-1",
                    )],
                    std::time::Instant::now(),
                ),
            );
        }

        // `gram.list` resolves `reply_target` to the new remote name.
        let listed = list(&mut app, GramListParams::default());
        assert_eq!(
            listed["result"]["messages"][0]["reply_target"],
            format!("{PEER}/new-remote-name"),
            "{listed}"
        );
        // With `local_only: true`, `gram.list` still returns the relayed row
        // but omits `reply_target`.
        let listed_local_only = list(
            &mut app,
            GramListParams {
                local_only: true,
                ..Default::default()
            },
        );
        assert_eq!(listed_local_only["result"]["messages"][0]["id"], parent_id);
        assert!(
            listed_local_only["result"]["messages"][0]
                .get("reply_target")
                .is_none(),
            "local_only gram.list must omit reply_target on relayed rows: {listed_local_only}"
        );

        // Replying targets the exact federated `<alias>/<pane>` (`<PEER>/ws1:p7`)
        // with `is_remote: true` (never hitting local gitmoot).
        let reply: serde_json::Value = serde_json::from_str(
            &app.handle_gram_post(
                "p-remote-reply".into(),
                serde_json::from_value(serde_json::json!({
                    "text": "deploy it",
                    "reply_to": parent_id,
                }))
                .unwrap(),
            ),
        )
        .unwrap();
        let reply_g2_id = reply["result"]["message"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(reply["result"]["type"], "gram_sent", "{reply}");
        assert_eq!(
            reply["result"]["message"]["to"],
            format!("{PEER}/new-remote-name")
        );
        assert_eq!(
            reply["result"]["message"]["notification"]["status"],
            "pending"
        );

        let jobs = runner.jobs();
        assert_eq!(jobs.len(), 1);
        match &jobs[0].target.route {
            NotifyRoute::Federated {
                peer_alias,
                remote_target,
                expected_occupant,
            } => {
                assert_eq!(peer_alias, PEER);
                assert_eq!(remote_target, "ws1:p7");
                let occ = expected_occupant
                    .as_ref()
                    .expect("remote reply must pin expected_occupant");
                assert_eq!(occ.terminal_id, format!("{PEER}/t_7"));
                assert_eq!(occ.agent.as_deref(), Some("claude"));
            }
            other => panic!("expected Federated route, got {other:?}"),
        }

        // (a2) BEFORE coordinator refreshes its cached federation roster (cache
        // STILL shows Claude!), the peer pane switches to Codex. Source peer's
        // live `caller_occupant` is now Codex (or absent if unverified):
        // - Codex MUST NOT see Claude's pinned reply `reply_g2_id` in relayed
        //   `gram.list` and MUST NOT delete it!
        // - Missing `caller_occupant` (old peer / exited agent) also fails closed!
        // - A relayed `gram.send` from Codex BEFORE roster refresh stamps
        //   `relayed_sender` with Codex (never stale cached Claude!), and one
        //   without `caller_occupant` leaves `relayed_sender: None`.
        let stale_cache_list_codex: serde_json::Value =
            serde_json::from_str(&app.handle_gram_relay(
                "relay-list-codex-before-refresh".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::List(GramListParams {
                        caller_pane_id: Some("ws1:p7".into()),
                        caller_occupant: Some(codex_occupant.clone()),
                        ..Default::default()
                    }),
                },
            ))
            .unwrap();
        assert!(
            !stale_cache_list_codex["result"]["messages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["id"] == reply_g2_id),
            "replacement Codex before roster refresh must NOT see Claude's pinned reply: {stale_cache_list_codex}"
        );
        let stale_cache_del_codex: serde_json::Value =
            serde_json::from_str(&app.handle_gram_relay(
                "relay-del-codex-before-refresh".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::Delete(GramDeleteParams {
                        id: reply_g2_id.clone(),
                        caller_pane_id: Some("ws1:p7".into()),
                        caller_occupant: Some(codex_occupant.clone()),
                    }),
                },
            ))
            .unwrap();
        assert_eq!(
            stale_cache_del_codex["error"]["code"], "forbidden",
            "replacement Codex before roster refresh must NOT delete Claude's pinned reply: {stale_cache_del_codex}"
        );
        // Unverified caller (`caller_occupant: None`) also fails closed on pinned reply.
        let unverified_list: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
            "relay-list-no-occ".into(),
            GramRelayParams {
                peer_alias: PEER.into(),
                call: GramRelayCall::List(GramListParams {
                    caller_pane_id: Some("ws1:p7".into()),
                    caller_occupant: None,
                    ..Default::default()
                }),
            },
        ))
        .unwrap();
        assert!(
            !unverified_list["result"]["messages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["id"] == reply_g2_id),
            "relayed list without live caller_occupant must hide pinned replies: {unverified_list}"
        );
        // Relayed send from Codex before roster refresh stamps Codex, NEVER stale cached Claude!
        let codex_send: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
            "relay-send-codex-before-refresh".into(),
            GramRelayParams {
                peer_alias: PEER.into(),
                call: GramRelayCall::Send(GramSendParams {
                    text: "hello from codex".into(),
                    caller_pane_id: Some("ws1:p7".into()),
                    from: None,
                    file: None,
                    caller_occupant: Some(codex_occupant.clone()),
                }),
            },
        ))
        .unwrap();
        let codex_msg_id = codex_send["result"]["message"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let stored_codex = crate::persist::gram::load()
            .into_iter()
            .find(|item| item.id == codex_msg_id)
            .unwrap();
        assert_eq!(
            stored_codex
                .relayed_sender
                .as_ref()
                .and_then(|s| s.agent.as_deref()),
            Some("codex"),
            "relayed send must stamp live caller_occupant, not stale cached Claude"
        );
        // Relayed send with `caller_occupant: None` leaves `relayed_sender: None`.
        let unverified_send: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
            "relay-send-no-occ".into(),
            GramRelayParams {
                peer_alias: PEER.into(),
                call: GramRelayCall::Send(GramSendParams {
                    text: "from unverified peer".into(),
                    caller_pane_id: Some("ws1:p7".into()),
                    from: None,
                    file: None,
                    caller_occupant: None,
                }),
            },
        ))
        .unwrap();
        let unverified_msg_id = unverified_send["result"]["message"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let stored_unverified = crate::persist::gram::load()
            .into_iter()
            .find(|item| item.id == unverified_msg_id)
            .unwrap();
        assert!(
            stored_unverified.relayed_sender.is_none(),
            "relayed send without live caller_occupant must not stamp stale cached roster identity"
        );
        // Matching live Claude CAN still see its own pinned reply `reply_g2_id`.
        let claude_list: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
            "relay-list-claude-ok".into(),
            GramRelayParams {
                peer_alias: PEER.into(),
                call: GramRelayCall::List(GramListParams {
                    caller_pane_id: Some("ws1:p7".into()),
                    caller_occupant: Some(claude_occupant),
                    ..Default::default()
                }),
            },
        ))
        .unwrap();
        assert!(
            claude_list["result"]["messages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["id"] == reply_g2_id),
            "matching live Claude must still see its pinned reply: {claude_list}"
        );

        // (b) Owner replaces Claude with Codex in the SAME remote pane `ws1:p7`:
        // `gram.list` omits `reply_target`, and replying fails closed with
        // `agent_offline` ("originating remote pane now hosts a different agent
        // or session") without dispatching any prompt!
        {
            let mut store = app.federation.lock().unwrap();
            store.set_peer(
                PEER,
                crate::api::federation_store::PeerCacheEntry::reachable(
                    vec![make_remote_agent(
                        "new-remote-name",
                        "t_7",
                        "codex",
                        "sess-remote-2",
                    )],
                    std::time::Instant::now(),
                ),
            );
        }

        let listed_replaced = list(&mut app, GramListParams::default());
        let parent_row = listed_replaced["result"]["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["id"] == parent_id)
            .unwrap();
        assert!(
            parent_row.get("reply_target").is_none(),
            "replaced remote occupant must omit reply_target: {parent_row}"
        );

        let reply_replaced: serde_json::Value = serde_json::from_str(
            &app.handle_gram_post(
                "p-remote-replaced".into(),
                serde_json::from_value(serde_json::json!({
                    "text": "secret follow-up for claude",
                    "reply_to": parent_id,
                }))
                .unwrap(),
            ),
        )
        .unwrap();
        assert_eq!(
            reply_replaced["result"]["type"], "gram_sent",
            "{reply_replaced}"
        );
        assert!(
            reply_replaced["result"]["message"].get("to").is_none(),
            "replacement remote occupant must not receive item.to: {reply_replaced}"
        );
        assert_eq!(
            reply_replaced["result"]["message"]["notification"]["status"], "agent_offline",
            "{reply_replaced}"
        );
        assert_eq!(
            reply_replaced["result"]["message"]["notification"]["detail"],
            "originating remote pane now hosts a different agent or session",
            "{reply_replaced}"
        );
        assert_eq!(
            runner.jobs().len(),
            1,
            "must NOT prompt the replacement Codex agent on the remote pane"
        );

        // (c) Replacement Codex on the remote pane (keeping the same name
        // `<PEER>/new-remote-name`) must NOT see earlier reply `reply_g2_id`
        // in relayed `gram.list`, must NOT delete it, AND a follow-up owner
        // reply to `reply_g2_id` must fail closed instead of prompting Codex!
        let relayed_list_codex: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
            "relay-list-codex".into(),
            GramRelayParams {
                peer_alias: PEER.into(),
                call: GramRelayCall::List(GramListParams {
                    caller_pane_id: Some("ws1:p7".into()),
                    caller_occupant: Some(codex_occupant.clone()),
                    ..Default::default()
                }),
            },
        ))
        .unwrap();
        assert!(
            !relayed_list_codex["result"]["messages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["id"] == reply_g2_id),
            "replacement remote Codex must NOT see earlier Claude reply: {relayed_list_codex}"
        );
        let relayed_del_codex: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
            "relay-del-codex".into(),
            GramRelayParams {
                peer_alias: PEER.into(),
                call: GramRelayCall::Delete(GramDeleteParams {
                    id: reply_g2_id.clone(),
                    caller_pane_id: Some("ws1:p7".into()),
                    caller_occupant: Some(codex_occupant),
                }),
            },
        ))
        .unwrap();
        assert_eq!(
            relayed_del_codex["error"]["code"], "forbidden",
            "{relayed_del_codex}"
        );
        let followup_remote: serde_json::Value = serde_json::from_str(
            &app.handle_gram_post(
                "p-remote-followup".into(),
                serde_json::from_value(serde_json::json!({
                    "text": "second secret for remote claude",
                    "reply_to": reply_g2_id,
                }))
                .unwrap(),
            ),
        )
        .unwrap();
        assert_eq!(
            followup_remote["result"]["message"]["notification"]["status"], "agent_offline",
            "{followup_remote}"
        );
        assert_eq!(
            runner.jobs().len(),
            1,
            "follow-up reply to earlier remote reply must NOT prompt replacement Codex"
        );

        crate::api::gram_relay::apply_config(&crate::config::Config::default().gram_relay);
        match prev_peers {
            Some(value) => std::env::set_var(crate::api::gram_relay::PEERS_ENV, value),
            None => std::env::remove_var(crate::api::gram_relay::PEERS_ENV),
        }
        match prev_socket {
            Some(value) => std::env::set_var(crate::api::gram_relay::SOCKET_ENV, value),
            None => std::env::remove_var(crate::api::gram_relay::SOCKET_ENV),
        }
        match prev_xdg {
            Some(value) => std::env::set_var("XDG_CONFIG_HOME", value),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn local_only_flag_cannot_be_spoofed_from_wire_and_confines_replies_to_local_prompts() {
        // Wire JSON cannot set or observe `local_only`.
        let decoded: GramPostParams = serde_json::from_value(serde_json::json!({
            "text": "hello",
            "local_only": true,
        }))
        .unwrap();
        assert!(!decoded.local_only);
        let mut internal = decoded;
        internal.local_only = true;
        let encoded = serde_json::to_value(&internal).unwrap();
        assert!(encoded.get("local_only").is_none(), "{encoded}");

        with_gram_dirs("local-only-owner-browser", |app| {
            let (pane1, _) = setup_two_named_agent_panes(app, "local-agent", "other");
            let runner = RecordingNotifyRunner::recording_only();
            app.set_gram_notify_runner(
                Arc::clone(&runner) as Arc<dyn gram_notify::GramNotifyRunner>
            );

            // Seed a local gram and a relayed remote gram.
            let local_sent: serde_json::Value = serde_json::from_str(&app.handle_gram_send(
                "s-local".into(),
                GramSendParams {
                    text: "local update".into(),
                    caller_pane_id: Some(pane1.clone()),
                    from: None,
                    file: None,
                    caller_occupant: None,
                },
            ))
            .unwrap();
            let local_parent_id = local_sent["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();

            let mut remote_parent = owner_shared("relay-remote-1");
            remote_parent.direction = StoredDirection::AgentToOwner;
            remote_parent.from = "studio/remote-agent".into();
            remote_parent.text = "remote update".into();
            remote_parent.relayed_from = Some("studio".into());
            remote_parent.relayed_pane_id = Some("studio/ws1:p1".into());
            crate::persist::gram::append(remote_parent).unwrap();

            // Also seed a legacy non-live role-named gram.
            let mut role_parent = owner_shared("gram-offline-role");
            role_parent.direction = StoredDirection::AgentToOwner;
            role_parent.from = "enyo".into();
            role_parent.text = "offline role note".into();
            crate::persist::gram::append(role_parent).unwrap();

            let before_count = crate::persist::gram::load().len();

            // (a) `local_only: true` reply to a relayed remote gram is rejected
            // with `owner_forbidden` BEFORE persisting or dispatching.
            let rejected: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "p-remote-blocked".into(),
                GramPostParams {
                    text: "should fail".into(),
                    to: None,
                    file: None,
                    reply_to: Some("relay-remote-1".into()),
                    notify: Some(true),
                    from: None,
                    posted_by_guest_id: None,
                    target_terminal_id: None,
                    target_occupant: None,
                    bind_recipient_occupant: false,
                    local_only: true,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            assert_eq!(rejected["error"]["code"], "owner_forbidden", "{rejected}");
            assert_eq!(crate::persist::gram::load().len(), before_count);
            assert!(runner.jobs().is_empty());

            // (b) `local_only: true` reply to a local live agent succeeds, with
            // `allow_gitmoot == false` and a `NotifyRoute::Local` route.
            let local_reply: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "p-local-ok".into(),
                GramPostParams {
                    text: "local ack".into(),
                    to: None,
                    file: None,
                    reply_to: Some(local_parent_id),
                    notify: Some(true),
                    from: None,
                    posted_by_guest_id: None,
                    target_terminal_id: None,
                    target_occupant: None,
                    bind_recipient_occupant: false,
                    local_only: true,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            assert_eq!(local_reply["result"]["type"], "gram_sent", "{local_reply}");
            let jobs = runner.jobs();
            assert_eq!(jobs.len(), 1);
            assert!(
                !jobs[0].allow_gitmoot,
                "owner browser must never invoke gitmoot"
            );
            match &jobs[0].target.route {
                NotifyRoute::Local { pane_id, .. } => {
                    assert_eq!(pane_id.as_deref(), Some(pane1.as_str()));
                }
                other => panic!("expected Local route, got {other:?}"),
            }

            // (c) `local_only: true` reply to an offline role candidate must NOT
            // dispatch a gitmoot-only job.
            let role_reply: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "p-role-no-gitmoot".into(),
                GramPostParams {
                    text: "offline role reply".into(),
                    to: None,
                    file: None,
                    reply_to: Some("gram-offline-role".into()),
                    notify: Some(true),
                    from: None,
                    posted_by_guest_id: None,
                    target_terminal_id: None,
                    target_occupant: None,
                    bind_recipient_occupant: false,
                    local_only: true,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            assert_eq!(role_reply["result"]["type"], "gram_sent", "{role_reply}");
            assert_eq!(
                role_reply["result"]["message"]["notification"]["status"],
                "no_target"
            );
            assert_eq!(runner.jobs().len(), 1, "no gitmoot job dispatched");
        });
    }

    #[test]
    fn missing_notify_runner_persists_failed_instead_of_stale_pending() {
        with_gram_dirs("missing-notify-runner", |app| {
            setup_two_named_agent_panes(app, "alpha", "beta");
            assert!(app.gram_notify_runner.is_none());

            let resp: serde_json::Value = serde_json::from_str(
                &app.handle_gram_post(
                    "p-no-runner".into(),
                    serde_json::from_value(serde_json::json!({
                        "text": "ping alpha",
                        "to": "alpha",
                        "notify": true,
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
            assert_eq!(resp["result"]["type"], "gram_sent", "{resp}");
            let notification = &resp["result"]["message"]["notification"];
            assert_eq!(notification["status"], "failed", "{resp}");
            assert_eq!(
                notification["detail"],
                "notification dispatcher unavailable"
            );

            let persisted = crate::persist::gram::load();
            assert_eq!(
                persisted[0].notification.as_ref().unwrap().status,
                StoredNotificationState::Failed
            );
        });
    }

    #[test]
    fn reply_does_not_prompt_new_agent_or_session_occupying_original_pane() {
        with_gram_dirs("reply-occupant-changed", |app| {
            let (pane1, _) = setup_two_named_agent_panes(app, "alpha", "beta");
            let runner = RecordingNotifyRunner::recording_only();
            app.set_gram_notify_runner(
                Arc::clone(&runner) as Arc<dyn gram_notify::GramNotifyRunner>
            );

            let t1 = app.state.workspaces[0]
                .terminal_id(app.state.workspaces[0].tabs[0].root_pane)
                .unwrap()
                .clone();
            {
                let term = app.state.terminals.get_mut(&t1).unwrap();
                term.set_detected_state(
                    Some(crate::detect::Agent::Claude),
                    crate::detect::AgentState::Idle,
                );
                term.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    session_ref: crate::agent_resume::AgentSessionRef::id("sess-1").unwrap(),
                });
            }

            let sent: serde_json::Value = serde_json::from_str(&app.handle_gram_send(
                "s1".into(),
                GramSendParams {
                    text: "original claude update".into(),
                    caller_pane_id: Some(pane1.clone()),
                    from: None,
                    file: None,
                    caller_occupant: None,
                },
            ))
            .unwrap();
            let parent_id = sent["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();

            // Case 0: Post a reply while the original session is still active
            // to capture the queued notification job (which carries
            // `expected_local_sender`), then swap the session BEFORE the queued
            // `agent.prompt` runs: `agent.prompt` MUST reject the stale occupant!
            let queued_reply: serde_json::Value = serde_json::from_str(
                &app.handle_gram_post(
                    "p-queued".into(),
                    serde_json::from_value(serde_json::json!({
                        "text": "queued for sess-1",
                        "reply_to": parent_id,
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
            assert_eq!(
                queued_reply["result"]["type"], "gram_sent",
                "{queued_reply}"
            );
            let queued_jobs = runner.jobs();
            assert_eq!(queued_jobs.len(), 1);
            let expected_occupant = match &queued_jobs[0].target.route {
                NotifyRoute::Local {
                    expected_occupant, ..
                } => expected_occupant
                    .clone()
                    .expect("local reply must pin expected_occupant"),
                other => panic!("expected Local route, got {other:?}"),
            };
            assert_eq!(expected_occupant.terminal_id, t1.as_str());
            assert_eq!(expected_occupant.agent.as_deref(), Some("claude"));

            // Case 1: Same harness (`claude`), different session (`sess-2`),
            // AND keeping the SAME agent name (`"alpha"`) in the same pane.
            {
                let term = app.state.terminals.get_mut(&t1).unwrap();
                term.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    session_ref: crate::agent_resume::AgentSessionRef::id("sess-2").unwrap(),
                });
            }

            // Running the queued `agent.prompt` now fails closed with `agent_not_found`.
            let (prompt_tx, prompt_rx) = std::sync::mpsc::channel();
            assert!(app.handle_deferred_agent_api_request(
                crate::api::schema::Request {
                    id: "queued-prompt-check".into(),
                    method: crate::api::schema::Method::AgentPrompt(
                        crate::api::schema::AgentPromptParams {
                            target: pane1.clone(),
                            text: "queued for sess-1".into(),
                            wait: None,
                            input_source: Some(crate::api::schema::InputSource::App),
                            guest_prompt: None,
                            expected_occupant: Some(expected_occupant),
                        },
                    ),
                },
                prompt_tx,
            ));
            let prompt_resp: serde_json::Value =
                serde_json::from_str(&prompt_rx.recv().unwrap()).unwrap();
            assert_eq!(
                prompt_resp["error"]["code"], "agent_not_found",
                "queued prompt must not land on replacement session: {prompt_resp}"
            );

            let listed_sess = list(app, GramListParams::default());
            let parent_listed = listed_sess["result"]["messages"]
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["id"] == parent_id)
                .unwrap();
            assert!(
                parent_listed.get("reply_target").is_none(),
                "changed session must not advertise reply_target: {parent_listed}"
            );

            let reply_sess: serde_json::Value = serde_json::from_str(
                &app.handle_gram_post(
                    "p-sess-changed".into(),
                    serde_json::from_value(serde_json::json!({
                        "text": "sensitive follow-up",
                        "reply_to": parent_id,
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
            let reply_sess_id = reply_sess["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();
            assert_eq!(
                reply_sess["result"]["message"]["notification"]["status"], "agent_offline",
                "{reply_sess}"
            );
            assert!(
                reply_sess["result"]["message"].get("to").is_none(),
                "occupant/session mismatch must not set item.to to retained name: {reply_sess}"
            );
            assert_eq!(
                runner.jobs().len(),
                1,
                "must not prompt a different session occupying the original pane"
            );

            // The replacement session that kept the SAME name (`alpha`) must
            // NOT see the offline reply in its agent view OR shared queue, and
            // must NOT be able to `gram.grab` it!
            let agent_view = list(
                app,
                GramListParams {
                    caller_pane_id: Some(pane1.clone()),
                    ..Default::default()
                },
            );
            let visible_ids: Vec<&str> = agent_view["result"]["messages"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|m| m["id"].as_str())
                .collect();
            assert!(
                !visible_ids.contains(&reply_sess_id.as_str()),
                "replacement session with same name must NOT see reply or reply_preview: {agent_view}"
            );
            let queue_view = list(
                app,
                GramListParams {
                    caller_pane_id: Some(pane1.clone()),
                    only_queue: true,
                    ..Default::default()
                },
            );
            assert!(
                queue_view["result"]["messages"]
                    .as_array()
                    .unwrap()
                    .is_empty(),
                "reply with to=None must never enter the shared queue: {queue_view}"
            );
            let grab_attempt: serde_json::Value = serde_json::from_str(&app.handle_gram_grab(
                "grab-reply".into(),
                GramGrabParams {
                    id: reply_sess_id,
                    caller_pane_id: Some(pane1),
                    grabbed_by: None,
                },
            ))
            .unwrap();
            assert_eq!(
                grab_attempt["error"]["code"], "not_grabbable",
                "reply with to=None must not be grabbable: {grab_attempt}"
            );

            // Case 2: Different harness (`codex`) in the same pane.
            {
                let term = app.state.terminals.get_mut(&t1).unwrap();
                term.set_detected_state(
                    Some(crate::detect::Agent::Codex),
                    crate::detect::AgentState::Idle,
                );
                term.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                    source: "herdr".into(),
                    agent: "codex".into(),
                    session_ref: crate::agent_resume::AgentSessionRef::id("sess-1").unwrap(),
                });
            }

            let reply_kind: serde_json::Value = serde_json::from_str(
                &app.handle_gram_post(
                    "p-kind-changed".into(),
                    serde_json::from_value(serde_json::json!({
                        "text": "another follow-up",
                        "reply_to": parent_id,
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
            assert_eq!(
                reply_kind["result"]["message"]["notification"]["status"], "agent_offline",
                "{reply_kind}"
            );
            assert!(
                reply_kind["result"]["message"].get("to").is_none(),
                "{reply_kind}"
            );
            assert_eq!(
                runner.jobs().len(),
                1,
                "must not prompt a different agent kind occupying the original pane"
            );
        });
    }

    #[test]
    fn blank_reply_to_is_rejected_instead_of_posting_to_shared_queue() {
        with_gram_dirs("blank-reply-to", |app| {
            setup_two_named_agent_panes(app, "alpha", "beta");
            let runner = RecordingNotifyRunner::recording_only();
            app.set_gram_notify_runner(
                Arc::clone(&runner) as Arc<dyn gram_notify::GramNotifyRunner>
            );

            for blank in ["", "   ", "\t\n"] {
                let resp: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                    "p-blank-reply".into(),
                    GramPostParams {
                        text: "should not hit shared queue".into(),
                        to: None,
                        file: None,
                        reply_to: Some(blank.into()),
                        notify: None,
                        from: None,
                        posted_by_guest_id: None,
                        target_terminal_id: None,
                        target_occupant: None,
                        bind_recipient_occupant: false,
                        local_only: false,
                        caller_fenced: false,
                    },
                ))
                .unwrap();
                assert_eq!(
                    resp["error"]["code"], "invalid_params",
                    "blank={blank:?}: {resp}"
                );
                assert!(
                    resp["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains("reply_to must not be blank"),
                    "{resp}"
                );
            }
            assert!(
                crate::persist::gram::load().is_empty(),
                "blank reply_to must never persist to the shared queue"
            );
            assert!(runner.jobs().is_empty());
        });
    }

    #[test]
    fn explicit_to_on_reply_rejects_nonexistent_live_agent() {
        with_gram_dirs("reply-explicit-to-typo", |app| {
            let (pane1, _) = setup_two_named_agent_panes(app, "alpha", "beta");
            let runner = RecordingNotifyRunner::recording_only();
            app.set_gram_notify_runner(
                Arc::clone(&runner) as Arc<dyn gram_notify::GramNotifyRunner>
            );

            let sent: serde_json::Value = serde_json::from_str(&app.handle_gram_send(
                "s1".into(),
                GramSendParams {
                    text: "ping".into(),
                    caller_pane_id: Some(pane1),
                    from: None,
                    file: None,
                    caller_occupant: None,
                },
            ))
            .unwrap();
            let parent_id = sent["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();
            let before_count = crate::persist::gram::load().len();

            let typo: serde_json::Value = serde_json::from_str(
                &app.handle_gram_post(
                    "p-typo".into(),
                    serde_json::from_value(serde_json::json!({
                        "text": "for typo",
                        "reply_to": parent_id,
                        "to": "typo-agent",
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
            assert_eq!(typo["error"]["code"], "invalid_params", "{typo}");
            assert_eq!(crate::persist::gram::load().len(), before_count);
            assert!(runner.jobs().is_empty());
        });
    }

    #[test]
    fn fenced_gram_post_stores_mail_without_dispatching_local_or_federated_notifications() {
        // Wire JSON cannot set or observe `caller_fenced`.
        let decoded: GramPostParams = serde_json::from_value(serde_json::json!({
            "text": "hello",
            "caller_fenced": true,
        }))
        .unwrap();
        assert!(!decoded.caller_fenced);

        with_gram_dirs("fenced-gram-post-no-dispatch", |app| {
            let (pane1, _) = setup_two_named_agent_panes(app, "local-agent", "other");
            let runner = RecordingNotifyRunner::recording_only();
            app.set_gram_notify_runner(
                Arc::clone(&runner) as Arc<dyn gram_notify::GramNotifyRunner>
            );

            // Seed a reachable federated peer agent too.
            #[cfg(unix)]
            {
                let mut relay_cfg = crate::config::Config::default().gram_relay;
                relay_cfg.peers = Some(vec!["studio".to_string()]);
                crate::api::gram_relay::apply_config(&relay_cfg);
                let remote_agent: crate::api::schema::AgentInfo =
                    serde_json::from_value(serde_json::json!({
                        "pane_id": "studio/ws1:p1",
                        "terminal_id": "studio/t_1",
                        "workspace_id": "studio/ws1",
                        "tab_id": "studio/tab1",
                        "name": "studio/remote-agent",
                        "agent": "claude",
                        "agent_status": "idle",
                        "focused": false,
                        "revision": 1,
                        "machine_id": "studio",
                        "reachability": "reachable",
                    }))
                    .unwrap();
                app.federation.lock().unwrap().set_peer(
                    "studio",
                    crate::api::federation_store::PeerCacheEntry::reachable(
                        vec![remote_agent],
                        std::time::Instant::now(),
                    ),
                );
            }

            let parent_sent: serde_json::Value = serde_json::from_str(&app.handle_gram_send(
                "s-local".into(),
                GramSendParams {
                    text: "status".into(),
                    caller_pane_id: Some(pane1),
                    from: None,
                    file: None,
                    caller_occupant: None,
                },
            ))
            .unwrap();
            let parent_id = parent_sent["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();

            // 1. Fenced direct post to local agent stores mail, dispatches ZERO notifications.
            let local_direct: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "fenced-local-direct".into(),
                GramPostParams {
                    text: "fenced direct local".into(),
                    to: Some("local-agent".into()),
                    file: None,
                    reply_to: None,
                    notify: Some(true),
                    from: None,
                    posted_by_guest_id: None,
                    target_terminal_id: None,
                    target_occupant: None,
                    bind_recipient_occupant: false,
                    local_only: false,
                    caller_fenced: true,
                },
            ))
            .unwrap();
            assert_eq!(
                local_direct["result"]["type"], "gram_sent",
                "{local_direct}"
            );
            assert!(local_direct["result"]["message"]
                .get("notification")
                .is_none());

            // 2. Fenced reply to local agent stores mail, dispatches ZERO notifications.
            let local_reply: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "fenced-local-reply".into(),
                GramPostParams {
                    text: "fenced reply local".into(),
                    to: None,
                    file: None,
                    reply_to: Some(parent_id),
                    notify: Some(true),
                    from: None,
                    posted_by_guest_id: None,
                    target_terminal_id: None,
                    target_occupant: None,
                    bind_recipient_occupant: false,
                    local_only: false,
                    caller_fenced: true,
                },
            ))
            .unwrap();
            assert_eq!(local_reply["result"]["type"], "gram_sent", "{local_reply}");
            assert!(local_reply["result"]["message"]
                .get("notification")
                .is_none());

            // 3. Fenced direct post to reachable federated remote agent stores mail,
            //    dispatches ZERO federated prompts or Gitmoot sends.
            #[cfg(unix)]
            {
                let remote_direct: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                    "fenced-remote-direct".into(),
                    GramPostParams {
                        text: "fenced direct remote".into(),
                        to: Some("studio/remote-agent".into()),
                        file: None,
                        reply_to: None,
                        notify: Some(true),
                        from: None,
                        posted_by_guest_id: None,
                        target_terminal_id: None,
                        target_occupant: None,
                        bind_recipient_occupant: false,
                        local_only: false,
                        caller_fenced: true,
                    },
                ))
                .unwrap();
                assert_eq!(
                    remote_direct["result"]["type"], "gram_sent",
                    "{remote_direct}"
                );
                assert!(remote_direct["result"]["message"]
                    .get("notification")
                    .is_none());
                crate::api::gram_relay::apply_config(&crate::config::Config::default().gram_relay);
            }

            assert!(
                runner.jobs().is_empty(),
                "fenced gram.post must NEVER dispatch any notification job: {:?}",
                runner.jobs()
            );
        });
    }

    #[test]
    fn replacement_session_reusing_name_cannot_read_attachment_delete_or_hijack_followup_reply() {
        with_gram_dirs("replacement-session-name-reuse", |app| {
            let (pane_a, pane_b) = setup_two_named_agent_panes(app, "alpha", "standby");
            let runner = RecordingNotifyRunner::recording_only();
            app.set_gram_notify_runner(
                Arc::clone(&runner) as Arc<dyn gram_notify::GramNotifyRunner>
            );

            let t_a = app.state.workspaces[0]
                .terminal_id(app.state.workspaces[0].tabs[0].root_pane)
                .unwrap()
                .clone();
            {
                let term_a = app.state.terminals.get_mut(&t_a).unwrap();
                term_a.set_detected_state(
                    Some(crate::detect::Agent::Claude),
                    crate::detect::AgentState::Idle,
                );
                term_a.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    session_ref: crate::agent_resume::AgentSessionRef::id("sess-a").unwrap(),
                });
            }

            // Session A (named `alpha`) sends `g1`.
            let sent: serde_json::Value = serde_json::from_str(&app.handle_gram_send(
                "s-a".into(),
                GramSendParams {
                    text: "from session A".into(),
                    caller_pane_id: Some(pane_a.clone()),
                    from: None,
                    file: None,
                    caller_occupant: None,
                },
            ))
            .unwrap();
            let g1_id = sent["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();

            // Stage an attachment and post owner reply `g2` to `g1`.
            let upload_resp: serde_json::Value = serde_json::from_str(
                &app.handle_gram_upload_chunk(
                    "u1".into(),
                    GramUploadChunkParams {
                        upload_id: "reply-secret-upload".into(),
                        offset: 0,
                        data_base64: base64::engine::general_purpose::STANDARD
                            .encode(b"session-a-secret-file"),
                    },
                ),
            )
            .unwrap();
            assert_eq!(upload_resp["result"]["type"], "ok", "{upload_resp}");

            let reply1: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "p-reply1".into(),
                GramPostParams {
                    text: "secret instructions for session A".into(),
                    to: None,
                    file: Some(GramFileUpload {
                        upload_id: "reply-secret-upload".into(),
                        name: "plan.txt".into(),
                        mime: "text/plain".into(),
                        sha256: None,
                    }),
                    reply_to: Some(g1_id),
                    notify: Some(true),
                    from: None,
                    posted_by_guest_id: None,
                    target_terminal_id: None,
                    target_occupant: None,
                    bind_recipient_occupant: false,
                    local_only: false,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            let g2_id = reply1["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();
            assert_eq!(reply1["result"]["message"]["to"], "alpha");
            assert_eq!(runner.jobs().len(), 1);

            // Session A CAN see `g2` and download its attachment.
            let list_a = list(
                app,
                GramListParams {
                    caller_pane_id: Some(pane_a.clone()),
                    ..Default::default()
                },
            );
            assert!(
                list_a["result"]["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["id"] == g2_id),
                "session A must see its own reply: {list_a}"
            );
            let file_a: serde_json::Value = serde_json::from_str(&app.handle_gram_get_file(
                "gf-a".into(),
                GramGetFileParams {
                    id: g2_id.clone(),
                    caller_pane_id: Some(pane_a.clone()),
                    thumbnail: None,
                },
            ))
            .unwrap();
            assert_eq!(
                file_a["result"]["type"], "gram_file_content",
                "session A must be able to download its reply file: {file_a}"
            );

            // Now Session A exits/renames away and Session B in `pane_b` claims name `alpha`!
            app.state
                .terminals
                .get_mut(&t_a)
                .unwrap()
                .set_agent_name("retired-a".into());
            let (ws_b, pid_b) = app.parse_pane_id(&pane_b).unwrap();
            let t_b = app.state.workspaces[ws_b]
                .terminal_id(pid_b)
                .unwrap()
                .clone();
            {
                let term_b = app.state.terminals.get_mut(&t_b).unwrap();
                term_b.set_agent_name("alpha".into());
                term_b.set_detected_state(
                    Some(crate::detect::Agent::Claude),
                    crate::detect::AgentState::Idle,
                );
                term_b.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    session_ref: crate::agent_resume::AgentSessionRef::id("sess-b").unwrap(),
                });
            }

            // 1. Session B (now named `alpha`) MUST NOT see `g2` in `gram.list`!
            let list_b = list(
                app,
                GramListParams {
                    caller_pane_id: Some(pane_b.clone()),
                    ..Default::default()
                },
            );
            assert!(
                !list_b["result"]["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["id"] == g2_id),
                "replacement session B claiming `alpha` must NOT see session A's reply: {list_b}"
            );
            assert!(
                list_b["result"]["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|m| m.get("reply_target").is_none()),
                "agent gram.list must never leak owner reply_target hints: {list_b}"
            );

            // 2. Session B MUST NOT download `g2`'s attachment via `gram.get_file` or `get_file_chunk`!
            let file_b: serde_json::Value = serde_json::from_str(&app.handle_gram_get_file(
                "gf-b".into(),
                GramGetFileParams {
                    id: g2_id.clone(),
                    caller_pane_id: Some(pane_b.clone()),
                    thumbnail: None,
                },
            ))
            .unwrap();
            assert_eq!(file_b["error"]["code"], "forbidden", "{file_b}");
            let chunk_b: serde_json::Value = serde_json::from_str(&app.handle_gram_get_file_chunk(
                "gfc-b".into(),
                GramGetFileChunkParams {
                    id: g2_id.clone(),
                    offset: 0,
                    caller_pane_id: Some(pane_b.clone()),
                    caller_occupant: None,
                },
            ))
            .unwrap();
            assert_eq!(chunk_b["error"]["code"], "forbidden", "{chunk_b}");

            // 3. Session B MUST NOT delete `g2`!
            let del_b: serde_json::Value = serde_json::from_str(&app.handle_gram_delete(
                "del-b".into(),
                GramDeleteParams {
                    id: g2_id.clone(),
                    caller_pane_id: Some(pane_b.clone()),
                    caller_occupant: None,
                },
            ))
            .unwrap();
            assert_eq!(del_b["error"]["code"], "forbidden", "{del_b}");

            // 4. Now Session A's terminal is removed (gone) while Session B STILL holds `alpha`.
            //    Owner replies to the already-stored owner reply `g2`!
            app.state.terminals.remove(&t_a);
            let owner_list = list(app, GramListParams::default());
            let g2_row = owner_list["result"]["messages"]
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["id"] == g2_id)
                .unwrap();
            assert!(
                g2_row.get("reply_target").is_none(),
                "replying to g2 must not advertise replacement session B as reply_target: {g2_row}"
            );

            let followup: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "p-followup".into(),
                GramPostParams {
                    text: "second secret for session A".into(),
                    to: None,
                    file: None,
                    reply_to: Some(g2_id),
                    notify: Some(true),
                    from: None,
                    posted_by_guest_id: None,
                    target_terminal_id: None,
                    target_occupant: None,
                    bind_recipient_occupant: false,
                    local_only: false,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            assert_eq!(
                followup["result"]["message"]["notification"]["status"], "agent_offline",
                "follow-up reply to g2 must fail closed instead of targeting replacement session B: {followup}"
            );
            assert!(
                followup["result"]["message"].get("to").is_none(),
                "{followup}"
            );
            assert_eq!(
                runner.jobs().len(),
                1,
                "follow-up reply must NOT dispatch any notification to replacement session B"
            );
        });
    }

    #[test]
    fn offline_reply_stores_owner_only_sentinel_hidden_from_legacy_daemon_queue() {
        with_gram_dirs("offline-reply-legacy-sentinel", |app| {
            let mut gone_parent = owner_shared("gram-gone-legacy");
            gone_parent.direction = StoredDirection::AgentToOwner;
            gone_parent.from = "old-worker".into();
            gone_parent.text = "done".into();
            gone_parent.sender = Some(OccupantIdentity {
                terminal_id: "t_gone".into(),
                agent: Some("claude".into()),
                session: None,
                agent_incarnation: Some("boot-gone:1".into()),
            });
            crate::persist::gram::append(gone_parent).unwrap();

            let resp: serde_json::Value = serde_json::from_str(
                &app.handle_gram_post(
                    "p-offline-legacy".into(),
                    serde_json::from_value(serde_json::json!({
                        "text": "owner-only follow-up",
                        "reply_to": "gram-gone-legacy",
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
            let reply_id = resp["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();
            // Wire JSON omits `to`.
            assert!(resp["result"]["message"].get("to").is_none(), "{resp}");

            // Persisted `gram.json` stores `"to": ""` so an older named daemon
            // sees `to.is_some()` (never open shared queue, never grabbable,
            // never matched by any non-empty agent identity).
            let raw_path = crate::persist::gram::store_dir().join("gram.json");
            let raw: Vec<serde_json::Value> =
                serde_json::from_str(&std::fs::read_to_string(&raw_path).unwrap()).unwrap();
            let saved = raw.iter().find(|v| v["id"] == reply_id).unwrap();
            assert_eq!(
                saved["to"],
                serde_json::json!(crate::persist::gram::OWNER_ONLY_TO_SENTINEL),
                "owner-only reply must persist non-null sentinel in gram.json: {saved}"
            );
        });
    }

    #[test]
    fn gram_post_during_shutdown_does_not_enqueue_notification() {
        struct ShuttingDownRunner(std::sync::Mutex<Vec<GramNotifyJob>>);
        impl gram_notify::GramNotifyRunner for ShuttingDownRunner {
            fn is_running(&self) -> bool {
                false
            }
            fn submit(&self, job: GramNotifyJob) {
                self.0.lock().unwrap().push(job);
            }
        }

        with_gram_dirs("post-during-shutdown", |app| {
            setup_two_named_agent_panes(app, "alpha", "beta");
            let runner = Arc::new(ShuttingDownRunner(std::sync::Mutex::new(Vec::new())));
            app.set_gram_notify_runner(
                Arc::clone(&runner) as Arc<dyn gram_notify::GramNotifyRunner>
            );

            let resp: serde_json::Value = serde_json::from_str(
                &app.handle_gram_post(
                    "p-shutdown".into(),
                    serde_json::from_value(serde_json::json!({
                        "text": "too late",
                        "to": "alpha",
                        "notify": true,
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
            assert_eq!(resp["result"]["type"], "gram_sent", "{resp}");
            assert_eq!(
                resp["result"]["message"]["notification"]["status"], "failed",
                "{resp}"
            );
            assert!(
                resp["result"]["message"]["notification"]["detail"]
                    .as_str()
                    .unwrap()
                    .contains("shutting down"),
                "{resp}"
            );
            assert!(
                runner.0.lock().unwrap().is_empty(),
                "must not enqueue new notification work once shutdown begins"
            );
        });
    }

    #[test]
    fn state_only_same_harness_replacement_invalidates_pin_for_delivery_and_visibility() {
        with_gram_dirs("state-only-gemini-incarnation", |app| {
            let (pane1, _) = setup_two_named_agent_panes(app, "gem", "beta");
            let runner = RecordingNotifyRunner::recording_only();
            app.set_gram_notify_runner(
                Arc::clone(&runner) as Arc<dyn gram_notify::GramNotifyRunner>
            );
            let t1 = app.state.workspaces[0]
                .terminal_id(app.state.workspaces[0].tabs[0].root_pane)
                .unwrap()
                .clone();
            let now = std::time::Instant::now();

            // Start state-only Gemini CLI (NO native `session_id`!).
            {
                let term = app.state.terminals.get_mut(&t1).unwrap();
                term.set_detected_agent_process_at(crate::detect::Agent::Gemini, now);
                term.set_detected_state_with_screen_signals_at(
                    Some(crate::detect::Agent::Gemini),
                    crate::detect::AgentState::Idle,
                    false,
                    false,
                    false,
                    false,
                    now + std::time::Duration::from_millis(10),
                );
                assert!(crate::app::creation::terminal_agent_session_info(term).is_none());
            }

            // Instance #1 of Gemini sends a Gram.
            let sent: serde_json::Value = serde_json::from_str(&app.handle_gram_send(
                "s-gem-1".into(),
                GramSendParams {
                    text: "gemini v1 update".into(),
                    caller_pane_id: Some(pane1.clone()),
                    from: None,
                    file: None,
                    caller_occupant: None,
                },
            ))
            .unwrap();
            let g1_id = sent["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();

            // Owner replies while Gemini #1 is running -> pinned by `agent_incarnation`.
            let reply1: serde_json::Value = serde_json::from_str(
                &app.handle_gram_post(
                    "p-gem-reply".into(),
                    serde_json::from_value(serde_json::json!({
                        "text": "secret for gemini v1",
                        "reply_to": g1_id,
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
            let reply1_id = reply1["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();
            assert_eq!(reply1["result"]["message"]["to"], "gem");
            let expected_occ = match &runner.jobs()[0].target.route {
                NotifyRoute::Local {
                    expected_occupant, ..
                } => expected_occupant
                    .clone()
                    .expect("state-only reply must carry incarnation-pinned expected_occupant"),
                other => panic!("expected Local route, got {other:?}"),
            };
            assert!(expected_occ.session.is_none());
            assert!(expected_occ.agent_incarnation.is_some());

            // Gemini #1 CAN see its own reply.
            let list_v1 = list(
                app,
                GramListParams {
                    caller_pane_id: Some(pane1.clone()),
                    ..Default::default()
                },
            );
            assert!(list_v1["result"]["messages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["id"] == reply1_id));

            // Gemini #1 exits and a FRESH Gemini #2 starts in the SAME terminal
            // keeping the SAME agent name `"gem"` (and still no `session_id`).
            {
                let term = app.state.terminals.get_mut(&t1).unwrap();
                term.set_detected_state_with_screen_signals_at(
                    Some(crate::detect::Agent::Gemini),
                    crate::detect::AgentState::Unknown,
                    false,
                    false,
                    false,
                    true, // process_exited
                    now + std::time::Duration::from_millis(20),
                );
                term.set_detected_agent_process_at(
                    crate::detect::Agent::Gemini,
                    now + std::time::Duration::from_millis(30),
                );
                term.set_detected_state_with_screen_signals_at(
                    Some(crate::detect::Agent::Gemini),
                    crate::detect::AgentState::Idle,
                    false,
                    false,
                    false,
                    false,
                    now + std::time::Duration::from_millis(40),
                );
                term.agent_name = Some("gem".into());
            }

            // 1. Queued `agent.prompt_pinned` for Gemini #1 MUST reject Gemini #2!
            let (prompt_tx, prompt_rx) = std::sync::mpsc::channel();
            assert!(app.handle_deferred_agent_api_request(
                crate::api::schema::Request {
                    id: "gem-queued-prompt".into(),
                    method: crate::api::schema::Method::AgentPromptPinned(
                        crate::api::schema::AgentPromptPinnedParams {
                            target: pane1.clone(),
                            text: "secret for gemini v1".into(),
                            wait: None,
                            input_source: Some(crate::api::schema::InputSource::App),
                            expected_occupant: expected_occ,
                        },
                    ),
                },
                prompt_tx,
            ));
            let prompt_resp: serde_json::Value =
                serde_json::from_str(&prompt_rx.recv().unwrap()).unwrap();
            assert_eq!(
                prompt_resp["error"]["code"], "agent_not_found",
                "replacement state-only Gemini must reject old incarnation pin: {prompt_resp}"
            );

            // 2. Gemini #2 MUST NOT see or delete Gemini #1's stored reply!
            let list_v2 = list(
                app,
                GramListParams {
                    caller_pane_id: Some(pane1.clone()),
                    ..Default::default()
                },
            );
            assert!(
                !list_v2["result"]["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["id"] == reply1_id),
                "fresh same-harness Gemini must NOT see previous incarnation's reply: {list_v2}"
            );
            let del_v2: serde_json::Value = serde_json::from_str(&app.handle_gram_delete(
                "del-gem-2".into(),
                GramDeleteParams {
                    id: reply1_id,
                    caller_pane_id: Some(pane1),
                    caller_occupant: None,
                },
            ))
            .unwrap();
            assert_eq!(del_v2["error"]["code"], "forbidden", "{del_v2}");

            // 3. Replying again to `g1_id` fails closed (`agent_offline`), zero new jobs!
            let reply2: serde_json::Value = serde_json::from_str(
                &app.handle_gram_post(
                    "p-gem-reply-2".into(),
                    serde_json::from_value(serde_json::json!({
                        "text": "second secret",
                        "reply_to": g1_id,
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
            assert_eq!(
                reply2["result"]["message"]["notification"]["status"], "agent_offline",
                "{reply2}"
            );
            assert_eq!(runner.jobs().len(), 1);
        });
    }

    #[test]
    fn ordinary_direct_post_stays_name_addressed_across_rename_and_session_replacement() {
        with_gram_dirs("direct-post-name-addressed", |app| {
            let (pane_a, pane_b) = setup_two_named_agent_panes(app, "alpha", "beta");
            let runner = RecordingNotifyRunner::recording_only();
            app.set_gram_notify_runner(
                Arc::clone(&runner) as Arc<dyn gram_notify::GramNotifyRunner>
            );

            let (ws_a, pid_a) = app.parse_pane_id(&pane_a).unwrap();
            let t_a = app.state.workspaces[ws_a]
                .terminal_id(pid_a)
                .unwrap()
                .clone();
            {
                let term_a = app.state.terminals.get_mut(&t_a).unwrap();
                term_a.set_detected_state(
                    Some(crate::detect::Agent::Claude),
                    crate::detect::AgentState::Idle,
                );
                term_a.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    session_ref: crate::agent_resume::AgentSessionRef::id("sess-a").unwrap(),
                });
            }

            // Ordinary direct post (no `reply_to`) AND explicit `--notify` direct post:
            // neither may pin mailbox visibility or rewrite `to` to OWNER_ONLY_TO_SENTINEL.
            let direct_mail: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "p-direct-mail".into(),
                GramPostParams {
                    text: "ordinary direct task".into(),
                    to: Some("alpha".into()),
                    file: None,
                    reply_to: None,
                    notify: None,
                    from: None,
                    posted_by_guest_id: None,
                    target_terminal_id: None,
                    target_occupant: None,
                    bind_recipient_occupant: false,
                    local_only: false,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            let direct_mail_id = direct_mail["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();

            let direct_notified: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "p-direct-notify".into(),
                GramPostParams {
                    text: "notified direct task".into(),
                    to: Some("alpha".into()),
                    file: None,
                    reply_to: None,
                    notify: Some(true),
                    from: None,
                    posted_by_guest_id: None,
                    target_terminal_id: None,
                    target_occupant: None,
                    bind_recipient_occupant: false,
                    local_only: false,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            let direct_notified_id = direct_notified["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();
            // Dispatch target for `--notify` is still pinned to the current occupant.
            assert_eq!(runner.jobs().len(), 1);
            match &runner.jobs()[0].target.route {
                NotifyRoute::Local {
                    expected_occupant, ..
                } => assert!(expected_occupant.is_some()),
                other => panic!("expected Local notify route, got {other:?}"),
            }

            // Raw `gram.json` keeps `to: "alpha"` and `recipient_identity: None` for both.
            let raw_path = crate::persist::gram::store_dir().join("gram.json");
            let raw: Vec<serde_json::Value> =
                serde_json::from_str(&std::fs::read_to_string(&raw_path).unwrap()).unwrap();
            for id in [&direct_mail_id, &direct_notified_id] {
                let row = raw.iter().find(|v| v["id"] == *id).unwrap();
                assert_eq!(row["to"], serde_json::json!("alpha"), "{row}");
                assert!(
                    row.get("recipient_identity").is_none(),
                    "ordinary direct post must not store recipient_identity: {row}"
                );
            }

            // Session A renames away and Session B claims the name `"alpha"`.
            app.state
                .terminals
                .get_mut(&t_a)
                .unwrap()
                .set_agent_name("retired-a".into());
            let (ws_b, pid_b) = app.parse_pane_id(&pane_b).unwrap();
            let t_b = app.state.workspaces[ws_b]
                .terminal_id(pid_b)
                .unwrap()
                .clone();
            {
                let term_b = app.state.terminals.get_mut(&t_b).unwrap();
                term_b.set_agent_name("alpha".into());
                term_b.set_detected_state(
                    Some(crate::detect::Agent::Claude),
                    crate::detect::AgentState::Idle,
                );
                term_b.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    session_ref: crate::agent_resume::AgentSessionRef::id("sess-b").unwrap(),
                });
            }

            // New `"alpha"` holder (Session B) sees both ordinary direct posts;
            // renamed Session A (`"retired-a"`) does NOT see them.
            let list_b = list(
                app,
                GramListParams {
                    caller_pane_id: Some(pane_b),
                    ..Default::default()
                },
            );
            let b_ids: Vec<&str> = list_b["result"]["messages"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|m| m["id"].as_str())
                .collect();
            assert!(b_ids.contains(&direct_mail_id.as_str()), "{list_b}");
            assert!(b_ids.contains(&direct_notified_id.as_str()), "{list_b}");

            let list_a = list(
                app,
                GramListParams {
                    caller_pane_id: Some(pane_a),
                    ..Default::default()
                },
            );
            let a_ids: Vec<&str> = list_a["result"]["messages"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|m| m["id"].as_str())
                .collect();
            assert!(!a_ids.contains(&direct_mail_id.as_str()), "{list_a}");
            assert!(!a_ids.contains(&direct_notified_id.as_str()), "{list_a}");
        });
    }

    #[cfg(unix)]
    #[test]
    fn relayed_guest_post_survives_session_change_and_stale_cache_attachment_pull() {
        with_gram_dirs("relayed-guest-post-name-addressed", |app| {
            const PEER: &str = "8195b6326f748f4da1945364a4e205b9";
            let mut relay_cfg = crate::config::Config::default().gram_relay;
            relay_cfg.peers = Some(vec![PEER.to_string()]);
            crate::api::gram_relay::apply_config(&relay_cfg);

            let remote_agent: crate::api::schema::AgentInfo =
                serde_json::from_value(serde_json::json!({
                    "pane_id": format!("{PEER}/ws1:p7"),
                    "terminal_id": format!("{PEER}/t_7"),
                    "workspace_id": format!("{PEER}/ws1"),
                    "tab_id": format!("{PEER}/tab1"),
                    "name": format!("{PEER}/alpha"),
                    "agent": "claude",
                    "agent_session": {
                        "source": "herdr",
                        "agent": "claude",
                        "kind": "id",
                        "value": "sess-cached-old",
                    },
                    "agent_incarnation": "boot-old:t_7:1",
                    "agent_status": "idle",
                    "focused": false,
                    "revision": 1,
                    "machine_id": PEER,
                    "machine_label": "Mac Studio",
                    "reachability": "reachable",
                }))
                .unwrap();
            app.federation.lock().unwrap().set_peer(
                PEER,
                crate::api::federation_store::PeerCacheEntry::reachable(
                    vec![remote_agent],
                    std::time::Instant::now(),
                ),
            );

            // Stage an attachment upload for the relayed guest post.
            let payload = b"guest-attachment-bytes";
            let upload_resp: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
                "rel-up".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::UploadChunk(GramUploadChunkParams {
                        upload_id: "g-upload-1".into(),
                        offset: 0,
                        data_base64: base64::engine::general_purpose::STANDARD.encode(payload),
                    }),
                },
            ))
            .unwrap();
            assert_eq!(upload_resp["result"]["type"], "ok", "{upload_resp}");

            // Guest posts to `"alpha"` via `GramRelayCall::Post`.
            let post_resp: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
                "rel-post".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::Post(crate::api::schema::GramRelayPostParams {
                        text: "hello from guest".into(),
                        to: "alpha".into(),
                        guest: "alice".into(),
                        file: Some(crate::api::schema::GramFileUpload {
                            upload_id: "g-upload-1".into(),
                            name: "note.txt".into(),
                            mime: "text/plain".into(),
                            sha256: None,
                        }),
                    }),
                },
            ))
            .unwrap();
            assert_eq!(post_resp["result"]["type"], "gram_sent", "{post_resp}");
            let post_id = post_resp["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();

            // Even when the live remote occupant has a DIFFERENT session/incarnation
            // (stale federation cache during attachment mirror, or session replacement
            // before guest reconciliation), BOTH attachment pull and list reconciliation
            // still see the guest post!
            let new_session_occupant = Some(OccupantIdentity {
                terminal_id: "t_7".into(),
                agent: Some("claude".into()),
                session: Some(crate::api::schema::AgentSessionInfo {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    kind: crate::agent_resume::AgentSessionRefKind::Id,
                    value: "sess-live-new".into(),
                }),
                agent_incarnation: Some("boot-new:t_7:2".into()),
            });

            let chunk_resp: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
                "rel-chunk".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::GetFileChunk(GramGetFileChunkParams {
                        id: post_id.clone(),
                        offset: 0,
                        caller_pane_id: Some("ws1:p7".into()),
                        caller_occupant: new_session_occupant.clone(),
                    }),
                },
            ))
            .unwrap();
            assert_eq!(
                chunk_resp["result"]["type"], "gram_file_chunk",
                "relayed guest attachment pull must succeed across occupant/cache drift: {chunk_resp}"
            );

            let list_resp: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
                "rel-list".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::List(GramListParams {
                        caller_pane_id: Some("ws1:p7".into()),
                        caller_occupant: new_session_occupant,
                        ..Default::default()
                    }),
                },
            ))
            .unwrap();
            assert!(
                list_resp["result"]["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["id"] == post_id),
                "reconcile gram.list must still return guest post after session change: {list_resp}"
            );
        });
    }

    #[test]
    fn legacy_gram_json_rewrite_hydrates_sender_incarnation_for_state_only_reply() {
        with_gram_dirs("legacy-rewrite-sender-incarnation", |app| {
            let (pane1, _) = setup_two_named_agent_panes(app, "gem", "beta");
            let runner = RecordingNotifyRunner::recording_only();
            app.set_gram_notify_runner(
                Arc::clone(&runner) as Arc<dyn gram_notify::GramNotifyRunner>
            );
            let t1 = app.state.workspaces[0]
                .terminal_id(app.state.workspaces[0].tabs[0].root_pane)
                .unwrap()
                .clone();
            let now = std::time::Instant::now();
            {
                let term = app.state.terminals.get_mut(&t1).unwrap();
                term.set_detected_agent_process_at(crate::detect::Agent::Gemini, now);
                term.set_detected_state_with_screen_signals_at(
                    Some(crate::detect::Agent::Gemini),
                    crate::detect::AgentState::Idle,
                    false,
                    false,
                    false,
                    false,
                    now + std::time::Duration::from_millis(10),
                );
            }

            let sent: serde_json::Value = serde_json::from_str(&app.handle_gram_send(
                "s-gem-sidecar".into(),
                GramSendParams {
                    text: "status update".into(),
                    caller_pane_id: Some(pane1),
                    from: None,
                    file: None,
                    caller_occupant: None,
                },
            ))
            .unwrap();
            let g1_id = sent["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();

            // Simulate an older daemon rewriting `gram.json` and dropping
            // unknown nested `sender.agent_incarnation`.
            let raw_path = crate::persist::gram::store_dir().join("gram.json");
            let mut raw: Vec<serde_json::Value> =
                serde_json::from_str(&std::fs::read_to_string(&raw_path).unwrap()).unwrap();
            for rec in &mut raw {
                if let Some(sender) = rec.get_mut("sender").and_then(|v| v.as_object_mut()) {
                    sender.remove("agent_incarnation");
                }
            }
            std::fs::write(&raw_path, serde_json::to_string_pretty(&raw).unwrap()).unwrap();

            // Owner replies to `g1_id` -> `gram-meta.json` hydrates
            // `sender.agent_incarnation` so reply still routes to Gemini!
            let reply: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "p-gem-after-legacy-rewrite".into(),
                GramPostParams {
                    text: "keep going".into(),
                    to: None,
                    file: None,
                    reply_to: Some(g1_id),
                    notify: None,
                    from: None,
                    posted_by_guest_id: None,
                    target_terminal_id: None,
                    target_occupant: None,
                    bind_recipient_occupant: false,
                    local_only: false,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            assert_eq!(reply["result"]["type"], "gram_sent", "{reply}");
            assert_eq!(reply["result"]["message"]["to"], "gem", "{reply}");
            assert_eq!(
                reply["result"]["message"]["notification"]["status"], "pending",
                "reply must route to still-running state-only Gemini after legacy gram.json rewrite: {reply}"
            );
            assert_eq!(runner.jobs().len(), 1);
        });
    }

    #[cfg(unix)]
    #[test]
    fn explicit_remote_reply_to_unpinnable_legacy_peer_skips_unpinned_prompt_dispatch() {
        with_gram_dirs("legacy-peer-unpinnable-remote-reply", |app| {
            const PEER: &str = "8195b6326f748f4da1945364a4e205b9";
            let mut relay_cfg = crate::config::Config::default().gram_relay;
            relay_cfg.peers = Some(vec![PEER.to_string()]);
            crate::api::gram_relay::apply_config(&relay_cfg);

            let runner = RecordingNotifyRunner::recording_only();
            app.set_gram_notify_runner(
                Arc::clone(&runner) as Arc<dyn gram_notify::GramNotifyRunner>
            );

            // Legacy remote peer agent: NO `agent_session`, NO `agent_incarnation`.
            let legacy_remote: crate::api::schema::AgentInfo =
                serde_json::from_value(serde_json::json!({
                    "pane_id": format!("{PEER}/ws1:p7"),
                    "terminal_id": format!("{PEER}/t_7"),
                    "workspace_id": format!("{PEER}/ws1"),
                    "tab_id": format!("{PEER}/tab1"),
                    "name": format!("{PEER}/alpha"),
                    "agent": "gemini",
                    "agent_status": "idle",
                    "focused": false,
                    "revision": 1,
                    "machine_id": PEER,
                    "machine_label": "Legacy Peer",
                    "reachability": "reachable",
                }))
                .unwrap();
            app.federation.lock().unwrap().set_peer(
                PEER,
                crate::api::federation_store::PeerCacheEntry::reachable(
                    vec![legacy_remote],
                    std::time::Instant::now(),
                ),
            );

            // Seed a legacy unpinned owner post to `{PEER}/alpha`.
            let mut legacy_parent = owner_shared("gram-legacy-remote-parent");
            legacy_parent.to = Some(format!("{PEER}/alpha"));
            crate::persist::gram::append(legacy_parent).unwrap();

            // Explicit reply targeting the unpinnable legacy peer via parent resolution:
            let reply1: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "p-legacy-remote-reply-1".into(),
                GramPostParams {
                    text: "secret reply 1".into(),
                    to: None,
                    file: None,
                    reply_to: Some("gram-legacy-remote-parent".into()),
                    notify: None,
                    from: None,
                    posted_by_guest_id: None,
                    target_terminal_id: None,
                    target_occupant: None,
                    bind_recipient_occupant: false,
                    local_only: false,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            assert_eq!(reply1["result"]["type"], "gram_sent", "{reply1}");
            assert_eq!(
                reply1["result"]["message"]["notification"]["status"], "failed",
                "explicit reply to unpinnable legacy remote peer must fail closed: {reply1}"
            );

            // Explicit reply with explicit `to: Some("{PEER}/alpha")`:
            let reply2: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "p-legacy-remote-reply-2".into(),
                GramPostParams {
                    text: "secret reply 2".into(),
                    to: Some(format!("{PEER}/alpha")),
                    file: None,
                    reply_to: Some("gram-legacy-remote-parent".into()),
                    notify: Some(true),
                    from: None,
                    posted_by_guest_id: None,
                    target_terminal_id: None,
                    target_occupant: None,
                    bind_recipient_occupant: false,
                    local_only: false,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            assert_eq!(reply2["result"]["type"], "gram_sent", "{reply2}");
            assert_eq!(
                reply2["result"]["message"]["notification"]["status"], "failed",
                "explicit reply with --to targeting unpinnable legacy remote peer must fail closed: {reply2}"
            );
            assert!(
                runner.jobs().is_empty(),
                "must NEVER enqueue unpinned remote agent.prompt for an explicit reply"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn live_handoff_preserved_incarnation_keeps_state_only_replies_visible_and_routable() {
        with_gram_dirs("live-handoff-state-only-gram-visibility", |app| {
            let (pane1, _) = setup_two_named_agent_panes(app, "gem", "beta");
            let runner = RecordingNotifyRunner::recording_only();
            app.set_gram_notify_runner(
                Arc::clone(&runner) as Arc<dyn gram_notify::GramNotifyRunner>
            );
            let t1 = app.state.workspaces[0]
                .terminal_id(app.state.workspaces[0].tabs[0].root_pane)
                .unwrap()
                .clone();
            let predecessor_token = format!("predecessor-daemon-boot:{t1}:4");
            let now = std::time::Instant::now();

            // Simulate post-live-handoff state where `t1` carried forward the
            // predecessor daemon's incarnation token for the still-running Gemini.
            {
                let term = app.state.terminals.get_mut(&t1).unwrap();
                term.restore_handoff_agent_incarnation(
                    crate::terminal::state::HandoffAgentIncarnation {
                        token: predecessor_token.clone(),
                        detected_agent: Some("gemini".into()),
                    },
                );
                // First detector re-attachment tick after handoff.
                term.set_detected_agent_process_at(crate::detect::Agent::Gemini, now);
                term.set_detected_state_with_screen_signals_at(
                    Some(crate::detect::Agent::Gemini),
                    crate::detect::AgentState::Idle,
                    false,
                    false,
                    false,
                    false,
                    now + std::time::Duration::from_millis(10),
                );
            }

            // Seed pre-handoff agent Gram and pre-handoff pinned reply carrying
            // the predecessor daemon's boot_id token.
            let mut parent = owner_shared("gram-pre-handoff-gem");
            parent.direction = StoredDirection::AgentToOwner;
            parent.from = "gem".into();
            parent.sender = Some(OccupantIdentity {
                terminal_id: t1.to_string(),
                agent: Some("gemini".into()),
                session: None,
                agent_incarnation: Some(predecessor_token.clone()),
            });
            let mut existing_reply = owner_shared("gram-pre-handoff-reply");
            existing_reply.to = Some("gem".into());
            existing_reply.reply_to = Some(parent.id.clone());
            existing_reply.recipient_identity = parent.sender.clone();
            crate::persist::gram::append(parent).unwrap();
            crate::persist::gram::append(existing_reply).unwrap();

            // After live handoff, existing pinned reply stays visible to Gemini.
            let list_after_handoff = list(
                app,
                GramListParams {
                    caller_pane_id: Some(pane1.clone()),
                    ..Default::default()
                },
            );
            assert!(
                list_after_handoff["result"]["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["id"] == "gram-pre-handoff-reply"),
                "pinned reply must remain visible across live handoff: {list_after_handoff}"
            );

            // Follow-up reply to pre-handoff parent still resolves & dispatches!
            let followup: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "p-post-handoff-followup".into(),
                GramPostParams {
                    text: "still there after upgrade?".into(),
                    to: None,
                    file: None,
                    reply_to: Some("gram-pre-handoff-gem".into()),
                    notify: None,
                    from: None,
                    posted_by_guest_id: None,
                    target_terminal_id: None,
                    target_occupant: None,
                    bind_recipient_occupant: false,
                    local_only: false,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            assert_eq!(
                followup["result"]["message"]["notification"]["status"], "pending",
                "follow-up reply must still match after live handoff: {followup}"
            );
            assert_eq!(runner.jobs().len(), 1);

            // Respawning the terminal rotates incarnation: old reply disappears
            // and another follow-up fails closed as `agent_offline`.
            {
                let term = app.state.terminals.get_mut(&t1).unwrap();
                term.clear_agent_runtime_identity_after_respawn();
                term.set_agent_name("gem".into());
                term.set_detected_agent_process_at(
                    crate::detect::Agent::Gemini,
                    now + std::time::Duration::from_millis(20),
                );
            }
            let list_after_respawn = list(
                app,
                GramListParams {
                    caller_pane_id: Some(pane1),
                    ..Default::default()
                },
            );
            assert!(
                !list_after_respawn["result"]["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["id"] == "gram-pre-handoff-reply"),
                "respawn must invalidate pre-handoff pinned reply visibility: {list_after_respawn}"
            );
            let after_respawn: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "p-after-respawn".into(),
                GramPostParams {
                    text: "should fail closed".into(),
                    to: None,
                    file: None,
                    reply_to: Some("gram-pre-handoff-gem".into()),
                    notify: None,
                    from: None,
                    posted_by_guest_id: None,
                    target_terminal_id: None,
                    target_occupant: None,
                    bind_recipient_occupant: false,
                    local_only: false,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            assert_eq!(
                after_respawn["result"]["message"]["notification"]["status"], "agent_offline",
                "{after_respawn}"
            );
            assert_eq!(runner.jobs().len(), 1);
        });
    }

    /// [2] P1: A replacement relayed agent in the same terminal (same kind,
    /// different session/incarnation) must NOT inherit the previous occupant's
    /// sent messages or attachments, while the same occupant after a rename
    /// still can.
    #[cfg(unix)]
    #[test]
    fn replacement_relayed_agent_cannot_see_previous_occupants_attachments() {
        with_gram_dirs("relayed-replacement-occupant-isolation", |app| {
            const PEER: &str = "mac";
            let mut relay_cfg = crate::config::Config::default().gram_relay;
            relay_cfg.peers = Some(vec![PEER.to_string()]);
            crate::api::gram_relay::apply_config(&relay_cfg);
            let occ_1 = OccupantIdentity {
                terminal_id: "t_1".into(),
                agent: Some("claude".into()),
                session: Some(crate::api::schema::AgentSessionInfo {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    kind: crate::agent_resume::AgentSessionRefKind::Id,
                    value: "sess-1".into(),
                }),
                agent_incarnation: Some("boot:t_1:1".into()),
            };
            let occ_2 = OccupantIdentity {
                terminal_id: "t_1".into(),
                agent: Some("claude".into()),
                session: Some(crate::api::schema::AgentSessionInfo {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    kind: crate::agent_resume::AgentSessionRefKind::Id,
                    value: "sess-2".into(),
                }),
                agent_incarnation: Some("boot:t_1:2".into()),
            };
            let set_remote = |app: &App, name: &str| {
                let remote_agent: crate::api::schema::AgentInfo =
                    serde_json::from_value(serde_json::json!({
                        "terminal_id": format!("{PEER}/t_1"),
                        "workspace_id": format!("{PEER}/ws1"),
                        "tab_id": format!("{PEER}/ws1:tab1"),
                        "pane_id": format!("{PEER}/ws1:p1"),
                        "name": format!("{PEER}/{name}"),
                        "agent": "claude",
                        "agent_status": "idle",
                        "focused": false,
                        "revision": 1,
                        "machine_id": PEER,
                        "machine_label": "Mac",
                        "reachability": "reachable",
                    }))
                    .unwrap();
                app.federation.lock().unwrap().set_peer(
                    PEER,
                    crate::api::federation_store::PeerCacheEntry::reachable(
                        vec![remote_agent],
                        std::time::Instant::now(),
                    ),
                );
            };
            set_remote(app, "alpha");

            let payload = b"secret-from-occ-1";
            let sha = {
                use sha2::{Digest as _, Sha256};
                format!("{:x}", Sha256::digest(payload))
            };
            let up: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
                "up-1".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::UploadChunk(GramUploadChunkParams {
                        upload_id: "u1".into(),
                        offset: 0,
                        data_base64: base64::engine::general_purpose::STANDARD.encode(payload),
                    }),
                },
            ))
            .unwrap();
            assert_eq!(up["result"]["type"], "ok", "{up}");

            let sent: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
                "send-1".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::Send(GramSendParams {
                        text: "attachment from occ 1".into(),
                        caller_pane_id: Some("ws1:p1".into()),
                        from: None,
                        file: Some(crate::api::schema::GramFileUpload {
                            upload_id: "u1".into(),
                            name: "secret.txt".into(),
                            mime: "text/plain".into(),
                            sha256: Some(sha),
                        }),
                        caller_occupant: Some(occ_1.clone()),
                    }),
                },
            ))
            .unwrap();
            assert_eq!(sent["result"]["type"], "gram_sent", "{sent}");
            let msg_id = sent["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();

            // Rename the agent to "beta" in the same terminal.
            set_remote(app, "beta");

            // 1. Same occupant (`occ_1`) after rename STILL sees and downloads its attachment.
            let list_same: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
                "list-same".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::List(GramListParams {
                        caller_pane_id: Some("ws1:p1".into()),
                        caller_occupant: Some(occ_1.clone()),
                        ..Default::default()
                    }),
                },
            ))
            .unwrap();
            assert!(
                list_same["result"]["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["id"] == msg_id),
                "same relayed occupant after rename must still see its sent message: {list_same}"
            );
            let chunk_same: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
                "chunk-same".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::GetFileChunk(GramGetFileChunkParams {
                        id: msg_id.clone(),
                        offset: 0,
                        caller_pane_id: Some("ws1:p1".into()),
                        caller_occupant: Some(occ_1),
                    }),
                },
            ))
            .unwrap();
            assert_eq!(
                chunk_same["result"]["type"], "gram_file_chunk",
                "{chunk_same}"
            );

            // 2. Replacement occupant (`occ_2`, same terminal + kind, different session)
            //    must NOT see or download `occ_1`'s sent attachment!
            let list_repl: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
                "list-repl".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::List(GramListParams {
                        caller_pane_id: Some("ws1:p1".into()),
                        caller_occupant: Some(occ_2.clone()),
                        ..Default::default()
                    }),
                },
            ))
            .unwrap();
            assert!(
                !list_repl["result"]["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["id"] == msg_id),
                "replacement occupant must NOT see previous occupant's sent message: {list_repl}"
            );
            let chunk_repl: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
                "chunk-repl".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::GetFileChunk(GramGetFileChunkParams {
                        id: msg_id,
                        offset: 0,
                        caller_pane_id: Some("ws1:p1".into()),
                        caller_occupant: Some(occ_2),
                    }),
                },
            ))
            .unwrap();
            assert_eq!(
                chunk_repl["error"]["code"], "forbidden",
                "replacement occupant must be denied downloading previous occupant's attachment: {chunk_repl}"
            );
        });
    }

    /// [3] P1: Both local and relayed guest posts bind the verified recipient
    /// occupant (`recipient_terminal_id` + `recipient_occupant`), so renaming
    /// the shared agent and having an unshared agent reuse its old name NEVER
    /// lets the unshared agent read or download the guest's post.
    #[cfg(unix)]
    #[test]
    fn guest_post_bound_recipient_blocks_unshared_agent_reusing_name_local_and_relayed() {
        with_gram_dirs("guest-post-bound-recipient", |app| {
            // --- Part A: Local guest post ---
            let (pane1, pane2) = setup_two_named_agent_panes(app, "alpha", "unshared");
            let t1 = app.state.workspaces[0]
                .terminal_id(app.state.workspaces[0].tabs[0].root_pane)
                .unwrap()
                .clone();
            let now = std::time::Instant::now();
            app.state
                .terminals
                .get_mut(&t1)
                .unwrap()
                .set_detected_agent_process_at(crate::detect::Agent::Claude, now);

            let up_local: serde_json::Value = serde_json::from_str(&app.handle_gram_upload_chunk(
                "up-local".into(),
                GramUploadChunkParams {
                    upload_id: "g-local-1".into(),
                    offset: 0,
                    data_base64:
                        base64::engine::general_purpose::STANDARD.encode(b"local-guest-secret"),
                },
            ))
            .unwrap();
            assert_eq!(up_local["result"]["type"], "ok", "{up_local}");

            let posted_local: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "post-local".into(),
                GramPostParams {
                    text: "for shared alpha only".into(),
                    to: Some("alpha".into()),
                    file: Some(crate::api::schema::GramFileUpload {
                        upload_id: "g-local-1".into(),
                        name: "secret.txt".into(),
                        mime: "text/plain".into(),
                        sha256: None,
                    }),
                    reply_to: None,
                    notify: Some(false),
                    from: Some("alice (via HerdrUp)".into()),
                    posted_by_guest_id: Some("guest-1".into()),
                    target_terminal_id: Some(t1.to_string()),
                    target_occupant: None,
                    bind_recipient_occupant: true,
                    local_only: false,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            assert_eq!(
                posted_local["result"]["type"], "gram_sent",
                "{posted_local}"
            );
            let local_msg_id = posted_local["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();

            // Rename shared `t1` ("alpha" -> "beta") and have unshared `pane2` take "alpha"!
            app.state.terminals.get_mut(&t1).unwrap().agent_name = Some("beta".into());
            let t2 = app
                .state
                .terminals
                .iter()
                .find(|(id, _)| *id != &t1)
                .map(|(id, _)| id.clone())
                .unwrap();
            app.state.terminals.get_mut(&t2).unwrap().agent_name = Some("alpha".into());

            // Unshared `pane2` (now named "alpha") MUST NOT see or download the local guest post.
            let list_unshared: serde_json::Value = serde_json::from_str(&app.handle_gram_list(
                "list-unshared".into(),
                GramListParams {
                    caller_pane_id: Some(pane2.clone()),
                    ..Default::default()
                },
            ))
            .unwrap();
            assert!(
                !list_unshared["result"]["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["id"] == local_msg_id),
                "unshared agent reusing old name must NOT see local guest post: {list_unshared}"
            );
            let chunk_unshared: serde_json::Value =
                serde_json::from_str(&app.handle_gram_get_file_chunk(
                    "chunk-unshared".into(),
                    GramGetFileChunkParams {
                        id: local_msg_id.clone(),
                        offset: 0,
                        caller_pane_id: Some(pane2),
                        caller_occupant: None,
                    },
                ))
                .unwrap();
            assert_eq!(
                chunk_unshared["error"]["code"], "forbidden",
                "{chunk_unshared}"
            );

            // Shared `pane1` (now named "beta") STILL sees and downloads the local guest post.
            let list_shared: serde_json::Value = serde_json::from_str(&app.handle_gram_list(
                "list-shared".into(),
                GramListParams {
                    caller_pane_id: Some(pane1.clone()),
                    ..Default::default()
                },
            ))
            .unwrap();
            assert!(
                list_shared["result"]["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["id"] == local_msg_id),
                "renamed shared agent must still see local guest post: {list_shared}"
            );
            let chunk_shared: serde_json::Value =
                serde_json::from_str(&app.handle_gram_get_file_chunk(
                    "chunk-shared".into(),
                    GramGetFileChunkParams {
                        id: local_msg_id,
                        offset: 0,
                        caller_pane_id: Some(pane1),
                        caller_occupant: None,
                    },
                ))
                .unwrap();
            assert_eq!(
                chunk_shared["result"]["type"], "gram_file_chunk",
                "{chunk_shared}"
            );

            // --- Part B: Relayed guest post ---
            const PEER: &str = "mac";
            let mut relay_cfg = crate::config::Config::default().gram_relay;
            relay_cfg.peers = Some(vec![PEER.to_string()]);
            crate::api::gram_relay::apply_config(&relay_cfg);
            let shared_occ = OccupantIdentity {
                terminal_id: "rt_1".into(),
                agent: Some("claude".into()),
                session: Some(crate::api::schema::AgentSessionInfo {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    kind: crate::agent_resume::AgentSessionRefKind::Id,
                    value: "sess-shared".into(),
                }),
                agent_incarnation: Some("boot:rt_1:1".into()),
            };
            let unshared_occ = OccupantIdentity {
                terminal_id: "rt_2".into(),
                agent: Some("claude".into()),
                session: Some(crate::api::schema::AgentSessionInfo {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    kind: crate::agent_resume::AgentSessionRefKind::Id,
                    value: "sess-unshared".into(),
                }),
                agent_incarnation: Some("boot:rt_2:1".into()),
            };
            // While relayed post was in flight (addressed to `to: "alpha"`, bound to `rt_1`),
            // coordinator's federation roster already reflects rename: `rt_1` is now "beta"
            // and unshared `rt_2` took "alpha"!
            let a1: crate::api::schema::AgentInfo = serde_json::from_value(serde_json::json!({
                "terminal_id": format!("{PEER}/rt_1"),
                "workspace_id": format!("{PEER}/ws1"),
                "tab_id": format!("{PEER}/ws1:tab1"),
                "pane_id": format!("{PEER}/ws1:p1"),
                "name": format!("{PEER}/beta"),
                "agent": "claude",
                "agent_status": "idle",
                "focused": false,
                "revision": 2,
                "machine_id": PEER,
                "machine_label": "Mac",
                "reachability": "reachable",
            }))
            .unwrap();
            let a2: crate::api::schema::AgentInfo = serde_json::from_value(serde_json::json!({
                "terminal_id": format!("{PEER}/rt_2"),
                "workspace_id": format!("{PEER}/ws1"),
                "tab_id": format!("{PEER}/ws1:tab1"),
                "pane_id": format!("{PEER}/ws1:p2"),
                "name": format!("{PEER}/alpha"),
                "agent": "claude",
                "agent_status": "idle",
                "focused": false,
                "revision": 2,
                "machine_id": PEER,
                "machine_label": "Mac",
                "reachability": "reachable",
            }))
            .unwrap();
            app.federation.lock().unwrap().set_peer(
                PEER,
                crate::api::federation_store::PeerCacheEntry::reachable(
                    vec![a1, a2],
                    std::time::Instant::now(),
                ),
            );

            let up_rel: serde_json::Value = serde_json::from_str(
                &app.handle_gram_relay(
                    "up-rel".into(),
                    GramRelayParams {
                        peer_alias: PEER.into(),
                        call: GramRelayCall::UploadChunk(GramUploadChunkParams {
                            upload_id: "g-rel-1".into(),
                            offset: 0,
                            data_base64: base64::engine::general_purpose::STANDARD
                                .encode(b"relayed-guest-secret"),
                        }),
                    },
                ),
            )
            .unwrap();
            assert_eq!(up_rel["result"]["type"], "ok", "{up_rel}");

            let posted_rel: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
                "post-rel".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::BoundPost(crate::api::schema::GramRelayBoundPostParams {
                        text: "relayed for shared rt_1 only".into(),
                        to: "alpha".into(),
                        guest: "alice".into(),
                        file: Some(crate::api::schema::GramFileUpload {
                            upload_id: "g-rel-1".into(),
                            name: "relayed.txt".into(),
                            mime: "text/plain".into(),
                            sha256: None,
                        }),
                        recipient_occupant: shared_occ.clone(),
                    }),
                },
            ))
            .unwrap();
            assert_eq!(posted_rel["result"]["type"], "gram_sent", "{posted_rel}");
            let rel_msg_id = posted_rel["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();

            // Unshared `rt_2` (which took "alpha") MUST NOT see or download the relayed post!
            let list_rel_unshared: serde_json::Value =
                serde_json::from_str(&app.handle_gram_relay(
                    "list-rel-unshared".into(),
                    GramRelayParams {
                        peer_alias: PEER.into(),
                        call: GramRelayCall::List(GramListParams {
                            caller_pane_id: Some("ws1:p2".into()),
                            caller_occupant: Some(unshared_occ.clone()),
                            ..Default::default()
                        }),
                    },
                ))
                .unwrap();
            assert!(
                !list_rel_unshared["result"]["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["id"] == rel_msg_id),
                "unshared remote agent taking old name must NOT see relayed guest post: {list_rel_unshared}"
            );
            let chunk_rel_unshared: serde_json::Value =
                serde_json::from_str(&app.handle_gram_relay(
                    "chunk-rel-unshared".into(),
                    GramRelayParams {
                        peer_alias: PEER.into(),
                        call: GramRelayCall::GetFileChunk(GramGetFileChunkParams {
                            id: rel_msg_id.clone(),
                            offset: 0,
                            caller_pane_id: Some("ws1:p2".into()),
                            caller_occupant: Some(unshared_occ),
                        }),
                    },
                ))
                .unwrap();
            assert_eq!(
                chunk_rel_unshared["error"]["code"], "forbidden",
                "{chunk_rel_unshared}"
            );

            // Shared `rt_1` (now named "beta") CAN see and download the relayed post!
            let list_rel_shared: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
                "list-rel-shared".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::List(GramListParams {
                        caller_pane_id: Some("ws1:p1".into()),
                        caller_occupant: Some(shared_occ.clone()),
                        ..Default::default()
                    }),
                },
            ))
            .unwrap();
            assert!(
                list_rel_shared["result"]["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["id"] == rel_msg_id),
                "renamed shared remote agent must still see relayed guest post: {list_rel_shared}"
            );
            let chunk_rel_shared: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
                "chunk-rel-shared".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::GetFileChunk(GramGetFileChunkParams {
                        id: rel_msg_id,
                        offset: 0,
                        caller_pane_id: Some("ws1:p1".into()),
                        caller_occupant: Some(shared_occ),
                    }),
                },
            ))
            .unwrap();
            assert_eq!(
                chunk_rel_shared["result"]["type"], "gram_file_chunk",
                "{chunk_rel_shared}"
            );
        });
    }

    /// [2] P1 (coordinator side): An idempotent `gram.relay` send retry MUST
    /// verify `relayed_sender` against the stored message so a replacement
    /// conversation taking the same agent name cannot hijack authorship.
    #[cfg(unix)]
    #[test]
    fn relay_send_replay_rejects_replacement_occupant_with_same_name() {
        with_gram_dirs("relay-replay-provenance", |app| {
            const PEER: &str = "replay-prov-peer";
            let mut relay_cfg = crate::config::Config::default().gram_relay;
            relay_cfg.peers = Some(vec![PEER.to_string()]);
            crate::api::gram_relay::apply_config(&relay_cfg);

            let orig_occ = OccupantIdentity {
                terminal_id: "t-orig".into(),
                agent: Some("claude".into()),
                session: Some(crate::api::schema::AgentSessionInfo {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    kind: crate::agent_resume::AgentSessionRefKind::Id,
                    value: "sess-original".into(),
                }),
                agent_incarnation: Some("inc-original".into()),
            };
            let replacement_occ = OccupantIdentity {
                terminal_id: "t-orig".into(),
                agent: Some("claude".into()),
                session: Some(crate::api::schema::AgentSessionInfo {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    kind: crate::agent_resume::AgentSessionRefKind::Id,
                    value: "sess-replacement".into(),
                }),
                agent_incarnation: Some("inc-replacement".into()),
            };
            let agent: crate::api::schema::AgentInfo = serde_json::from_value(serde_json::json!({
                "terminal_id": format!("{PEER}/t-orig"),
                "workspace_id": format!("{PEER}/ws1"),
                "tab_id": format!("{PEER}/ws1:tab1"),
                "pane_id": format!("{PEER}/ws1:p1"),
                "name": format!("{PEER}/alpha"),
                "agent": "claude",
                "agent_status": "idle",
                "focused": false,
                "revision": 1,
                "machine_id": PEER,
                "machine_label": "Peer",
                "reachability": "reachable",
            }))
            .unwrap();
            app.federation.lock().unwrap().set_peer(
                PEER,
                crate::api::federation_store::PeerCacheEntry::reachable(
                    vec![agent],
                    std::time::Instant::now(),
                ),
            );

            // 1. Original conversation sends `delivery-1`: coordinator commits
            //    with `replayed: false`.
            let first: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
                "delivery-1".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::Send(GramSendParams {
                        text: "private unshared note".into(),
                        from: None,
                        caller_pane_id: Some("ws1:p1".into()),
                        file: None,
                        caller_occupant: Some(orig_occ.clone()),
                    }),
                },
            ))
            .unwrap();
            assert_eq!(first["result"]["type"], "gram_sent", "{first}");
            assert_eq!(first["result"]["replayed"], false, "{first}");

            // 2. Exact same occupant retries `delivery-1`: allowed with `replayed: true`.
            let same_retry: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
                "delivery-1".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::Send(GramSendParams {
                        text: "private unshared note".into(),
                        from: None,
                        caller_pane_id: Some("ws1:p1".into()),
                        file: None,
                        caller_occupant: Some(orig_occ),
                    }),
                },
            ))
            .unwrap();
            assert_eq!(same_retry["result"]["type"], "gram_sent", "{same_retry}");
            assert_eq!(same_retry["result"]["replayed"], true, "{same_retry}");

            // 3. Replacement conversation with the same agent name retries
            //    `delivery-1`: MUST be rejected with `idempotency_conflict`!
            let hijacked: serde_json::Value = serde_json::from_str(&app.handle_gram_relay(
                "delivery-1".into(),
                GramRelayParams {
                    peer_alias: PEER.into(),
                    call: GramRelayCall::Send(GramSendParams {
                        text: "private unshared note".into(),
                        from: None,
                        caller_pane_id: Some("ws1:p1".into()),
                        file: None,
                        caller_occupant: Some(replacement_occ),
                    }),
                },
            ))
            .unwrap();
            assert_eq!(
                hijacked["error"]["code"], "idempotency_conflict",
                "replacement occupant must NOT replay another conversation's delivery: {hijacked}"
            );
            crate::api::gram_relay::apply_config(&crate::config::Config::default().gram_relay);
        });
    }

    /// [4] P1: Starting a new conversation in the same terminal under the same
    /// name and harness MUST still read and download existing single-agent
    /// guest mail, while an in-flight agent-kind swap at commit time is still
    /// rejected by `target_occupant`.
    #[cfg(unix)]
    #[test]
    fn new_conversation_in_same_terminal_keeps_single_agent_guest_mail_and_attachment() {
        with_gram_dirs("single-agent-new-conv-mail", |app| {
            let (pane1, _pane2) = setup_two_named_agent_panes(app, "alpha", "other");
            let t1 = app.state.workspaces[0]
                .terminal_id(app.state.workspaces[0].tabs[0].root_pane)
                .unwrap()
                .clone();
            let now = std::time::Instant::now();
            app.state
                .terminals
                .get_mut(&t1)
                .unwrap()
                .set_detected_agent_process_at(crate::detect::Agent::Claude, now);

            let conv1_occ = {
                let term = app.state.terminals.get(&t1).unwrap();
                OccupantIdentity {
                    terminal_id: t1.to_string(),
                    agent: term.effective_agent_label().map(str::to_string),
                    session: crate::app::creation::terminal_agent_session_info(term),
                    agent_incarnation: term.agent_incarnation_token(),
                }
            };

            let up: serde_json::Value = serde_json::from_str(&app.handle_gram_upload_chunk(
                "up-single-conv".into(),
                GramUploadChunkParams {
                    upload_id: "single-conv-att-1".into(),
                    offset: 0,
                    data_base64:
                        base64::engine::general_purpose::STANDARD.encode(b"guest-attachment-bytes"),
                },
            ))
            .unwrap();
            assert_eq!(up["result"]["type"], "ok", "{up}");

            // Local single-agent guest post (`bind_recipient_occupant: false`,
            // `target_occupant: Some(conv1_occ)`).
            let posted: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "single-post-1".into(),
                GramPostParams {
                    text: "for alpha".into(),
                    to: Some("alpha".into()),
                    file: Some(crate::api::schema::GramFileUpload {
                        upload_id: "single-conv-att-1".into(),
                        name: "note.txt".into(),
                        mime: "text/plain".into(),
                        sha256: None,
                    }),
                    reply_to: None,
                    notify: Some(false),
                    from: Some("Alice (guest)".into()),
                    posted_by_guest_id: Some("guest-1".into()),
                    target_terminal_id: Some(t1.to_string()),
                    target_occupant: Some(conv1_occ.clone()),
                    bind_recipient_occupant: false,
                    local_only: false,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            assert_eq!(posted["result"]["type"], "gram_sent", "{posted}");
            let msg_id = posted["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();

            // Owner starts a NEW conversation (#2) in the SAME terminal under
            // the same name & harness (new incarnation epoch).
            app.state
                .terminals
                .get_mut(&t1)
                .unwrap()
                .set_detected_agent_process_at(
                    crate::detect::Agent::Claude,
                    now + std::time::Duration::from_secs(5),
                );
            let conv2_occ = {
                let term = app.state.terminals.get(&t1).unwrap();
                OccupantIdentity {
                    terminal_id: t1.to_string(),
                    agent: term.effective_agent_label().map(str::to_string),
                    session: crate::app::creation::terminal_agent_session_info(term),
                    agent_incarnation: term.agent_incarnation_token(),
                }
            };
            assert_ne!(
                conv1_occ.agent_incarnation, conv2_occ.agent_incarnation,
                "new conversation should have a fresh incarnation token"
            );

            // New conversation MUST still see the post in its mailbox and
            // download its attachment!
            let listed: serde_json::Value = serde_json::from_str(&app.handle_gram_list(
                "list-conv2".into(),
                GramListParams {
                    caller_pane_id: Some(pane1.clone()),
                    ..Default::default()
                },
            ))
            .unwrap();
            assert!(
                listed["result"]["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["id"] == msg_id),
                "new conversation in same terminal must still see single-agent guest mail: {listed}"
            );
            let chunk: serde_json::Value = serde_json::from_str(&app.handle_gram_get_file_chunk(
                "chunk-conv2".into(),
                GramGetFileChunkParams {
                    id: msg_id,
                    offset: 0,
                    caller_pane_id: Some(pane1),
                    caller_occupant: None,
                },
            ))
            .unwrap();
            assert_eq!(
                chunk["result"]["type"], "gram_file_chunk",
                "new conversation in same terminal must still download single-agent guest attachment: {chunk}"
            );

            // Meanwhile, an in-flight post whose commit guard pins `conv1_occ`
            // MUST still be rejected when the terminal now hosts `conv2_occ`!
            let rejected: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "single-post-stale".into(),
                GramPostParams {
                    text: "stale".into(),
                    to: Some("alpha".into()),
                    file: None,
                    reply_to: None,
                    notify: Some(false),
                    from: Some("Alice (guest)".into()),
                    posted_by_guest_id: Some("guest-1".into()),
                    target_terminal_id: Some(t1.to_string()),
                    target_occupant: Some(conv1_occ),
                    bind_recipient_occupant: false,
                    local_only: false,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            assert_eq!(
                rejected["error"]["code"], "guest_paused",
                "commit-time occupant guard must still reject mismatched occupant: {rejected}"
            );
        });
    }

    /// [5] P1 (Round 6): Local single-agent guest posts (`bind_recipient_occupant: false`)
    /// must NOT persist `recipient_terminal_id` or mask `to` on disk, so when
    /// the original terminal disappears and the owner resumes the same harness
    /// session & agent name in a new terminal (or rolls back the daemon), the
    /// agent keeps full mailbox and attachment visibility.
    #[cfg(unix)]
    #[test]
    fn local_single_agent_guest_post_survives_terminal_replacement_and_stores_unmasked_to() {
        with_gram_dirs("single-agent-post-terminal-replace", |app| {
            let (_pane1, pane2) = setup_two_named_agent_panes(app, "alpha", "other");
            let t1 = app.state.workspaces[0]
                .terminal_id(app.state.workspaces[0].tabs[0].root_pane)
                .unwrap()
                .clone();
            let t2 = app
                .state
                .terminals
                .keys()
                .find(|id| *id != &t1)
                .cloned()
                .unwrap();
            let now = std::time::Instant::now();
            {
                let term1 = app.state.terminals.get_mut(&t1).unwrap();
                term1.set_detected_agent_process_at(crate::detect::Agent::Claude, now);
                term1.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    session_ref: crate::agent_resume::AgentSessionRef::id("sess-shared-1").unwrap(),
                });
            }
            let occ1 = {
                let term = app.state.terminals.get(&t1).unwrap();
                OccupantIdentity {
                    terminal_id: t1.to_string(),
                    agent: term.effective_agent_label().map(str::to_string),
                    session: crate::app::creation::terminal_agent_session_info(term),
                    agent_incarnation: term.agent_incarnation_token(),
                }
            };

            let up: serde_json::Value = serde_json::from_str(
                &app.handle_gram_upload_chunk(
                    "up-single-replace".into(),
                    GramUploadChunkParams {
                        upload_id: "single-replace-att".into(),
                        offset: 0,
                        data_base64: base64::engine::general_purpose::STANDARD
                            .encode(b"resumed-terminal-attachment"),
                    },
                ),
            )
            .unwrap();
            assert_eq!(up["result"]["type"], "ok", "{up}");

            let posted: serde_json::Value = serde_json::from_str(&app.handle_gram_post(
                "post-single-replace".into(),
                GramPostParams {
                    text: "single-agent hello".into(),
                    to: Some("alpha".into()),
                    file: Some(crate::api::schema::GramFileUpload {
                        upload_id: "single-replace-att".into(),
                        name: "doc.txt".into(),
                        mime: "text/plain".into(),
                        sha256: None,
                    }),
                    reply_to: None,
                    notify: Some(false),
                    from: Some("Alice (guest)".into()),
                    posted_by_guest_id: Some("guest-1".into()),
                    target_terminal_id: Some(t1.to_string()),
                    target_occupant: Some(occ1),
                    bind_recipient_occupant: false,
                    local_only: false,
                    caller_fenced: false,
                },
            ))
            .unwrap();
            assert_eq!(posted["result"]["type"], "gram_sent", "{posted}");
            let msg_id = posted["result"]["message"]["id"]
                .as_str()
                .unwrap()
                .to_string();

            // On disk in `gram.json`, `to` MUST remain unmasked ("alpha") with
            // no durable `recipient_terminal_id` or `bound_to` so rolled-back
            // daemons and resumed terminals both see it normally.
            let raw_disk: Vec<serde_json::Value> = serde_json::from_slice(
                &std::fs::read(crate::persist::gram::store_dir().join("gram.json")).unwrap(),
            )
            .unwrap();
            let raw_item = raw_disk.iter().find(|v| v["id"] == msg_id).unwrap();
            assert_eq!(
                raw_item["to"], "alpha",
                "raw disk item must not mask to: {raw_item}"
            );
            assert!(
                raw_item.get("recipient_terminal_id").is_none(),
                "single-agent post must not persist recipient_terminal_id: {raw_item}"
            );
            assert!(
                raw_item.get("bound_to").is_none(),
                "single-agent post must not persist bound_to: {raw_item}"
            );

            // Original terminal `t1` disappears; owner resumes the same harness
            // session and agent name "alpha" in a brand-new terminal `t2` (`pane2`).
            app.state.terminals.get_mut(&t1).unwrap().clear_agent_name();
            {
                let term2 = app.state.terminals.get_mut(&t2).unwrap();
                term2.set_agent_name("alpha".into());
                term2.set_detected_agent_process_at(crate::detect::Agent::Claude, now);
                term2.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    session_ref: crate::agent_resume::AgentSessionRef::id("sess-shared-1").unwrap(),
                });
            }

            // Resumed session in the new terminal `pane2` MUST see the Gram and
            // download its attachment!
            let listed: serde_json::Value = serde_json::from_str(&app.handle_gram_list(
                "list-resumed".into(),
                GramListParams {
                    caller_pane_id: Some(pane2.clone()),
                    ..Default::default()
                },
            ))
            .unwrap();
            assert!(
                listed["result"]["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["id"] == msg_id),
                "resumed session in new terminal must see single-agent guest post: {listed}"
            );
            let chunk: serde_json::Value = serde_json::from_str(&app.handle_gram_get_file_chunk(
                "chunk-resumed".into(),
                GramGetFileChunkParams {
                    id: msg_id,
                    offset: 0,
                    caller_pane_id: Some(pane2),
                    caller_occupant: None,
                },
            ))
            .unwrap();
            assert_eq!(
                chunk["result"]["type"], "gram_file_chunk",
                "resumed session in new terminal must download single-agent guest attachment: {chunk}"
            );
        });
    }
}
