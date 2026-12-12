//! Guest copies of Grams kept on a Gram-relay remote. There the owner's Gram
//! lives on the coordinator, so a shared agent's Grams and a guest's own posts
//! never reach this machine's store. After a relayed send or post succeeds,
//! the gate keeps a copy here (the record and its file bytes) for the guests
//! who may see it. The owner's and the agents' views never read this store,
//! and nothing here is forwarded again.
//!
//! Copies live in `gram-mirror.json` and `gram-mirror/` beside the guest
//! store, bounded by count and bytes (oldest dropped first), and are pruned
//! when no active sharing guest can see them any more. Each record names its
//! own file, written under a fresh name before the record points at it and
//! under the store lock, so a record never points at bytes another write is
//! replacing, and a file no record names is reaped by the next prune.
//!
//! Every such relayed Gram is also recorded without its bytes in
//! `gram-witnessed.json`, even while its guest does not share the Gram, so
//! turning sharing on (again) can bring the guest's history back from the
//! coordinator.

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::persist::gram::{GramDirection, GramItem, GramSender};

use super::store;

const MIRROR_FILE: &str = "gram-mirror.json";
const FILES_DIR: &str = "gram-mirror";
/// Records (no bytes) of the Grams relayed for legacy single-agent guests.
const WITNESS_FILE: &str = "gram-witnessed.json";
/// Dedicated authorization sidecar for Legacy mirror & witness logs, untouched
/// by rolled-back base binaries that strip new fields when rewriting
/// `gram-mirror.json` or `gram-witnessed.json`.
const LEGACY_MIRROR_AUTH_FILE: &str = "legacy-gram-mirror-auth.json";
/// Dedicated folder-guest mirror & witness files, kept completely separate from
/// the legacy files so rolling back to an earlier binary that does not read
/// `folder_guests.json` cannot prune folder-only relayed history.
const FOLDER_MIRROR_FILE: &str = "folder-gram-mirror.json";
const FOLDER_FILES_DIR: &str = "folder-gram-mirror";
const FOLDER_WITNESS_FILE: &str = "folder-gram-witnessed.json";
/// Durable first-attempt source-host timestamp per relayed `gram.send` request
/// id, so idempotent relay retries after a lost acknowledgement never mint a
/// later cutoff timestamp after a guest accepted the share.
const RELAY_SEND_CUTOFFS_FILE: &str = "relay-send-cutoffs.json";
/// Most relayed send cutoffs retained in [`RELAY_SEND_CUTOFFS_FILE`].
const MAX_RELAY_SEND_CUTOFFS: usize = 2048;
/// Most copies kept per partition.
const MAX_ITEMS: usize = 500;
/// Most file bytes kept across all copies per partition.
const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Which mirror/witness partition a record belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MirrorPartition {
    /// Legacy single-agent guest files (`gram-mirror.json`, `gram-mirror/`,
    /// `gram-witnessed.json`), readable by previous binaries.
    Legacy,
    /// Dynamic folder guest files (`folder-gram-mirror.json`,
    /// `folder-gram-mirror/`, `folder-gram-witnessed.json`), untouched by
    /// previous binaries on rollback.
    Folder,
}

impl MirrorPartition {
    pub(crate) fn for_grant(grant: &crate::api::schema::GuestGrantInfo) -> Self {
        if grant.is_folder() {
            Self::Folder
        } else {
            Self::Legacy
        }
    }

    fn mirror_file(self) -> &'static str {
        match self {
            Self::Legacy => MIRROR_FILE,
            Self::Folder => FOLDER_MIRROR_FILE,
        }
    }

    fn files_dir(self, dir: &Path) -> PathBuf {
        match self {
            Self::Legacy => dir.join(FILES_DIR),
            Self::Folder => dir.join(FOLDER_FILES_DIR),
        }
    }

    fn witness_file(self) -> &'static str {
        match self {
            Self::Legacy => WITNESS_FILE,
            Self::Folder => FOLDER_WITNESS_FILE,
        }
    }
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct LegacyMirrorAuthMeta {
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
    #[serde(default, skip_serializing_if = "is_false")]
    recipient_bound_on_coordinator: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_received_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    modern_owner_post: bool,
}

impl LegacyMirrorAuthMeta {
    fn from_item(item: &GramItem, modern_owner_post: bool) -> Option<Self> {
        let meta = Self {
            sender: item.sender.clone(),
            sender_default_session: item.sender_default_session,
            sender_agent_name: item.sender_agent_name.clone(),
            posted_by_guest_id: item.posted_by_guest_id.clone(),
            recipient_terminal_id: item.recipient_terminal_id.clone(),
            recipient_occupant: item.recipient_occupant.clone(),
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
        if item.local_received_unix_ms.is_none() {
            item.local_received_unix_ms = self.local_received_unix_ms;
        }
    }
}

fn is_trackable_modern_owner_post(item: &GramItem) -> bool {
    item.direction == GramDirection::OwnerToAgent
        && (item.posted_by_guest_id.is_some() || item.has_bound_recipient() || item.from != "owner")
}

/// Whether `path` is known not to exist. A lookup error (`ELOOP`, `EACCES`,
/// ...) is not absence, unlike [`Path::exists`]: callers fall through to the
/// read, which reports it, so a destructive cleanup defers instead of treating
/// an unreadable file as an empty one.
fn known_absent(path: &Path) -> bool {
    matches!(path.try_exists(), Ok(false))
}

fn load_legacy_mirror_auth_lenient_unlocked(dir: &Path) -> HashMap<String, LegacyMirrorAuthMeta> {
    store::load_side_unlocked(dir, LEGACY_MIRROR_AUTH_FILE).unwrap_or_else(|err| {
        tracing::warn!(err = %err, "legacy gram mirror auth sidecar unreadable; ignoring on read");
        HashMap::new()
    })
}

/// Strict read of `legacy-gram-mirror-auth.json` for destructive Legacy
/// copy/witness pruning: returns `Ok(empty)` only when the file is not found,
/// and `Err` when it cannot be looked up, read or decoded so unrelated cleanup
/// defers instead of pruning valid records whose inline authorship was
/// stripped.
fn load_legacy_mirror_auth_strict_unlocked(
    dir: &Path,
) -> io::Result<HashMap<String, LegacyMirrorAuthMeta>> {
    store::load_side_unlocked(dir, LEGACY_MIRROR_AUTH_FILE)
}

fn record_legacy_mirror_auth_unlocked(dir: &Path, item: &GramItem, modern_owner_post: bool) {
    let mut auth_map = match store::load_side_unlocked::<HashMap<String, LegacyMirrorAuthMeta>>(
        dir,
        LEGACY_MIRROR_AUTH_FILE,
    ) {
        Ok(map) => map,
        Err(err) => {
            tracing::warn!(err = %err, "legacy gram mirror auth sidecar unreadable; refusing to clobber");
            return;
        }
    };
    let was_tracked = auth_map
        .get(&item.id)
        .is_some_and(|meta| meta.modern_owner_post);
    if let Some(meta) = LegacyMirrorAuthMeta::from_item(item, was_tracked || modern_owner_post) {
        if auth_map.get(&item.id) != Some(&meta) {
            auth_map.insert(item.id.clone(), meta);
            if let Err(err) = store::save_side_unlocked(dir, LEGACY_MIRROR_AUTH_FILE, &auth_map) {
                tracing::warn!(err = %err, "failed to save legacy gram mirror auth sidecar");
            }
        }
    }
}

fn prune_legacy_mirror_auth_unlocked(dir: &Path) {
    let Ok(mut auth_map) = store::load_side_unlocked::<HashMap<String, LegacyMirrorAuthMeta>>(
        dir,
        LEGACY_MIRROR_AUTH_FILE,
    ) else {
        return;
    };
    let Ok(copies) = store::load_side_unlocked::<Vec<Copy>>(dir, MIRROR_FILE) else {
        return;
    };
    let Ok(witnesses) = store::load_side_unlocked::<Vec<Witness>>(dir, WITNESS_FILE) else {
        return;
    };
    let live_ids: HashSet<&str> = copies
        .iter()
        .map(|c| c.item.id.as_str())
        .chain(witnesses.iter().map(|w| w.item.id.as_str()))
        .collect();
    let before = auth_map.len();
    auth_map.retain(|id, _| live_ids.contains(id.as_str()));
    if auth_map.len() != before {
        let _ = store::save_side_unlocked(dir, LEGACY_MIRROR_AUTH_FILE, &auth_map);
    }
}

fn next_record_generation(existing_max: u64) -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST_GEN: AtomicU64 = AtomicU64::new(0);
    let wall_base = store::now_ms().saturating_mul(1024);
    let mut prev = LAST_GEN.load(Ordering::Relaxed);
    loop {
        let next = prev.max(existing_max).saturating_add(1).max(wall_base);
        match LAST_GEN.compare_exchange_weak(prev, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(actual) => prev = actual,
        }
    }
}

pub(crate) fn cmp_items(a: &GramItem, b: &GramItem) -> std::cmp::Ordering {
    a.created_unix_ms
        .cmp(&b.created_unix_ms)
        .then_with(|| a.id.cmp(&b.id))
}

/// One kept copy: the Gram, the name of its file in its partition's files dir,
/// and a monotonic write generation so concurrent replacements under the same
/// id are never pruned by an older reconciliation snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Copy {
    #[serde(flatten)]
    item: GramItem,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blob: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    generation: u64,
}

/// One witnessed relayed Gram record plus its monotonic write generation.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Witness {
    #[serde(flatten)]
    item: GramItem,
    #[serde(default, skip_serializing_if = "is_zero")]
    generation: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RelaySendCutoff {
    request_id: String,
    first_sent_ms: u64,
    /// `true` once an upgraded coordinator explicitly confirmed this delivery
    /// created a new message (`replayed == Some(false)`).
    #[serde(default, skip_serializing_if = "is_false")]
    confirmed: bool,
    /// `true` once an attempt without a prior confirmed cutoff received a
    /// replay (`replayed == Some(true)`) or an older-coordinator reply
    /// (`replayed == None`), ensuring subsequent retries stay untrusted.
    #[serde(default, skip_serializing_if = "is_false")]
    untrusted: bool,
    /// Original source-host sender recorded when the original send succeeded,
    /// so confirmed replays preserve original provenance instead of inferring
    /// it from a retrying occupant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sender: Option<GramSender>,
    /// Coordinator message ID confirmed for this delivery, so a confirmed entry
    /// is only reused on retries of that exact message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message_id: Option<String>,
}

/// Result of consulting `relay-send-cutoffs.json` before forwarding a relayed
/// `gram.send`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RelaySendCutoffLookup {
    /// Previously confirmed original send (`replayed == Some(false)`).
    ConfirmedHit {
        first_sent_ms: u64,
        sender: Option<GramSender>,
        message_id: Option<String>,
    },
    /// Previously recorded attempt whose outcome is not yet confirmed (e.g.
    /// transport timeout) and was never rejected as untrusted.
    UnconfirmedHit(u64),
    /// First attempt recorded for this `request_id` (`confirmed == false`).
    FreshAttempt(u64),
    /// Previously rejected replay or unconfirmable older-coordinator reply.
    Untrusted,
}

/// Durably record `now_ms` as an unconfirmed attempt timestamp for the exact
/// untrimmed `request_id` (matching `app/api/gram.rs`'s idempotency hash key),
/// or return the existing state for that `request_id`.
pub(crate) fn record_or_get_relay_send_cutoff(
    dir: &Path,
    request_id: &str,
    now_ms: u64,
) -> io::Result<RelaySendCutoffLookup> {
    store::update_side(
        dir,
        RELAY_SEND_CUTOFFS_FILE,
        |entries: &mut Vec<RelaySendCutoff>| {
            if let Some(existing) = entries.iter().find(|entry| entry.request_id == request_id) {
                let lookup = if existing.untrusted {
                    RelaySendCutoffLookup::Untrusted
                } else if existing.confirmed {
                    RelaySendCutoffLookup::ConfirmedHit {
                        first_sent_ms: existing.first_sent_ms,
                        sender: existing.sender.clone(),
                        message_id: existing.message_id.clone(),
                    }
                } else {
                    RelaySendCutoffLookup::UnconfirmedHit(existing.first_sent_ms)
                };
                return (lookup, false);
            }
            entries.push(RelaySendCutoff {
                request_id: request_id.to_string(),
                first_sent_ms: now_ms,
                confirmed: false,
                untrusted: false,
                sender: None,
                message_id: None,
            });
            while entries.len() > MAX_RELAY_SEND_CUTOFFS {
                entries.remove(0);
            }
            (RelaySendCutoffLookup::FreshAttempt(now_ms), true)
        },
    )
}

/// Mark `request_id` as a confirmed original send (`replayed == Some(false)`)
/// and record its original sender provenance so later retries can reuse both
/// safely.
pub(crate) fn confirm_relay_send_cutoff(
    dir: &Path,
    request_id: &str,
    message_id: &str,
    confirmed_ms: u64,
    sender: &GramSender,
) {
    let _ = store::update_side(
        dir,
        RELAY_SEND_CUTOFFS_FILE,
        |entries: &mut Vec<RelaySendCutoff>| {
            if let Some(existing) = entries
                .iter_mut()
                .find(|entry| entry.request_id == request_id)
            {
                let changed = !existing.confirmed
                    || existing.untrusted
                    || existing.first_sent_ms != confirmed_ms
                    || existing.sender.as_ref() != Some(sender)
                    || existing.message_id.as_deref() != Some(message_id);
                existing.first_sent_ms = confirmed_ms;
                existing.confirmed = true;
                existing.untrusted = false;
                existing.sender = Some(sender.clone());
                existing.message_id = Some(message_id.to_string());
                return ((), changed);
            }
            entries.push(RelaySendCutoff {
                request_id: request_id.to_string(),
                first_sent_ms: confirmed_ms,
                confirmed: true,
                untrusted: false,
                sender: Some(sender.clone()),
                message_id: Some(message_id.to_string()),
            });
            while entries.len() > MAX_RELAY_SEND_CUTOFFS {
                entries.remove(0);
            }
            ((), true)
        },
    );
}

/// Mark an unconfirmed `request_id` entry untrusted after a rejected replay
/// (`replayed == Some(true)`) or older-coordinator reply (`replayed == None`),
/// so subsequent retries never mistake the rejected retry's timestamp for a
/// trusted cache hit. Never downgrades an already-confirmed original send.
pub(crate) fn mark_relay_send_cutoff_untrusted(dir: &Path, request_id: &str) {
    if known_absent(&dir.join(RELAY_SEND_CUTOFFS_FILE)) {
        return;
    }
    let _ = store::update_side(
        dir,
        RELAY_SEND_CUTOFFS_FILE,
        |entries: &mut Vec<RelaySendCutoff>| {
            if let Some(existing) = entries
                .iter_mut()
                .find(|entry| entry.request_id == request_id)
            {
                if existing.confirmed || existing.untrusted {
                    return ((), false);
                }
                existing.untrusted = true;
                return ((), true);
            }
            ((), false)
        },
    );
}

/// Remove a failed attempt's cutoff entry when the coordinator returned a
/// deterministic error (not a transport timeout where delivery is unknown), so
/// failed attempts cannot evict real sends from the bounded cutoff cache.
/// Never removes an already-confirmed or untrusted entry.
pub(crate) fn forget_relay_send_cutoff(dir: &Path, request_id: &str) {
    if known_absent(&dir.join(RELAY_SEND_CUTOFFS_FILE)) {
        return;
    }
    let _ = store::update_side(
        dir,
        RELAY_SEND_CUTOFFS_FILE,
        |entries: &mut Vec<RelaySendCutoff>| {
            let before = entries.len();
            entries.retain(|entry| {
                entry.request_id != request_id || entry.confirmed || entry.untrusted
            });
            ((), entries.len() != before)
        },
    );
}

/// What an earlier attempt of a relayed Gram already recorded for its
/// message id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RelayedProvenance {
    /// Earliest effective guest cutoff
    /// (`local_received_unix_ms.unwrap_or(created_unix_ms)`) in any partition.
    pub cutoff_ms: u64,
    /// The preserved original sender, if any record carries one.
    pub sender: Option<GramSender>,
    /// Whether a Folder copy or witness exists. Folder records are written only
    /// for provenance confirmed for folder guests; a Legacy-only record may
    /// come from an unconfirmed (older-coordinator) reply and never makes the
    /// message folder-visible on its own.
    pub folder_confirmed: bool,
}

/// [`RelayedProvenance`] already recorded in any mirror or witness partition
/// for `message_id`, if any.
pub(crate) fn existing_relayed_provenance_for_message(
    dir: &Path,
    message_id: &str,
) -> Option<RelayedProvenance> {
    let mut earliest: Option<u64> = None;
    let mut sender: Option<GramSender> = None;
    let mut folder_confirmed = false;
    for partition in [MirrorPartition::Legacy, MirrorPartition::Folder] {
        let copies = load_copies_in(dir, partition)
            .into_iter()
            .flatten()
            .map(|copy| copy.item);
        let witnesses = load_witnesses_in(dir, partition)
            .into_iter()
            .flatten()
            .map(|witness| witness.item);
        for item in copies.chain(witnesses) {
            if item.id != message_id {
                continue;
            }
            let ts = item.guest_cutoff_unix_ms();
            earliest = Some(earliest.map_or(ts, |prev| prev.min(ts)));
            if sender.is_none() {
                sender = item.sender;
            }
            folder_confirmed |= partition == MirrorPartition::Folder;
        }
    }
    earliest.map(|cutoff_ms| RelayedProvenance {
        cutoff_ms,
        sender,
        folder_confirmed,
    })
}

/// Earliest effective guest cutoff (`local_received_unix_ms.unwrap_or(created_unix_ms)`)
/// already recorded in any mirror or witness partition for `message_id`, if any.
/// Always includes pre-upgrade copies and witnesses lacking `local_received_unix_ms`
/// so a relay retry never overwrites an existing effective cutoff with a later clock.
#[cfg(test)]
pub(crate) fn earliest_local_cutoff_for_message(dir: &Path, message_id: &str) -> Option<u64> {
    existing_relayed_provenance_for_message(dir, message_id).map(|existing| existing.cutoff_ms)
}

/// Keep a copy of `item` in the legacy partition (single-agent guests / tests).
#[cfg(test)]
pub(crate) fn add(dir: &Path, item: GramItem, bytes: Option<&[u8]>) -> io::Result<()> {
    add_in(dir, MirrorPartition::Legacy, item, bytes)
}

/// A name no other write uses: the message's digest plus a unique suffix.
fn new_blob_name(message_id: &str) -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let digest: String = Sha256::digest(message_id.as_bytes())
        .iter()
        .take(16)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!(
        "{digest}-{:x}-{:x}-{:x}",
        std::process::id(),
        store::now_ms(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn load_copies_in(dir: &Path, partition: MirrorPartition) -> io::Result<Vec<Copy>> {
    let file = partition.mirror_file();
    if known_absent(&dir.join(file)) {
        return Ok(Vec::new());
    }
    store::with_lock(dir, || {
        let mut copies: Vec<Copy> = store::load_side_unlocked(dir, file)?;
        if partition == MirrorPartition::Legacy && !copies.is_empty() {
            let auth_map = load_legacy_mirror_auth_lenient_unlocked(dir);
            if !auth_map.is_empty() {
                for copy in &mut copies {
                    if let Some(meta) = auth_map.get(&copy.item.id) {
                        meta.hydrate_missing(&mut copy.item);
                    }
                }
            }
        }
        Ok(copies)
    })
}

fn load_witnesses_in(dir: &Path, partition: MirrorPartition) -> io::Result<Vec<Witness>> {
    let file = partition.witness_file();
    if known_absent(&dir.join(file)) {
        return Ok(Vec::new());
    }
    store::with_lock(dir, || {
        let mut witnesses: Vec<Witness> = store::load_side_unlocked(dir, file)?;
        if partition == MirrorPartition::Legacy && !witnesses.is_empty() {
            let auth_map = load_legacy_mirror_auth_lenient_unlocked(dir);
            if !auth_map.is_empty() {
                for witness in &mut witnesses {
                    if let Some(meta) = auth_map.get(&witness.item.id) {
                        meta.hydrate_missing(&mut witness.item);
                    }
                }
            }
        }
        Ok(witnesses)
    })
}

#[cfg(test)]
fn load_copies(dir: &Path) -> io::Result<Vec<Copy>> {
    load_copies_in(dir, MirrorPartition::Legacy)
}

/// Runs between a copy's bytes being written and its record being saved,
/// for an add in the given directory.
#[cfg(test)]
pub(crate) type AddHook = (PathBuf, Box<dyn FnOnce() + Send>);
#[cfg(test)]
pub(crate) static DURING_ADD: std::sync::Mutex<Option<AddHook>> = std::sync::Mutex::new(None);

/// Every copy in a single partition, sorted deterministically by
/// `(created_unix_ms, id)` oldest first.
pub(crate) fn load_in(dir: &Path, partition: MirrorPartition) -> io::Result<Vec<GramItem>> {
    let mut items: Vec<GramItem> = load_copies_in(dir, partition)?
        .into_iter()
        .map(|copy| copy.item)
        .collect();
    items.sort_by(cmp_items);
    Ok(items)
}

/// Every copy across both legacy and folder partitions, deduplicated by id and
/// sorted deterministically oldest first.
#[cfg(test)]
pub(crate) fn load(dir: &Path) -> io::Result<Vec<GramItem>> {
    let mut by_id: std::collections::BTreeMap<String, GramItem> = std::collections::BTreeMap::new();
    for partition in [MirrorPartition::Legacy, MirrorPartition::Folder] {
        for copy in load_copies_in(dir, partition)? {
            by_id.entry(copy.item.id.clone()).or_insert(copy.item);
        }
    }
    let mut items: Vec<GramItem> = by_id.into_values().collect();
    items.sort_by(cmp_items);
    Ok(items)
}

fn copy_blob_intact(dir: &Path, partition: MirrorPartition, copy: &Copy) -> bool {
    match (&copy.item.file, &copy.blob) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(file), Some(blob)) => {
            std::fs::read(partition.files_dir(dir).join(blob)).is_ok_and(|bytes| {
                bytes.len() as u64 == file.size
                    && sha256_hex(&bytes).eq_ignore_ascii_case(&file.sha256)
            })
        }
    }
}

/// Every copy in a single partition, sorted deterministically oldest first,
/// paired with whether its file is intact and its monotonic write generation.
pub(crate) fn load_verified_with_gen_in(
    dir: &Path,
    partition: MirrorPartition,
) -> io::Result<Vec<(GramItem, bool, u64)>> {
    let mut items: Vec<(GramItem, bool, u64)> = load_copies_in(dir, partition)?
        .into_iter()
        .map(|copy| {
            let intact = copy_blob_intact(dir, partition, &copy);
            (copy.item, intact, copy.generation)
        })
        .collect();
    items.sort_by(|(a, _, _), (b, _, _)| cmp_items(a, b));
    Ok(items)
}

/// Every copy across both partitions, sorted deterministically oldest first,
/// each with whether its file is intact in at least one partition.
#[cfg(test)]
pub(crate) fn load_verified(dir: &Path) -> io::Result<Vec<(GramItem, bool)>> {
    let mut by_id: std::collections::BTreeMap<String, (GramItem, bool)> =
        std::collections::BTreeMap::new();
    for partition in [MirrorPartition::Legacy, MirrorPartition::Folder] {
        for copy in load_copies_in(dir, partition)? {
            let intact = copy_blob_intact(dir, partition, &copy);
            by_id
                .entry(copy.item.id.clone())
                .and_modify(|existing| {
                    if !existing.1 && intact {
                        *existing = (copy.item.clone(), true);
                    }
                })
                .or_insert((copy.item, intact));
        }
    }
    let mut items: Vec<(GramItem, bool)> = by_id.into_values().collect();
    items.sort_by(|(a, _), (b, _)| cmp_items(a, b));
    Ok(items)
}

/// Keep a copy of `item` in `partition` with its file `bytes`, which must match
/// the recorded size and SHA-256. Replaces an earlier copy with the same id in
/// that partition.
///
/// Under the store lock, the bytes are written under a fresh name and then
/// the record naming them is saved. A failed call removes only the file it
/// wrote and leaves an earlier copy of the same id, record and file, as it
/// was; the earlier file goes only once the new record is saved.
pub(crate) fn add_in(
    dir: &Path,
    partition: MirrorPartition,
    item: GramItem,
    bytes: Option<&[u8]>,
) -> io::Result<()> {
    add_with_guard_in(dir, partition, item, bytes, None, None).map(|_| ())
}

/// Conditionally backfill `item` into `partition` ONLY if:
/// 1. `guest_id` is STILL active (`!revoked`) and STILL has `share_gram == true`
///    under the same store lock (preventing a stale backfill from recreating a
///    copy after sharing was turned off while the attachment download ran), AND
/// 2. both the current copy generation and witness generation for `item.id` in
///    `partition` still match the pre-query `(expected_copy_gen, expected_witness_gen)`.
///
/// Returns `Ok(true)` if written, or `Ok(false)` if invalidated.
pub(crate) fn add_backfill_if_live_sharing_in(
    dir: &Path,
    partition: MirrorPartition,
    guest_id: &str,
    item: GramItem,
    bytes: Option<&[u8]>,
    expected_copy_gen: Option<u64>,
    expected_witness_gen: Option<u64>,
) -> io::Result<bool> {
    add_with_guard_in(
        dir,
        partition,
        item,
        bytes,
        Some((expected_copy_gen, expected_witness_gen)),
        Some(guest_id),
    )
}

fn add_with_guard_in(
    dir: &Path,
    partition: MirrorPartition,
    item: GramItem,
    bytes: Option<&[u8]>,
    expected_gens: Option<(Option<u64>, Option<u64>)>,
    require_sharing_guest_id: Option<&str>,
) -> io::Result<bool> {
    match (&item.file, bytes) {
        (None, None) => {}
        (Some(file), Some(bytes)) => {
            if bytes.len() as u64 != file.size
                || !sha256_hex(bytes).eq_ignore_ascii_case(&file.sha256)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "mirrored file does not match its record",
                ));
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a file record needs its bytes",
            ))
        }
    }
    let blob = bytes.map(|_| new_blob_name(&item.id));
    let written = blob.clone();
    let blobs_dir = partition.files_dir(dir);
    let updated: io::Result<Option<Vec<Copy>>> = store::with_lock(dir, || {
        if let Some(guest_id) = require_sharing_guest_id {
            let is_folder = partition == MirrorPartition::Folder;
            if !store::is_guest_sharing_gram_unlocked(dir, is_folder, guest_id)? {
                return Ok(None);
            }
        }
        let mut copies: Vec<Copy> = store::load_side_unlocked(dir, partition.mirror_file())?;
        if let Some((expected_copy_gen, expected_witness_gen)) = expected_gens {
            let current_copy_gen = copies
                .iter()
                .find(|c| c.item.id == item.id)
                .map(|c| c.generation);
            if current_copy_gen != expected_copy_gen {
                return Ok(None);
            }
            let witnesses: Vec<Witness> = store::load_side_unlocked(dir, partition.witness_file())?;
            let current_witness_gen = witnesses
                .iter()
                .find(|w| w.item.id == item.id)
                .map(|w| w.generation);
            if current_witness_gen != expected_witness_gen {
                return Ok(None);
            }
        }
        if let (Some(blob), Some(bytes)) = (&blob, bytes) {
            store::ensure_dir(&blobs_dir)?;
            store::write_private(&blobs_dir.join(blob), bytes)?;
        }
        #[cfg(test)]
        {
            let mut hook = DURING_ADD
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if hook.as_ref().is_some_and(|(at, _)| at == dir) {
                let (_, run) = hook.take().unwrap();
                drop(hook);
                run();
            }
        }
        let existing_max = copies.iter().map(|c| c.generation).max().unwrap_or(0);
        let mut dropped: Vec<Copy> = Vec::new();
        copies.retain(|existing| {
            let replaced = existing.item.id == item.id;
            if replaced {
                dropped.push(existing.clone());
            }
            !replaced
        });
        let generation = next_record_generation(existing_max);
        let item_for_auth = (partition == MirrorPartition::Legacy).then(|| item.clone());
        copies.push(Copy {
            item,
            blob,
            generation,
        });
        copies.sort_by(|a, b| cmp_items(&a.item, &b.item));
        let file_bytes = |copies: &[Copy]| -> u64 {
            copies
                .iter()
                .filter_map(|copy| copy.item.file.as_ref())
                .map(|file| file.size)
                .sum()
        };
        while copies.len() > MAX_ITEMS || file_bytes(&copies) > MAX_FILE_BYTES {
            dropped.push(copies.remove(0));
        }
        store::save_side_unlocked(dir, partition.mirror_file(), &copies)?;
        if let Some(auth_item) = item_for_auth {
            let modern = is_trackable_modern_owner_post(&auth_item);
            record_legacy_mirror_auth_unlocked(dir, &auth_item, modern);
            if !dropped.is_empty() {
                prune_legacy_mirror_auth_unlocked(dir);
            }
        }
        Ok(Some(dropped))
    });
    match updated {
        Ok(Some(dropped)) => {
            for copy in dropped {
                remove_blob_in(dir, partition, &copy);
            }
            Ok(true)
        }
        Ok(None) => Ok(false),
        Err(err) => {
            // Only the file this call wrote goes; no record names it.
            if let Some(written) = written {
                let _ = std::fs::remove_file(blobs_dir.join(written));
            }
            Err(err)
        }
    }
}

/// Record that this machine relayed `item` into `partition`'s witness log.
pub(crate) fn witness_in(dir: &Path, partition: MirrorPartition, item: GramItem) -> io::Result<()> {
    let item = GramItem {
        read_by_owner: false,
        ..item
    };
    store::with_lock(dir, || {
        let mut items: Vec<Witness> = store::load_side_unlocked(dir, partition.witness_file())?;
        let existing_max = items.iter().map(|w| w.generation).max().unwrap_or(0);
        items.retain(|existing| existing.item.id != item.id);
        let generation = next_record_generation(existing_max);
        let item_for_auth = (partition == MirrorPartition::Legacy).then(|| item.clone());
        items.push(Witness { item, generation });
        items.sort_by(|a, b| cmp_items(&a.item, &b.item));
        let mut evicted = false;
        while items.len() > MAX_ITEMS {
            items.remove(0);
            evicted = true;
        }
        store::save_side_unlocked(dir, partition.witness_file(), &items)?;
        if let Some(auth_item) = item_for_auth {
            let modern = is_trackable_modern_owner_post(&auth_item);
            record_legacy_mirror_auth_unlocked(dir, &auth_item, modern);
            if evicted {
                prune_legacy_mirror_auth_unlocked(dir);
            }
        }
        Ok(())
    })
}

/// Witnessed records in a single partition with their monotonic write
/// generations, sorted deterministically oldest first.
pub(crate) fn witnessed_with_gen_in(
    dir: &Path,
    partition: MirrorPartition,
) -> io::Result<Vec<(GramItem, u64)>> {
    let mut items: Vec<(GramItem, u64)> = load_witnesses_in(dir, partition)?
        .into_iter()
        .map(|w| (w.item, w.generation))
        .collect();
    items.sort_by(|(a, _), (b, _)| cmp_items(a, b));
    Ok(items)
}

/// Grams this machine relayed to the coordinator across both legacy and folder
/// witness logs, deduplicated by id and sorted deterministically.
#[cfg(test)]
pub(crate) fn witnessed(dir: &Path) -> io::Result<Vec<GramItem>> {
    let mut by_id: std::collections::BTreeMap<String, GramItem> = std::collections::BTreeMap::new();
    for partition in [MirrorPartition::Legacy, MirrorPartition::Folder] {
        for witness in load_witnesses_in(dir, partition)? {
            by_id.entry(witness.item.id.clone()).or_insert(witness.item);
        }
    }
    let mut items: Vec<GramItem> = by_id.into_values().collect();
    items.sort_by(cmp_items);
    Ok(items)
}

/// Combine two independent partition results without short-circuiting so a
/// failure in one partition never prevents cleanup in the other.
fn combine_io_results(first: io::Result<()>, second: io::Result<()>) -> io::Result<()> {
    match (first, second) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(err), Ok(())) | (Ok(()), Err(err)) => Err(err),
        (Err(a), Err(b)) => Err(io::Error::other(format!("{a}; {b}"))),
    }
}

/// Forget every witnessed Gram `keep` rejects across both partitions
/// independently (never short-circuiting Folder cleanup if Legacy fails).
pub(crate) fn forget_witnessed(dir: &Path, keep: impl Fn(&GramItem) -> bool) -> io::Result<()> {
    let legacy = forget_witnessed_in(dir, MirrorPartition::Legacy, &keep);
    let folder = forget_witnessed_in(dir, MirrorPartition::Folder, &keep);
    combine_io_results(legacy, folder)
}

/// Forget every witnessed Gram `keep` rejects in a single partition.
pub(crate) fn forget_witnessed_in(
    dir: &Path,
    partition: MirrorPartition,
    keep: impl Fn(&GramItem) -> bool,
) -> io::Result<()> {
    forget_witnessed_with_gen_in(dir, partition, |item, _| keep(item))
}

/// Forget every witnessed Gram `keep` rejects in a single partition, passing
/// each record's monotonic write generation.
pub(crate) fn forget_witnessed_with_gen_in(
    dir: &Path,
    partition: MirrorPartition,
    keep: impl Fn(&GramItem, u64) -> bool,
) -> io::Result<()> {
    let file = partition.witness_file();
    if known_absent(&dir.join(file)) {
        return Ok(());
    }
    store::with_lock(dir, || {
        let mut items: Vec<Witness> = store::load_side_unlocked(dir, file)?;
        if partition == MirrorPartition::Legacy && !items.is_empty() {
            let auth_map = load_legacy_mirror_auth_strict_unlocked(dir)?;
            if !auth_map.is_empty() {
                for witness in &mut items {
                    if let Some(meta) = auth_map.get(&witness.item.id) {
                        meta.hydrate_missing(&mut witness.item);
                    }
                }
            }
        }
        let before = items.len();
        items.retain(|witness| keep(&witness.item, witness.generation));
        if items.len() != before {
            store::save_side_unlocked(dir, file, &items)?;
            if partition == MirrorPartition::Legacy {
                prune_legacy_mirror_auth_unlocked(dir);
            }
        }
        Ok(())
    })
}

fn is_untracked_legacy_mirror_candidate(
    item: &GramItem,
    auth_map: &HashMap<String, LegacyMirrorAuthMeta>,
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
    !auth_map
        .get(&item.id)
        .is_some_and(|meta| meta.modern_owner_post || meta.posted_by_guest_id.is_some())
}

/// Idempotent migration helper: backfill `posted_by_guest_id` on pre-upgrade or
/// post-rollback legacy single-agent `owner_to_agent` items in
/// `MirrorPartition::Legacy` (`gram-mirror.json` and `gram-witnessed.json`)
/// under the store lock, persisting authorship in `legacy-gram-mirror-auth.json`
/// and skipping any item already tracked as modern-authored or previously
/// evaluated. Never touches the Folder partition.
pub(crate) fn migrate_legacy_guest_posts(
    dir: &Path,
    resolve_guest_id: impl Fn(&GramItem) -> Option<String>,
) -> io::Result<usize> {
    let mirror_file = MirrorPartition::Legacy.mirror_file();
    let witness_file = MirrorPartition::Legacy.witness_file();
    if known_absent(&dir.join(mirror_file)) && known_absent(&dir.join(witness_file)) {
        return Ok(0);
    }
    store::with_lock(dir, || {
        let mut auth_map: HashMap<String, LegacyMirrorAuthMeta> =
            store::load_side_unlocked(dir, LEGACY_MIRROR_AUTH_FILE)?;
        let mut auth_changed = false;
        let mut migrated = 0usize;

        {
            let mut copies: Vec<Copy> = store::load_side_unlocked(dir, mirror_file)?;
            let mut copies_changed = false;
            for copy in &mut copies {
                if let Some(meta) = auth_map.get(&copy.item.id) {
                    meta.hydrate_missing(&mut copy.item);
                }
                if is_untracked_legacy_mirror_candidate(&copy.item, &auth_map) {
                    if let Some(guest_id) = resolve_guest_id(&copy.item) {
                        copy.item.posted_by_guest_id = Some(guest_id);
                        copies_changed = true;
                        migrated += 1;
                    }
                    if let Some(meta) = LegacyMirrorAuthMeta::from_item(&copy.item, true) {
                        if auth_map.get(&copy.item.id) != Some(&meta) {
                            auth_map.insert(copy.item.id.clone(), meta);
                            auth_changed = true;
                        }
                    }
                }
            }
            if copies_changed {
                store::save_side_unlocked(dir, mirror_file, &copies)?;
            }
        }

        {
            let mut witnesses: Vec<Witness> = store::load_side_unlocked(dir, witness_file)?;
            let mut witnesses_changed = false;
            for witness in &mut witnesses {
                if let Some(meta) = auth_map.get(&witness.item.id) {
                    meta.hydrate_missing(&mut witness.item);
                }
                if is_untracked_legacy_mirror_candidate(&witness.item, &auth_map) {
                    if let Some(guest_id) = resolve_guest_id(&witness.item) {
                        witness.item.posted_by_guest_id = Some(guest_id);
                        witnesses_changed = true;
                        migrated += 1;
                    }
                    if let Some(meta) = LegacyMirrorAuthMeta::from_item(&witness.item, true) {
                        if auth_map.get(&witness.item.id) != Some(&meta) {
                            auth_map.insert(witness.item.id.clone(), meta);
                            auth_changed = true;
                        }
                    }
                }
            }
            if witnesses_changed {
                store::save_side_unlocked(dir, witness_file, &witnesses)?;
            }
        }

        if auth_changed {
            store::save_side_unlocked(dir, LEGACY_MIRROR_AUTH_FILE, &auth_map)?;
        }
        Ok(migrated)
    })
}

/// The copy with this id in a single partition.
pub(crate) fn get_in(dir: &Path, partition: MirrorPartition, message_id: &str) -> Option<GramItem> {
    load_in(dir, partition)
        .ok()?
        .into_iter()
        .find(|item| item.id == message_id)
}

/// `len` bytes of a copy's file from `offset` (fewer at its end) in `partition`.
pub(crate) fn read_file_in(
    dir: &Path,
    partition: MirrorPartition,
    message_id: &str,
    offset: u64,
    len: u64,
) -> io::Result<Vec<u8>> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let blob = load_copies_in(dir, partition)?
        .into_iter()
        .find(|copy| copy.item.id == message_id)
        .and_then(|copy| copy.blob)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no kept file"))?;
    let path = partition.files_dir(dir).join(blob);
    let mut file = std::fs::File::open(path)?;
    let length = file.metadata()?.len();
    if offset > length {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file offset exceeds size",
        ));
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = vec![0; len.min(length - offset) as usize];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// `len` bytes of a copy's file from `offset` (fewer at its end), searching
/// both legacy and folder mirror partitions.
#[cfg(test)]
pub(crate) fn read_file(
    dir: &Path,
    message_id: &str,
    offset: u64,
    len: u64,
) -> io::Result<Vec<u8>> {
    match read_file_in(dir, MirrorPartition::Legacy, message_id, offset, len) {
        Ok(bytes) => Ok(bytes),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            read_file_in(dir, MirrorPartition::Folder, message_id, offset, len)
        }
        Err(err) => Err(err),
    }
}

/// Drop the copy of `message_id`, if kept in either partition.
pub(crate) fn remove(dir: &Path, message_id: &str) -> io::Result<()> {
    prune(dir, |item| item.id != message_id)
}

/// Drop every copy `keep` rejects across both partitions independently (never
/// short-circuiting Folder cleanup if Legacy fails).
pub(crate) fn prune(dir: &Path, keep: impl Fn(&GramItem) -> bool) -> io::Result<()> {
    let legacy = prune_in(dir, MirrorPartition::Legacy, &keep);
    let folder = prune_in(dir, MirrorPartition::Folder, &keep);
    combine_io_results(legacy, folder)
}

/// Drop every copy `keep` rejects in `partition`, with its file, and reap files
/// no record in that partition names.
pub(crate) fn prune_in(
    dir: &Path,
    partition: MirrorPartition,
    keep: impl Fn(&GramItem) -> bool,
) -> io::Result<()> {
    prune_with_gen_in(dir, partition, |item, _| keep(item))
}

/// Drop every copy `keep` rejects in `partition` (passing each record's
/// monotonic write generation), with its file, and reap files no record in
/// that partition names.
pub(crate) fn prune_with_gen_in(
    dir: &Path,
    partition: MirrorPartition,
    keep: impl Fn(&GramItem, u64) -> bool,
) -> io::Result<()> {
    let mirror_file = partition.mirror_file();
    let blobs_dir = partition.files_dir(dir);
    if known_absent(&dir.join(mirror_file)) && known_absent(&blobs_dir) {
        return Ok(());
    }
    let dropped = store::with_lock(dir, || {
        let mut copies: Vec<Copy> = store::load_side_unlocked(dir, mirror_file)?;
        if partition == MirrorPartition::Legacy && !copies.is_empty() {
            let auth_map = load_legacy_mirror_auth_strict_unlocked(dir)?;
            if !auth_map.is_empty() {
                for copy in &mut copies {
                    if let Some(meta) = auth_map.get(&copy.item.id) {
                        meta.hydrate_missing(&mut copy.item);
                    }
                }
            }
        }
        // Under the lock no write is between its file and its record, so a
        // file no record names now is left over.
        let named: std::collections::HashSet<&str> = copies
            .iter()
            .filter_map(|copy| copy.blob.as_deref())
            .collect();
        if let Ok(entries) = std::fs::read_dir(&blobs_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if !named.contains(name.to_string_lossy().as_ref()) {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        let (kept, dropped): (Vec<_>, Vec<_>) = copies
            .drain(..)
            .partition(|copy| keep(&copy.item, copy.generation));
        copies = kept;
        if !dropped.is_empty() {
            store::save_side_unlocked(dir, mirror_file, &copies)?;
            if partition == MirrorPartition::Legacy {
                prune_legacy_mirror_auth_unlocked(dir);
            }
        }
        Ok(dropped)
    })?;
    for copy in dropped {
        remove_blob_in(dir, partition, &copy);
    }
    Ok(())
}

fn remove_blob_in(dir: &Path, partition: MirrorPartition, copy: &Copy) {
    if let Some(blob) = &copy.blob {
        let _ = std::fs::remove_file(partition.files_dir(dir).join(blob));
    }
}

/// The path of a copy's file, for tests that damage it.
#[cfg(test)]
pub(crate) fn file_of(dir: &Path, message_id: &str) -> Option<PathBuf> {
    for partition in [MirrorPartition::Legacy, MirrorPartition::Folder] {
        if let Some(blob) = load_copies_in(dir, partition)
            .ok()?
            .into_iter()
            .find(|copy| copy.item.id == message_id)
            .and_then(|copy| copy.blob)
        {
            return Some(partition.files_dir(dir).join(blob));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persist::gram::{GramDirection, GramFile};

    fn item_with_file(bytes: &[u8]) -> GramItem {
        let sha: String = Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        GramItem {
            expired_file: None,
            id: "relay-1".into(),
            direction: GramDirection::AgentToOwner,
            from: "llm-opt".into(),
            to: None,
            text: String::new(),
            grabbed_by: None,
            grabbed_unix_ms: None,
            created_unix_ms: 1,
            read_by_owner: false,
            file: Some(GramFile {
                name: "a.txt".into(),
                size: bytes.len() as u64,
                mime: "text/plain".into(),
                sha256: sha,
            }),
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

    fn files(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir.join(FILES_DIR))
            .map(|entries| {
                entries
                    .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Every record's file is there and intact, and every file is named by
    /// a record.
    fn assert_consistent(dir: &Path) {
        let copies = load_copies(dir).unwrap();
        let named: Vec<String> = copies.iter().filter_map(|copy| copy.blob.clone()).collect();
        let mut on_disk = files(dir);
        on_disk.sort();
        let mut expected = named.clone();
        expected.sort();
        assert_eq!(
            on_disk, expected,
            "files on disk are exactly the named ones"
        );
        for (item, intact) in load_verified(dir).unwrap() {
            assert!(intact, "{} has its file", item.id);
        }
    }

    #[test]
    fn a_copy_that_cannot_be_recorded_leaves_no_file() {
        let dir = store::tests::TempDir::new("mirror-orphan");
        store::ensure_dir(&dir.0).unwrap();
        store::write_private(&dir.0.join(MIRROR_FILE), b"not json").unwrap();
        assert!(add(&dir.0, item_with_file(b"hello"), Some(b"hello")).is_err());
        assert!(files(&dir.0).is_empty(), "{:?}", files(&dir.0));

        std::fs::remove_file(dir.0.join(MIRROR_FILE)).unwrap();
        add(&dir.0, item_with_file(b"hello"), Some(b"hello")).unwrap();
        assert_eq!(read_file(&dir.0, "relay-1", 0, 5).unwrap(), b"hello");
        assert_consistent(&dir.0);
        remove(&dir.0, "relay-1").unwrap();
        assert!(files(&dir.0).is_empty());
    }

    #[test]
    fn a_failed_retry_of_a_kept_copy_keeps_its_file() {
        let dir = store::tests::TempDir::new("mirror-retry");
        add(&dir.0, item_with_file(b"hello"), Some(b"hello")).unwrap();
        let record = std::fs::read(dir.0.join(MIRROR_FILE)).unwrap();

        // The same message again, while its record cannot be written.
        store::write_private(&dir.0.join(MIRROR_FILE), b"not json").unwrap();
        assert!(add(&dir.0, item_with_file(b"hello"), Some(b"hello")).is_err());
        store::write_private(&dir.0.join(MIRROR_FILE), &record).unwrap();

        assert_eq!(read_file(&dir.0, "relay-1", 0, 5).unwrap(), b"hello");
        assert_consistent(&dir.0);

        // Again, failing only when saving the record, after the new file was
        // written: the new file goes, the kept one stays.
        let blocker = dir.0.join(MIRROR_FILE).with_extension("tmp");
        std::fs::create_dir(&blocker).unwrap();
        assert!(add(&dir.0, item_with_file(b"hello"), Some(b"hello")).is_err());
        std::fs::remove_dir(&blocker).unwrap();
        assert_eq!(read_file(&dir.0, "relay-1", 0, 5).unwrap(), b"hello");
        assert_consistent(&dir.0);

        // A successful retry replaces the file and drops the earlier one.
        add(&dir.0, item_with_file(b"hello"), Some(b"hello")).unwrap();
        assert_eq!(files(&dir.0).len(), 1);
        assert_consistent(&dir.0);
    }

    #[test]
    fn a_file_left_by_an_interrupted_write_is_reaped() {
        let dir = store::tests::TempDir::new("mirror-crash");
        add(&dir.0, item_with_file(b"hello"), Some(b"hello")).unwrap();
        // A write that stopped after its file, before its record.
        std::fs::write(dir.0.join(FILES_DIR).join("left-over"), b"hello").unwrap();
        prune(&dir.0, |_| true).unwrap();
        assert_consistent(&dir.0);
        assert_eq!(read_file(&dir.0, "relay-1", 0, 5).unwrap(), b"hello");
    }

    #[test]
    fn a_prune_during_an_add_leaves_every_file_named() {
        let dir = store::tests::TempDir::new("mirror-race");
        store::ensure_dir(&dir.0).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let pruner_dir = dir.0.clone();
        *DURING_ADD.lock().unwrap() = Some((
            dir.0.clone(),
            Box::new(move || {
                // Between the add's file and its record, a prune starts.
                let handle = std::thread::spawn(move || prune(&pruner_dir, |_| true).unwrap());
                std::thread::sleep(std::time::Duration::from_millis(200));
                tx.send(handle).unwrap();
            }),
        ));
        add(&dir.0, item_with_file(b"hello"), Some(b"hello")).unwrap();
        rx.recv().unwrap().join().unwrap();
        assert_consistent(&dir.0);
        assert_eq!(read_file(&dir.0, "relay-1", 0, 5).unwrap(), b"hello");
    }

    /// [11] P2: Equal-timestamp mirrored Grams must keep deterministic
    /// `(created_unix_ms, id)` ordering across repeated reads and pages.
    #[test]
    fn equal_timestamp_mirrored_grams_keep_deterministic_order() {
        let dir = store::tests::TempDir::new("mirror-equal-ts-order");
        for id in ["relay-c", "relay-a", "relay-b"] {
            let mut item = item_with_file(b"x");
            item.id = id.into();
            item.file = None;
            item.created_unix_ms = 5_000;
            add_in(&dir.0, MirrorPartition::Folder, item, None).unwrap();
        }
        for _ in 0..5 {
            let ids: Vec<String> = load_in(&dir.0, MirrorPartition::Folder)
                .unwrap()
                .into_iter()
                .map(|item| item.id)
                .collect();
            assert_eq!(ids, vec!["relay-a", "relay-b", "relay-c"]);
        }
    }

    /// [10] P2: `record_or_get_relay_send_cutoff` must key on the exact
    /// untrimmed delivery ID matching `app/api/gram.rs` so `'send'` and
    /// `' send '` never collide or inherit each other's cutoff.
    #[test]
    fn relay_send_cutoff_uses_exact_untrimmed_delivery_id() {
        let dir = store::tests::TempDir::new("cutoff-exact-id");
        let hit1 = record_or_get_relay_send_cutoff(&dir.0, "send", 1_000).unwrap();
        assert_eq!(hit1, RelaySendCutoffLookup::FreshAttempt(1_000));
        let hit2 = record_or_get_relay_send_cutoff(&dir.0, " send ", 5_000).unwrap();
        assert_eq!(
            hit2,
            RelaySendCutoffLookup::FreshAttempt(5_000),
            "padded delivery ID must NOT inherit trimmed ID's cutoff"
        );
        let hit1_retry = record_or_get_relay_send_cutoff(&dir.0, "send", 9_000).unwrap();
        assert_eq!(hit1_retry, RelaySendCutoffLookup::UnconfirmedHit(1_000));
        let hit2_retry = record_or_get_relay_send_cutoff(&dir.0, " send ", 9_000).unwrap();
        assert_eq!(hit2_retry, RelaySendCutoffLookup::UnconfirmedHit(5_000));
    }

    /// [11] P2: When `legacy-gram-mirror-auth.json` is unreadable/corrupt,
    /// serving stays fail-closed while destructive Legacy copy & witness
    /// pruning MUST defer (return `Err` without deleting records).
    #[test]
    fn unreadable_legacy_auth_sidecar_defers_pruning_while_serving_fails_closed() {
        let dir = store::tests::TempDir::new("unreadable-legacy-auth-defer");
        let mut item = item_with_file(b"hello");
        item.direction = GramDirection::OwnerToAgent;
        item.from = "Alice (guest)".into();
        item.to = Some("llm-opt".into());
        item.posted_by_guest_id = Some("guest-1".into());
        item.file = None;

        add_in(&dir.0, MirrorPartition::Legacy, item.clone(), None).unwrap();
        witness_in(&dir.0, MirrorPartition::Legacy, item.clone()).unwrap();

        // Simulate rolled-back base binary stripping `posted_by_guest_id` from
        // `gram-mirror.json` and `gram-witnessed.json` while the sidecar retains it.
        let mut stripped = item.clone();
        stripped.posted_by_guest_id = None;
        let copies_raw = serde_json::to_vec(&vec![Copy {
            item: stripped.clone(),
            blob: None,
            generation: 1,
        }])
        .unwrap();
        let witnesses_raw = serde_json::to_vec(&vec![Witness {
            item: stripped,
            generation: 1,
        }])
        .unwrap();
        store::write_private(&dir.0.join(MIRROR_FILE), &copies_raw).unwrap();
        store::write_private(&dir.0.join(WITNESS_FILE), &witnesses_raw).unwrap();

        // Corrupt `legacy-gram-mirror-auth.json`.
        store::write_private(&dir.0.join(LEGACY_MIRROR_AUTH_FILE), b"{corrupt-auth").unwrap();

        // Serving stays fail-closed (stripped record has `posted_by_guest_id: None`).
        let served = load_in(&dir.0, MirrorPartition::Legacy).unwrap();
        assert_eq!(served.len(), 1);
        assert_eq!(served[0].posted_by_guest_id, None);

        // Destructive pruning MUST return `Err` and leave both copy & witness intact!
        assert!(
            prune_in(&dir.0, MirrorPartition::Legacy, |it| {
                it.posted_by_guest_id.as_deref() == Some("guest-1")
            })
            .is_err(),
            "prune_in must defer on unreadable legacy-gram-mirror-auth.json"
        );
        assert!(
            forget_witnessed_in(&dir.0, MirrorPartition::Legacy, |it| {
                it.posted_by_guest_id.as_deref() == Some("guest-1")
            })
            .is_err(),
            "forget_witnessed_in must defer on unreadable legacy-gram-mirror-auth.json"
        );
        assert_eq!(
            load_in(&dir.0, MirrorPartition::Legacy).unwrap().len(),
            1,
            "copy must survive deferred prune"
        );
        assert_eq!(
            witnessed_with_gen_in(&dir.0, MirrorPartition::Legacy)
                .unwrap()
                .len(),
            1,
            "witness must survive deferred prune"
        );
    }

    /// A sidecar whose lookup fails with something other than `NotFound`
    /// (here `ELOOP`) is unknown, not absent: destructive pruning and the
    /// authorship migration defer, and restoring the sidecar keeps both rows.
    #[test]
    fn sidecar_lookup_error_defers_pruning_and_migration() {
        let dir = store::tests::TempDir::new("eloop-legacy-auth-defer");
        let mut item = item_with_file(b"hello");
        item.direction = GramDirection::OwnerToAgent;
        item.from = "Alice (guest)".into();
        item.to = Some("llm-opt".into());
        item.posted_by_guest_id = Some("guest-1".into());
        item.file = None;
        add_in(&dir.0, MirrorPartition::Legacy, item.clone(), None).unwrap();
        witness_in(&dir.0, MirrorPartition::Legacy, item.clone()).unwrap();

        // A rolled-back binary stripped the inline authorship; only the
        // sidecar still names the author.
        let mut stripped = item.clone();
        stripped.posted_by_guest_id = None;
        store::write_private(
            &dir.0.join(MIRROR_FILE),
            &serde_json::to_vec(&vec![Copy {
                item: stripped.clone(),
                blob: None,
                generation: 1,
            }])
            .unwrap(),
        )
        .unwrap();
        store::write_private(
            &dir.0.join(WITNESS_FILE),
            &serde_json::to_vec(&vec![Witness {
                item: stripped,
                generation: 1,
            }])
            .unwrap(),
        )
        .unwrap();
        let sidecar = dir.0.join(LEGACY_MIRROR_AUTH_FILE);
        let saved = std::fs::read(&sidecar).unwrap();
        std::fs::remove_file(&sidecar).unwrap();
        std::os::unix::fs::symlink(&sidecar, &sidecar).unwrap();

        let keep = |it: &GramItem| it.posted_by_guest_id.as_deref() == Some("guest-1");
        assert!(
            prune_in(&dir.0, MirrorPartition::Legacy, keep).is_err(),
            "prune_in must defer while the sidecar lookup fails"
        );
        assert!(
            forget_witnessed_in(&dir.0, MirrorPartition::Legacy, keep).is_err(),
            "forget_witnessed_in must defer while the sidecar lookup fails"
        );
        assert!(
            migrate_legacy_guest_posts(&dir.0, |_| None).is_err(),
            "the migration must not replace a sidecar it could not read"
        );

        std::fs::remove_file(&sidecar).unwrap();
        store::write_private(&sidecar, &saved).unwrap();
        let served = load_in(&dir.0, MirrorPartition::Legacy).unwrap();
        assert_eq!(served.len(), 1, "copy must survive the deferred prune");
        assert_eq!(served[0].posted_by_guest_id.as_deref(), Some("guest-1"));
        assert_eq!(
            witnessed_with_gen_in(&dir.0, MirrorPartition::Legacy)
                .unwrap()
                .len(),
            1,
            "witness must survive the deferred prune"
        );
    }

    /// [19] P3: Capacity eviction in Legacy copy & witness logs MUST retire
    /// evicted IDs from `legacy-gram-mirror-auth.json` once neither bounded
    /// log retains them.
    #[test]
    fn capacity_eviction_retires_entries_from_legacy_mirror_auth_sidecar() {
        let dir = store::tests::TempDir::new("legacy-auth-bounded");
        let total = MAX_ITEMS + 5;
        for idx in 0..total {
            let mut item = item_with_file(b"x");
            item.id = format!("m-{idx:04}");
            item.file = None;
            item.created_unix_ms = idx as u64 + 1;
            item.local_received_unix_ms = Some(idx as u64 + 1);
            add_in(&dir.0, MirrorPartition::Legacy, item.clone(), None).unwrap();
            witness_in(&dir.0, MirrorPartition::Legacy, item).unwrap();
        }
        let auth_map: HashMap<String, LegacyMirrorAuthMeta> =
            serde_json::from_slice(&std::fs::read(dir.0.join(LEGACY_MIRROR_AUTH_FILE)).unwrap())
                .unwrap();
        assert!(
            auth_map.len() <= MAX_ITEMS,
            "legacy-gram-mirror-auth.json must stay bounded by MAX_ITEMS ({MAX_ITEMS}), got {}",
            auth_map.len()
        );
        assert!(
            !auth_map.contains_key("m-0000"),
            "oldest evicted ID must be retired from legacy-gram-mirror-auth.json"
        );
        assert!(
            auth_map.contains_key(&format!("m-{:04}", total - 1)),
            "newest retained ID must remain in legacy-gram-mirror-auth.json"
        );
    }
}
