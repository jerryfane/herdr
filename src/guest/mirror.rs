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

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::persist::gram::GramItem;

use super::store;

const MIRROR_FILE: &str = "gram-mirror.json";
const FILES_DIR: &str = "gram-mirror";
/// Records (no bytes) of the Grams relayed for legacy single-agent guests.
const WITNESS_FILE: &str = "gram-witnessed.json";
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
}

/// Durably record `now_ms` as the first source-host send timestamp for
/// `request_id`, or return the earlier timestamp already recorded for it so an
/// idempotent retry after a lost acknowledgement never advances the acceptance
/// cutoff.
pub(crate) fn record_or_get_relay_send_cutoff(
    dir: &Path,
    request_id: &str,
    now_ms: u64,
) -> io::Result<u64> {
    let trimmed = request_id.trim();
    if trimmed.is_empty() {
        return Ok(now_ms);
    }
    store::update_side(
        dir,
        RELAY_SEND_CUTOFFS_FILE,
        |entries: &mut Vec<RelaySendCutoff>| {
            if let Some(existing) = entries.iter().find(|entry| entry.request_id == trimmed) {
                return (existing.first_sent_ms, false);
            }
            entries.push(RelaySendCutoff {
                request_id: trimmed.to_string(),
                first_sent_ms: now_ms,
            });
            while entries.len() > MAX_RELAY_SEND_CUTOFFS {
                entries.remove(0);
            }
            (now_ms, true)
        },
    )
}

/// Earliest `local_received_unix_ms` already recorded in any mirror or witness
/// partition for `message_id`, if any.
pub(crate) fn earliest_local_cutoff_for_message(dir: &Path, message_id: &str) -> Option<u64> {
    let mut earliest: Option<u64> = None;
    for partition in [MirrorPartition::Legacy, MirrorPartition::Folder] {
        if let Ok(copies) = load_copies_in(dir, partition) {
            for copy in copies {
                if copy.item.id == message_id {
                    if let Some(ts) = copy.item.local_received_unix_ms {
                        earliest = Some(earliest.map_or(ts, |prev| prev.min(ts)));
                    }
                }
            }
        }
        if let Ok(witnesses) = load_witnesses_in(dir, partition) {
            for witness in witnesses {
                if witness.item.id == message_id {
                    if let Some(ts) = witness.item.local_received_unix_ms {
                        earliest = Some(earliest.map_or(ts, |prev| prev.min(ts)));
                    }
                }
            }
        }
    }
    earliest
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
    if !dir.join(file).exists() {
        return Ok(Vec::new());
    }
    store::load_side(dir, file)
}

fn load_witnesses_in(dir: &Path, partition: MirrorPartition) -> io::Result<Vec<Witness>> {
    let file = partition.witness_file();
    if !dir.join(file).exists() {
        return Ok(Vec::new());
    }
    store::load_side(dir, file)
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
    let updated = store::update_side(dir, partition.mirror_file(), |copies: &mut Vec<Copy>| {
        if let (Some(blob), Some(bytes)) = (&blob, bytes) {
            let installed = store::ensure_dir(&blobs_dir)
                .and_then(|()| store::write_private(&blobs_dir.join(blob), bytes));
            if let Err(err) = installed {
                return (Err(err), false);
            }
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
        while copies.len() > MAX_ITEMS || file_bytes(copies) > MAX_FILE_BYTES {
            dropped.push(copies.remove(0));
        }
        (Ok(dropped), true)
    });
    match updated.and_then(|dropped| dropped) {
        Ok(dropped) => {
            for copy in dropped {
                remove_blob_in(dir, partition, &copy);
            }
            Ok(())
        }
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
    store::update_side(dir, partition.witness_file(), |items: &mut Vec<Witness>| {
        let existing_max = items.iter().map(|w| w.generation).max().unwrap_or(0);
        items.retain(|existing| existing.item.id != item.id);
        let generation = next_record_generation(existing_max);
        items.push(Witness { item, generation });
        items.sort_by(|a, b| cmp_items(&a.item, &b.item));
        while items.len() > MAX_ITEMS {
            items.remove(0);
        }
        ((), true)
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

/// Forget every witnessed Gram `keep` rejects across both partitions.
pub(crate) fn forget_witnessed(dir: &Path, keep: impl Fn(&GramItem) -> bool) -> io::Result<()> {
    forget_witnessed_in(dir, MirrorPartition::Legacy, &keep)?;
    forget_witnessed_in(dir, MirrorPartition::Folder, &keep)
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
    if !dir.join(file).exists() {
        return Ok(());
    }
    store::update_side(dir, file, |items: &mut Vec<Witness>| {
        let before = items.len();
        items.retain(|witness| keep(&witness.item, witness.generation));
        ((), items.len() != before)
    })
}

/// One-time migration helper: backfill `posted_by_guest_id` on pre-upgrade
/// `owner_to_agent` items in `MirrorPartition::Legacy` (`gram-mirror.json` and
/// `gram-witnessed.json`) under the store lock. Never touches the Folder
/// partition.
pub(crate) fn migrate_legacy_guest_posts(
    dir: &Path,
    resolve_guest_id: impl Fn(&GramItem) -> Option<String>,
) -> io::Result<usize> {
    let mut migrated = 0usize;
    let mirror_file = MirrorPartition::Legacy.mirror_file();
    if dir.join(mirror_file).exists() {
        migrated += store::update_side(dir, mirror_file, |copies: &mut Vec<Copy>| {
            let mut count = 0usize;
            for copy in copies.iter_mut() {
                if copy.item.direction == crate::persist::gram::GramDirection::OwnerToAgent
                    && copy.item.posted_by_guest_id.is_none()
                {
                    if let Some(guest_id) = resolve_guest_id(&copy.item) {
                        copy.item.posted_by_guest_id = Some(guest_id);
                        count += 1;
                    }
                }
            }
            (count, count > 0)
        })?;
    }
    let witness_file = MirrorPartition::Legacy.witness_file();
    if dir.join(witness_file).exists() {
        migrated += store::update_side(dir, witness_file, |witnesses: &mut Vec<Witness>| {
            let mut count = 0usize;
            for witness in witnesses.iter_mut() {
                if witness.item.direction == crate::persist::gram::GramDirection::OwnerToAgent
                    && witness.item.posted_by_guest_id.is_none()
                {
                    if let Some(guest_id) = resolve_guest_id(&witness.item) {
                        witness.item.posted_by_guest_id = Some(guest_id);
                        count += 1;
                    }
                }
            }
            (count, count > 0)
        })?;
    }
    Ok(migrated)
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

/// Drop every copy `keep` rejects across both partitions.
pub(crate) fn prune(dir: &Path, keep: impl Fn(&GramItem) -> bool) -> io::Result<()> {
    prune_in(dir, MirrorPartition::Legacy, &keep)?;
    prune_in(dir, MirrorPartition::Folder, &keep)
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
    if !dir.join(mirror_file).exists() && !blobs_dir.exists() {
        return Ok(());
    }
    let dropped = store::update_side(dir, mirror_file, |copies: &mut Vec<Copy>| {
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
        *copies = kept;
        let changed = !dropped.is_empty();
        (dropped, changed)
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
}
