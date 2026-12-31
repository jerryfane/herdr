//! Guest store (`guests.json`), host identity (`node_key`, `host.json`),
//! invites and admission. Everything lives in `<config>/guest/`: the directory
//! is 0700 and every file 0600, repaired on each load.

use std::collections::HashMap;
#[cfg(test)]
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::api::schema::{
    AgentSessionInfo, GuestDeviceInfo, GuestGrantInfo, GuestInfo, GuestInviteInfo,
};

const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
const GUESTS_FILE: &str = "guests.json";
const FOLDER_GUESTS_FILE: &str = "folder_guests.json";
/// Recoverable write-ahead commit journal used ONLY for mixed-scope writes
/// that must update both `guests.json` and `folder_guests.json` atomically.
const STORE_TX_FILE: &str = "store-tx.json";
pub(crate) const DEFAULT_INVITE_TTL_SECS: u64 = 24 * 60 * 60;
pub(crate) const MIN_INVITE_TTL_SECS: u64 = 60;
pub(crate) const MAX_INVITE_TTL_SECS: u64 = 7 * 24 * 60 * 60;
/// Unused invites are dropped from the store this long after they expire.
const EXPIRED_INVITE_RETENTION_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// `last_seen_ms` is rewritten at most this often, so each request does not
/// rewrite the store.
pub(crate) const LAST_SEEN_RESOLUTION_MS: u64 = 60 * 1000;
/// One `connected` audit entry per guest per this window: every guest request
/// is its own Noise session.
pub(crate) const CONNECTED_AUDIT_WINDOW_MS: u64 = 10 * 60 * 1000;
/// The link stays up this long after the latest revoke, so a revoked guest
/// hears `revoked` rather than `host_offline`.
pub(crate) const REVOKED_LINK_GRACE_MS: u64 = 24 * 60 * 60 * 1000;

pub(crate) fn guest_dir() -> PathBuf {
    crate::config::config_dir().join("guest")
}

/// Whether either `guests.json` or `folder_guests.json` exists in `dir`.
pub(crate) fn has_store_files(dir: &Path) -> bool {
    dir.join(GUESTS_FILE).exists() || dir.join(FOLDER_GUESTS_FILE).exists()
}

pub(crate) fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()
}

pub(crate) fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::getrandom(&mut bytes).map_err(io::Error::other)?;
    Ok(bytes)
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// `SHA256:` plus lowercase hex of the first 8 bytes of SHA-256(device key),
/// grouped in 4s with `·`.
pub(crate) fn fingerprint(device_pub: &[u8; 32]) -> String {
    let hex = sha256_hex(device_pub);
    let groups: Vec<&str> = (0..4).map(|index| &hex[index * 4..index * 4 + 4]).collect();
    format!("SHA256:{}", groups.join("·"))
}

/// `^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`.
pub(crate) fn valid_guest_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    name.len() <= 32
        && first.is_ascii_alphanumeric()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

pub(crate) fn guest_label(name: &str) -> String {
    format!("{name}{}", crate::api::schema::GUEST_PROMPT_MARKER)
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_millis() as u64)
        .unwrap_or_default()
}

/// Create the directory 0700, or tighten an existing one.
pub(crate) fn ensure_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    repair_mode(dir, DIR_MODE)
}

fn repair_mode(path: &Path, mode: u32) -> io::Result<()> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.permissions().mode() & 0o777 != mode => {
            fs::set_permissions(path, fs::Permissions::from_mode(mode))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Read a private file, first tightening its mode to 0600.
fn read_private(path: &Path) -> io::Result<Option<Vec<u8>>> {
    repair_mode(path, FILE_MODE)?;
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Atomically replace `path` with `bytes` through a 0600 temp file.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let written = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(FILE_MODE)
        .open(&tmp)
        .and_then(|mut file| {
            file.set_permissions(fs::Permissions::from_mode(FILE_MODE))?;
            file.write_all(bytes)?;
            file.sync_all()
        });
    if let Err(err) = written {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    Ok(())
}

/// Hold the store lock for one read-modify-write.
pub(crate) fn with_lock<T>(dir: &Path, operation: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    ensure_dir(dir)?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(FILE_MODE)
        .open(dir.join(".guests.lock"))?;
    lock.lock()?;
    operation()
}

pub(crate) fn load_side_unlocked<T: Default + serde::de::DeserializeOwned>(
    dir: &Path,
    file: &str,
) -> io::Result<T> {
    match read_private(&dir.join(file))? {
        Some(bytes) => serde_json::from_slice(&bytes)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err)),
        None => Ok(T::default()),
    }
}

pub(crate) fn save_side_unlocked<T: Serialize + ?Sized>(
    dir: &Path,
    file: &str,
    value: &T,
) -> io::Result<()> {
    write_private(&dir.join(file), &serde_json::to_vec_pretty(value)?)
}

/// Load a private JSON file kept beside `guests.json` (default when absent).
pub(crate) fn load_side<T: Default + serde::de::DeserializeOwned>(
    dir: &Path,
    file: &str,
) -> io::Result<T> {
    with_lock(dir, || load_side_unlocked(dir, file))
}

/// Read-modify-write a file kept beside `guests.json` under the store lock.
/// It is written only when `mutate` reports a change.
pub(crate) fn update_side<T, R>(
    dir: &Path,
    file: &str,
    mutate: impl FnOnce(&mut T) -> (R, bool),
) -> io::Result<R>
where
    T: Default + Serialize + serde::de::DeserializeOwned,
{
    with_lock(dir, || {
        let mut value = load_side_unlocked(dir, file)?;
        let (result, changed) = mutate(&mut value);
        if changed {
            write_private(&dir.join(file), &serde_json::to_vec_pretty(&value)?)?;
        }
        Ok(result)
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct HostIdentity {
    pub host_id: String,
    pub relay_secret: String,
}

/// Load or create the X25519 node key and `host.json`.
pub(crate) fn load_host(dir: &Path) -> io::Result<(HostIdentity, [u8; 32])> {
    with_lock(dir, || {
        let key_path = dir.join("node_key");
        let node_secret: [u8; 32] = match read_private(&key_path)? {
            Some(bytes) => bytes.try_into().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "guest node_key is not 32 bytes; refusing to replace it",
                )
            })?,
            None => {
                let secret = random_bytes::<32>()?;
                write_private(&key_path, &secret)?;
                secret
            }
        };
        let host_path = dir.join("host.json");
        let host = match read_private(&host_path)? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?,
            None => {
                let host = HostIdentity {
                    host_id: b64url(&random_bytes::<16>()?),
                    relay_secret: b64url(&random_bytes::<32>()?),
                };
                write_private(&host_path, &serde_json::to_vec_pretty(&host)?)?;
                host
            }
        };
        Ok((host, node_secret))
    })
}

/// X25519 public key for `secret`.
pub(crate) fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    use snow::resolvers::{CryptoResolver as _, DefaultResolver};
    let mut dh = DefaultResolver
        .resolve_dh(&snow::params::DHChoice::Curve25519)
        .expect("snow always resolves Curve25519");
    dh.set(secret);
    let mut public = [0u8; 32];
    public.copy_from_slice(dh.pubkey());
    public
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct GuestRecord {
    pub guest_id: String,
    pub name: String,
    /// b64url X25519 device public key. Never leaves this file.
    pub device_pub: String,
    pub fingerprint: String,
    #[serde(default)]
    pub device: String,
    pub grant: GuestGrantInfo,
    #[serde(default)]
    pub owner_name: String,
    #[serde(default)]
    pub machine_label: String,
    /// Revision of `machine_label`: `guest.update {machine_label_rev}` only
    /// applies a higher one.
    #[serde(default)]
    pub machine_label_rev: u64,
    pub created_ms: u64,
    #[serde(default)]
    pub last_seen_ms: Option<u64>,
    /// Last `connected` audit entry. Tracked apart from `last_seen_ms`, which
    /// a polling client refreshes every minute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_connected_ms: Option<u64>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_ms: Option<u64>,
    /// The guest sees the agent's Gram from `created_ms` on.
    #[serde(default)]
    pub share_gram: bool,
    /// The guest may browse the granted agent's local loopback sites (`site.*`).
    #[serde(default)]
    pub share_sites: bool,
    /// Names the granted agent had before the owner renamed it, so the
    /// guest's Gram from before a rename stays visible.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub former_names: Vec<FormerName>,
    /// Terminals the granted agent ran in before it was recreated in another
    /// one, so the guest's Gram from before that stays visible.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub former_terminals: Vec<FormerTerminal>,
    /// The harness sessions the granted agent ran in the grant's terminal
    /// since the grant followed it there (see [`rebind_grants`]): that
    /// terminal's Grams count only when this machine saw one of them send it,
    /// whatever its clock or a coordinator's said. Empty: the terminal the
    /// guest accepted, whose Grams all count.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub terminal_sessions: Vec<AgentSessionInfo>,
    /// The guest's pairwise HerdrUp account id on this host when the share is
    /// bound to their account; `None` for a plain share bound to `device_pub`
    /// alone. Every connection to an account-bound share proves the account
    /// with a statement (see [`super::account`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Devices the account added after `device_pub`, which stays the
    /// redeeming device. A removed entry keeps its key out for good, even
    /// with a valid statement; it may name `device_pub` itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<AccountDevice>,
    /// For dynamic folder grants (`grant.is_folder()`): the server-maintained
    /// folder incarnation token at invite creation time. Stored only in
    /// `folder_guests.json`, never exposed on the wire. Deleting and recreating
    /// a folder with the same `folder_id` mints a new incarnation, so this
    /// record stays permanently revoked/deleted (`folder_deleted: true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_incarnation: Option<String>,
}

/// One more device of an account-bound share's person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AccountDevice {
    /// b64url X25519 device public key. Never leaves this file.
    pub device_pub: String,
    pub fingerprint: String,
    #[serde(default)]
    pub device: String,
    pub added_ms: u64,
    #[serde(default)]
    pub last_seen_ms: Option<u64>,
    #[serde(default)]
    pub removed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_ms: Option<u64>,
}

/// A name the granted agent gave up in a rename. It names the agent only in
/// Grams created before `until_ms`: another agent may take it afterwards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FormerName {
    pub name: String,
    pub until_ms: u64,
}

/// A terminal the granted agent left when it was recreated in another one.
/// Its Grams count as the agent's when sent from one of `sessions`, or any
/// of them when empty (the terminal the guest accepted). Terminal ids are
/// never reused, so it sends nothing after the agent left.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FormerTerminal {
    pub terminal_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<AgentSessionInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct InviteRecord {
    pub invite_id: String,
    /// Hex SHA-256 of the decoded 32-byte secret. The secret itself is never stored.
    pub secret_sha256: String,
    pub name: String,
    pub grant: GuestGrantInfo,
    pub owner_name: String,
    pub machine_label: String,
    /// [`GuestRecord::machine_label_rev`], copied to the guest on redemption.
    #[serde(default)]
    pub machine_label_rev: u64,
    pub created_ms: u64,
    pub expires_ms: u64,
    #[serde(default)]
    pub used_by: Option<String>,
    #[serde(default)]
    pub share_gram: bool,
    #[serde(default)]
    pub share_sites: bool,
    /// The sealed copy published on the relay for the short link, deleted on
    /// revoke and once the invite is redeemed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short: Option<ShortInvite>,
    /// [`GuestRecord::terminal_sessions`] for the guest who accepts it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub terminal_sessions: Vec<AgentSessionInfo>,
    /// For dynamic folder invites: server-maintained folder incarnation token
    /// bound at invite creation and copied to [`GuestRecord::folder_incarnation`]
    /// on redemption. Stored only in `folder_guests.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_incarnation: Option<String>,
}

/// Where a short invite's sealed blob lives. Its key is never stored: it
/// exists only in the link handed to the owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ShortInvite {
    /// The blob id on the relay, 12 base64url characters.
    pub id: String,
    /// The relay holding the blob: the owner may change `relay_url` before
    /// the invite is redeemed or revoked.
    pub relay: String,
}

/// Dynamic folder invites and grants persisted in `folder_guests.json` beside
/// `guests.json` so `guests.json` stays 100% rollback-compatible with older
/// binaries whose `GuestGrantInfo::agent_session` is non-optional.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FolderGuestStore {
    #[serde(default)]
    pub(crate) guests: Vec<GuestRecord>,
    #[serde(default)]
    pub(crate) invites: Vec<InviteRecord>,
}

/// Narrow monotonic/safe legacy operations recorded in [`PendingStoreTx`] so
/// recovery never overwrites `guests.json` wholesale when a rolled-back binary
/// modified `guests.json` (e.g. saving a revocation) before re-upgrade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum LegacyTxOp {
    RevokeGuest {
        guest_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revoked_ms: Option<u64>,
    },
    RelabelGuest {
        guest_id: String,
        machine_label: String,
        machine_label_rev: u64,
        /// Whether the interrupted relabel request carried an explicit
        /// revision (`Some(rev)`) or was unversioned (`None`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        requested_rev: Option<u64>,
        /// Prior `machine_label` on this row before the interrupted relabel,
        /// so an unversioned replay applies only when the row was untouched.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prior_label: Option<String>,
        /// Prior `machine_label_rev` on this row before the interrupted relabel.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prior_rev: Option<u64>,
    },
    RelabelInvite {
        invite_id: String,
        machine_label: String,
        machine_label_rev: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        requested_rev: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prior_label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prior_rev: Option<u64>,
    },
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Write-ahead commit journal for mixed-scope store mutations touching both
/// `guests.json` and `folder_guests.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingStoreTx {
    /// SHA-256 of the exact on-disk `guests.json` bytes before the transaction
    /// (`None` when `guests.json` did not exist).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pre_legacy_sha256: Option<String>,
    /// SHA-256 of the exact `guests.json` bytes written by this transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    post_legacy_sha256: Option<String>,
    /// Narrow per-record delta for `guests.json` replayed safely on rollback
    /// conflict without resurrecting any revoked or removed legacy record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    legacy_ops: Vec<LegacyTxOp>,
    legacy: GuestStore,
    folder: FolderGuestStore,
    /// Durably records that this transaction was already applied (or rolled
    /// back) when `store-tx.json` could not be unlinked, preventing a stale
    /// journal from ever overwriting a subsequent folder mutation.
    #[serde(default, skip_serializing_if = "is_false")]
    completed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct GuestStore {
    #[serde(default)]
    pub guests: Vec<GuestRecord>,
    #[serde(default)]
    pub invites: Vec<InviteRecord>,
    /// The owner's browsers allowed on this machine (`owner_access.*`).
    /// Left out while empty, so a store without owner grants reads and
    /// writes as before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owners: Vec<super::owner::OwnerGrant>,
}

impl GuestRecord {
    pub(crate) fn info(&self) -> GuestInfo {
        GuestInfo {
            guest_id: self.guest_id.clone(),
            name: self.name.clone(),
            fingerprint: self.fingerprint.clone(),
            device: self.device.clone(),
            grant: self.grant.clone(),
            created_ms: self.created_ms,
            last_seen_ms: self.last_seen_ms,
            revoked: self.revoked,
            share_gram: self.share_gram,
            share_sites: self.share_sites,
            account_bound: self.account.is_some(),
            person: self.person().to_owned(),
            machine_label: self.machine_label.clone(),
            machine_label_rev: self.machine_label_rev,
            devices: self
                .devices
                .iter()
                .map(|device| GuestDeviceInfo {
                    fingerprint: device.fingerprint.clone(),
                    device: device.device.clone(),
                    added_ms: device.added_ms,
                    last_seen_ms: device.last_seen_ms,
                    removed: device.removed,
                })
                .collect(),
        }
    }

    /// Who the share belongs to: the account id when account-bound, else the
    /// device's fingerprint. `guest.revoke {person}` revokes by it.
    pub(crate) fn person(&self) -> &str {
        self.account.as_deref().unwrap_or(&self.fingerprint)
    }

    /// The device with this fingerprint may use the share now: the redeeming
    /// device or an added one, and not removed.
    pub(crate) fn admits_fingerprint(&self, fingerprint: &str) -> bool {
        let removed = self
            .devices
            .iter()
            .any(|device| device.fingerprint == fingerprint && device.removed);
        !removed
            && (self.fingerprint == fingerprint
                || self
                    .devices
                    .iter()
                    .any(|device| device.fingerprint == fingerprint))
    }

    /// The share holds this device key: the redeeming device or an added
    /// one, removed or not.
    fn holds_device(&self, device: &str) -> bool {
        self.device_pub == device || self.devices.iter().any(|added| added.device_pub == device)
    }
}

impl InviteRecord {
    pub(crate) fn info(&self) -> GuestInviteInfo {
        GuestInviteInfo {
            invite_id: self.invite_id.clone(),
            name: self.name.clone(),
            grant: self.grant.clone(),
            owner_name: self.owner_name.clone(),
            machine_label: self.machine_label.clone(),
            machine_label_rev: self.machine_label_rev,
            created_ms: self.created_ms,
            expires_ms: self.expires_ms,
            used_by: self.used_by.clone(),
            share_gram: self.share_gram,
            share_sites: self.share_sites,
        }
    }

    fn pending(&self, now: u64) -> bool {
        self.used_by.is_none() && now < self.expires_ms
    }
}

const STORE_CACHE_MAX_DIRS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StoreFileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
    mode: u32,
}

impl StoreFileStamp {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            mode: meta.permissions().mode() & 0o777,
        }
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CombinedStoreStamp {
    guests: Option<StoreFileStamp>,
    folder_guests: Option<StoreFileStamp>,
    store_tx: Option<StoreFileStamp>,
}

#[cfg(test)]
struct CachedGuestStore {
    stamp: CombinedStoreStamp,
    store: Arc<GuestStore>,
    last_used: u64,
}

#[cfg(test)]
static STORE_CACHE: LazyLock<Mutex<HashMap<PathBuf, CachedGuestStore>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static LEGACY_STORE_CACHE: LazyLock<Mutex<HashMap<PathBuf, CachedLegacyStore>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static STORE_CACHE_TICK: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LegacyStoreStamp {
    guests: Option<StoreFileStamp>,
    store_tx: Option<StoreFileStamp>,
}

struct CachedLegacyStore {
    stamp: LegacyStoreStamp,
    store: Arc<GuestStore>,
    last_used: u64,
}
#[cfg(test)]
static STORE_CACHE_DISK_LOADS: LazyLock<Mutex<HashMap<PathBuf, u64>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn store_file_stamp(path: &Path) -> io::Result<Option<StoreFileStamp>> {
    match fs::metadata(path) {
        Ok(meta) => Ok(Some(StoreFileStamp::from_metadata(&meta))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

pub(crate) fn invalidate_store_cache(dir: &Path) {
    #[cfg(test)]
    STORE_CACHE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(dir);
    LEGACY_STORE_CACHE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(dir);
}

#[cfg(test)]
fn store_cache_count_key(dir: &Path) -> PathBuf {
    fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf())
}

#[cfg(test)]
fn record_store_cache_disk_load_for_test(dir: &Path) {
    let mut counts = STORE_CACHE_DISK_LOADS
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    *counts.entry(store_cache_count_key(dir)).or_insert(0) += 1;
}

#[cfg(test)]
pub(crate) fn store_cache_disk_loads_for_test(dir: &Path) -> u64 {
    STORE_CACHE_DISK_LOADS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&store_cache_count_key(dir))
        .copied()
        .unwrap_or(0)
}

/// Read `guests.json` from a single open file descriptor, verify its stamp
/// against the same open descriptor and post-read path metadata, and return
/// `Some(stamp)` only when the path still points to the exact file we read.
/// An out-of-band replacement between open and post-read stat returns
/// `cacheable_stamp = None` so stale bytes are never cached under a new stamp.
fn read_store_and_verified_stamp(
    _dir: &Path,
    path: &Path,
    before_open: impl FnOnce(),
    after_fd_read: impl FnOnce(),
) -> io::Result<(GuestStore, Option<Option<StoreFileStamp>>)> {
    #[cfg(test)]
    record_store_cache_disk_load_for_test(_dir);
    // Repair permissions BEFORE opening so an owner-owned file with an
    // unreadable mode (e.g. 0000) is restored to 0600 before File::open.
    repair_mode(path, FILE_MODE)?;
    before_open();
    match fs::File::open(path) {
        Ok(mut file) => {
            let meta = file.metadata()?;
            if meta.permissions().mode() & 0o777 != FILE_MODE {
                file.set_permissions(fs::Permissions::from_mode(FILE_MODE))?;
            }
            let stamp_before = StoreFileStamp::from_metadata(&file.metadata()?);
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            let stamp_after = StoreFileStamp::from_metadata(&file.metadata()?);
            after_fd_read();
            let store = serde_json::from_slice(&bytes)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            let path_stamp = store_file_stamp(path)?;
            let cacheable_stamp = (stamp_before == stamp_after && path_stamp == Some(stamp_after))
                .then_some(Some(stamp_after));
            Ok((store, cacheable_stamp))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            after_fd_read();
            let path_stamp = store_file_stamp(path)?;
            let cacheable_stamp = path_stamp.is_none().then_some(None);
            Ok((GuestStore::default(), cacheable_stamp))
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
fn read_folder_store_and_verified_stamp(
    path: &Path,
) -> io::Result<(FolderGuestStore, Option<Option<StoreFileStamp>>)> {
    repair_mode(path, FILE_MODE)?;
    match fs::File::open(path) {
        Ok(mut file) => {
            let meta = file.metadata()?;
            if meta.permissions().mode() & 0o777 != FILE_MODE {
                file.set_permissions(fs::Permissions::from_mode(FILE_MODE))?;
            }
            let stamp_before = StoreFileStamp::from_metadata(&file.metadata()?);
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            let stamp_after = StoreFileStamp::from_metadata(&file.metadata()?);
            let store = serde_json::from_slice(&bytes)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            let path_stamp = store_file_stamp(path)?;
            let cacheable_stamp = (stamp_before == stamp_after && path_stamp == Some(stamp_after))
                .then_some(Some(stamp_after));
            Ok((store, cacheable_stamp))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let path_stamp = store_file_stamp(path)?;
            let cacheable_stamp = path_stamp.is_none().then_some(None);
            Ok((FolderGuestStore::default(), cacheable_stamp))
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
pub(crate) static FAIL_STORE_WRITE_PATH: LazyLock<Mutex<HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

#[cfg(test)]
pub(crate) static FAIL_STORE_REMOVE_PATH: LazyLock<Mutex<HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

#[cfg(test)]
pub(crate) static FAIL_DIR_SYNC_PATH: LazyLock<Mutex<HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Make the renames and unlinks already done in `dir` survive a system crash:
/// a file's own `fsync` does not persist its directory entry.
fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(test)]
    {
        let mut fail = FAIL_DIR_SYNC_PATH
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if fail.remove(dir) {
            return Err(io::Error::other("injected directory sync failure"));
        }
    }
    fs::File::open(dir)?.sync_all()
}

/// The directory holding `path`, for [`sync_dir`].
fn parent_dir(path: &Path) -> &Path {
    path.parent().unwrap_or_else(|| Path::new("."))
}

fn write_store_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    #[cfg(test)]
    {
        let mut fail = FAIL_STORE_WRITE_PATH
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if fail.remove(path) {
            return Err(io::Error::other("injected store write failure"));
        }
    }
    write_private(path, bytes)
}

fn remove_store_file(path: &Path) -> io::Result<()> {
    #[cfg(test)]
    {
        let mut fail = FAIL_STORE_REMOVE_PATH
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if fail.remove(path) {
            return Err(io::Error::other("injected store remove failure"));
        }
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Drop unused invites past [`EXPIRED_INVITE_RETENTION_MS`].
fn retain_live_invites(invites: &mut Vec<InviteRecord>, now: u64) {
    invites.retain(|invite| {
        invite.used_by.is_some()
            || invite
                .expires_ms
                .saturating_add(EXPIRED_INVITE_RETENTION_MS)
                > now
    });
}

/// The retention every commit of `guests.json` applies.
fn retain_legacy(store: &mut GuestStore, now: u64) {
    retain_live_invites(&mut store.invites, now);
    super::owner::prune(&mut store.owners, now);
}

/// The retention every commit of `folder_guests.json` applies.
fn retain_folder(store: &mut FolderGuestStore, now: u64) {
    retain_live_invites(&mut store.invites, now);
}

/// Replace `guests.json` with `store` and drop the cached stores.
fn write_legacy_unlocked(dir: &Path, store: &GuestStore) -> io::Result<()> {
    write_store_file(&dir.join(GUESTS_FILE), &serde_json::to_vec_pretty(store)?)?;
    invalidate_store_cache(dir);
    Ok(())
}

/// Replace `folder_guests.json` with `store` and drop the cached stores.
fn write_folder_unlocked(dir: &Path, store: &FolderGuestStore) -> io::Result<()> {
    write_store_file(
        &dir.join(FOLDER_GUESTS_FILE),
        &serde_json::to_vec_pretty(store)?,
    )?;
    invalidate_store_cache(dir);
    Ok(())
}

/// Commit a changed `guests.json` alone, under the already-held store lock:
/// its retention, then the write. The one single-partition commit path, so a
/// caller choosing the partition never re-implements its rules.
fn commit_legacy_unlocked(dir: &Path, store: &mut GuestStore) -> io::Result<()> {
    retain_legacy(store, now_ms());
    write_legacy_unlocked(dir, store)
}

/// [`commit_legacy_unlocked`] for `folder_guests.json`.
fn commit_folder_unlocked(dir: &Path, store: &mut FolderGuestStore) -> io::Result<()> {
    retain_folder(store, now_ms());
    write_folder_unlocked(dir, store)
}

fn partition_store(store: &GuestStore) -> (GuestStore, FolderGuestStore) {
    let (folder_guests, single_guests): (Vec<_>, Vec<_>) = store
        .guests
        .iter()
        .cloned()
        .partition(|guest| guest.grant.is_folder());
    let (folder_invites, single_invites): (Vec<_>, Vec<_>) = store
        .invites
        .iter()
        .cloned()
        .partition(|invite| invite.grant.is_folder());
    (
        GuestStore {
            guests: single_guests,
            invites: single_invites,
            owners: store.owners.clone(),
        },
        FolderGuestStore {
            guests: folder_guests,
            invites: folder_invites,
        },
    )
}

fn diff_legacy_ops(
    before: &GuestStore,
    after: &GuestStore,
    relabel_rev: Option<Option<u64>>,
) -> Vec<LegacyTxOp> {
    let mut ops = Vec::new();
    for after_guest in &after.guests {
        let Some(before_guest) = before
            .guests
            .iter()
            .find(|guest| guest.guest_id == after_guest.guest_id)
        else {
            continue;
        };
        if !before_guest.revoked && after_guest.revoked {
            ops.push(LegacyTxOp::RevokeGuest {
                guest_id: after_guest.guest_id.clone(),
                revoked_ms: after_guest.revoked_ms,
            });
        }
        if !after_guest.revoked
            && (before_guest.machine_label != after_guest.machine_label
                || before_guest.machine_label_rev != after_guest.machine_label_rev)
        {
            let requested_rev = relabel_rev.unwrap_or_else(|| {
                (after_guest.machine_label_rev != before_guest.machine_label_rev)
                    .then_some(after_guest.machine_label_rev)
            });
            ops.push(LegacyTxOp::RelabelGuest {
                guest_id: after_guest.guest_id.clone(),
                machine_label: after_guest.machine_label.clone(),
                machine_label_rev: after_guest.machine_label_rev,
                requested_rev,
                prior_label: Some(before_guest.machine_label.clone()),
                prior_rev: Some(before_guest.machine_label_rev),
            });
        }
    }
    for after_invite in &after.invites {
        let Some(before_invite) = before
            .invites
            .iter()
            .find(|invite| invite.invite_id == after_invite.invite_id)
        else {
            continue;
        };
        if after_invite.used_by.is_none()
            && (before_invite.machine_label != after_invite.machine_label
                || before_invite.machine_label_rev != after_invite.machine_label_rev)
        {
            let requested_rev = relabel_rev.unwrap_or_else(|| {
                (after_invite.machine_label_rev != before_invite.machine_label_rev)
                    .then_some(after_invite.machine_label_rev)
            });
            ops.push(LegacyTxOp::RelabelInvite {
                invite_id: after_invite.invite_id.clone(),
                machine_label: after_invite.machine_label.clone(),
                machine_label_rev: after_invite.machine_label_rev,
                requested_rev,
                prior_label: Some(before_invite.machine_label.clone()),
                prior_rev: Some(before_invite.machine_label_rev),
            });
        }
    }
    ops
}

fn should_apply_relabel_op(
    current_label: &str,
    current_rev: u64,
    target_label: &str,
    target_rev: u64,
    requested_rev: Option<u64>,
    prior_label: Option<&str>,
    prior_rev: Option<u64>,
) -> bool {
    if let Some(req_rev) = requested_rev {
        return req_rev > current_rev;
    }
    // Unversioned relabel replay: apply only if the row has not been changed
    // by an intervening write since the interrupted transaction began.
    if let (Some(prev_label), Some(prev_rev)) = (prior_label, prior_rev) {
        return current_label == prev_label
            && current_rev == prev_rev
            && current_label != target_label;
    }
    // Back-compat with older journals lacking `prior_label`/`prior_rev`.
    if target_rev > 0 {
        target_rev > current_rev
    } else {
        current_rev == 0 && current_label != target_label
    }
}

fn apply_legacy_ops(current: &mut GuestStore, ops: &[LegacyTxOp]) -> bool {
    let mut changed = false;
    for op in ops {
        match op {
            LegacyTxOp::RevokeGuest {
                guest_id,
                revoked_ms,
            } => {
                if let Some(guest) = current
                    .guests
                    .iter_mut()
                    .find(|guest| guest.guest_id == *guest_id && !guest.revoked)
                {
                    guest.revoked = true;
                    guest.revoked_ms = *revoked_ms;
                    changed = true;
                }
            }
            LegacyTxOp::RelabelGuest {
                guest_id,
                machine_label,
                machine_label_rev,
                requested_rev,
                prior_label,
                prior_rev,
            } => {
                if let Some(guest) = current
                    .guests
                    .iter_mut()
                    .find(|guest| guest.guest_id == *guest_id && !guest.revoked)
                {
                    if should_apply_relabel_op(
                        &guest.machine_label,
                        guest.machine_label_rev,
                        machine_label,
                        *machine_label_rev,
                        *requested_rev,
                        prior_label.as_deref(),
                        *prior_rev,
                    ) {
                        guest.machine_label = machine_label.clone();
                        if let Some(req_rev) = requested_rev {
                            guest.machine_label_rev = *req_rev;
                        } else if *machine_label_rev > guest.machine_label_rev {
                            guest.machine_label_rev = *machine_label_rev;
                        }
                        changed = true;
                    }
                }
            }
            LegacyTxOp::RelabelInvite {
                invite_id,
                machine_label,
                machine_label_rev,
                requested_rev,
                prior_label,
                prior_rev,
            } => {
                if let Some(invite) = current
                    .invites
                    .iter_mut()
                    .find(|invite| invite.invite_id == *invite_id && invite.used_by.is_none())
                {
                    if should_apply_relabel_op(
                        &invite.machine_label,
                        invite.machine_label_rev,
                        machine_label,
                        *machine_label_rev,
                        *requested_rev,
                        prior_label.as_deref(),
                        *prior_rev,
                    ) {
                        invite.machine_label = machine_label.clone();
                        if let Some(req_rev) = requested_rev {
                            invite.machine_label_rev = *req_rev;
                        } else if *machine_label_rev > invite.machine_label_rev {
                            invite.machine_label_rev = *machine_label_rev;
                        }
                        changed = true;
                    }
                }
            }
        }
    }
    changed
}

/// Complete any interrupted mixed-scope transaction recorded in `store-tx.json`
/// under the store lock before reading or modifying either store file.
///
/// Compares the current on-disk `guests.json` SHA-256 against the journal's
/// `pre_legacy_sha256` and `post_legacy_sha256`:
/// - Matching `post_legacy_sha256`: `guests.json` already reflects the commit;
///   only finish `folder_guests.json`.
/// - Matching `pre_legacy_sha256`: `guests.json` was untouched since the tx
///   began; safe to roll both files forward.
/// - Matching neither (e.g. a rolled-back binary modified `guests.json`, such
///   as revoking a different single-agent or owner-browser grant): NEVER
///   overwrite `guests.json` with `tx.legacy`. Instead apply only the narrow
///   interrupted [`LegacyTxOp`] delta (which can revoke or relabel active
///   records, never resurrect a revoked or removed record) onto current
///   `guests.json`, finish `folder_guests.json`, and drop `store-tx.json`.
fn apply_pending_tx_legacy_unlocked(dir: &Path, tx: &PendingStoreTx) -> io::Result<()> {
    let guests_path = dir.join(GUESTS_FILE);
    let current_legacy_bytes = read_private(&guests_path)?;
    let current_legacy_sha256 = current_legacy_bytes.as_deref().map(sha256_hex);

    if tx.post_legacy_sha256.is_some() && current_legacy_sha256 == tx.post_legacy_sha256 {
        // `guests.json` already holds the committed transaction state.
    } else if tx.post_legacy_sha256.is_some() && current_legacy_sha256 == tx.pre_legacy_sha256 {
        if !tx.legacy.guests.is_empty()
            || !tx.legacy.invites.is_empty()
            || !tx.legacy.owners.is_empty()
            || guests_path.exists()
        {
            write_store_file(&guests_path, &serde_json::to_vec_pretty(&tx.legacy)?)?;
        }
    } else if !tx.legacy_ops.is_empty() {
        let mut current_legacy: GuestStore = match current_legacy_bytes {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?,
            None => GuestStore::default(),
        };
        if apply_legacy_ops(&mut current_legacy, &tx.legacy_ops) {
            write_store_file(&guests_path, &serde_json::to_vec_pretty(&current_legacy)?)?;
        }
    }
    Ok(())
}

/// Retire `store-tx.json` after its commit or rollback finished: try to unlink
/// it durably (the directory synced) first; if that fails, durably mark
/// `completed: true` in `store-tx.json` so no later read, even after a system
/// crash, can replay the stale snapshot over a newer mutation. Returns `Err`
/// if neither durable unlink nor durable completion succeeds (failing closed
/// so newer mutations cannot proceed behind an active journal).
fn retire_pending_tx_unlocked(tx_path: &Path, tx: &PendingStoreTx) -> io::Result<()> {
    let dir = parent_dir(tx_path);
    if remove_store_file(tx_path)
        .and_then(|()| sync_dir(dir))
        .is_ok()
    {
        return Ok(());
    }
    let mut completed = tx.clone();
    completed.completed = true;
    write_store_file(tx_path, &serde_json::to_vec_pretty(&completed)?)?;
    sync_dir(dir)
}

fn recover_pending_tx_unlocked(dir: &Path) -> io::Result<()> {
    let tx_path = dir.join(STORE_TX_FILE);
    let Some(bytes) = read_private(&tx_path)? else {
        return Ok(());
    };
    let tx: PendingStoreTx = serde_json::from_slice(&bytes)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if tx.completed {
        let _ = remove_store_file(&tx_path);
        return Ok(());
    }
    apply_pending_tx_legacy_unlocked(dir, &tx)?;
    let folder_path = dir.join(FOLDER_GUESTS_FILE);
    if !tx.folder.guests.is_empty() || !tx.folder.invites.is_empty() || folder_path.exists() {
        write_store_file(&folder_path, &serde_json::to_vec_pretty(&tx.folder)?)?;
    }
    // The finished store files must be durable before the journal that would
    // finish them again is gone.
    sync_dir(dir)?;
    retire_pending_tx_unlocked(&tx_path, &tx)?;
    invalidate_store_cache(dir);
    Ok(())
}

/// Recover ONLY the `guests.json` portion of any pending mixed-scope journal
/// without touching `folder_guests.json`. Keeps Legacy/owner-browser operations
/// independent of an unreadable or unwritable Folder partition.
fn recover_pending_tx_legacy_only_unlocked(dir: &Path) -> io::Result<()> {
    let tx_path = dir.join(STORE_TX_FILE);
    let Some(bytes) = read_private(&tx_path)? else {
        return Ok(());
    };
    let tx: PendingStoreTx = serde_json::from_slice(&bytes)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if tx.completed {
        return Ok(());
    }
    apply_pending_tx_legacy_unlocked(dir, &tx)?;
    invalidate_store_cache(dir);
    Ok(())
}

/// One partition file: `None` when it does not exist.
fn read_partition_unlocked<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    read_private(path)?
        .map(|bytes| {
            serde_json::from_slice(&bytes)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
        })
        .transpose()
}

/// `guests.json` after journal recovery: `None` when it does not exist.
fn read_legacy_store_unlocked(dir: &Path) -> io::Result<Option<GuestStore>> {
    recover_pending_tx_legacy_only_unlocked(dir)?;
    read_partition_unlocked(&dir.join(GUESTS_FILE))
}

/// `folder_guests.json` after journal recovery: `None` when it does not exist.
fn read_folder_store_unlocked(dir: &Path) -> io::Result<Option<FolderGuestStore>> {
    recover_pending_tx_unlocked(dir)?;
    read_partition_unlocked(&dir.join(FOLDER_GUESTS_FILE))
}

fn load_legacy_store_unlocked(dir: &Path) -> io::Result<GuestStore> {
    Ok(read_legacy_store_unlocked(dir)?.unwrap_or_default())
}

fn load_folder_store_unlocked(dir: &Path) -> io::Result<FolderGuestStore> {
    Ok(read_folder_store_unlocked(dir)?.unwrap_or_default())
}

/// `guests.json` for a destructive cleanup: `None` while the file is absent,
/// so a store missing mid-restore is never mistaken for one without guests.
pub(crate) fn load_existing_legacy_store(dir: &Path) -> io::Result<Option<GuestStore>> {
    with_lock(dir, || read_legacy_store_unlocked(dir))
}

/// [`load_existing_legacy_store`] for `folder_guests.json`.
pub(crate) fn load_existing_folder_store(dir: &Path) -> io::Result<Option<FolderGuestStore>> {
    with_lock(dir, || read_folder_store_unlocked(dir))
}

/// Check under an already-held [`with_lock`] whether `guest_id` is currently
/// active and has `share_gram == true` in its partition (`guests.json` for
/// single-agent grants, `folder_guests.json` for folder grants).
pub(crate) fn is_guest_sharing_gram_unlocked(
    dir: &Path,
    is_folder: bool,
    guest_id: &str,
) -> io::Result<bool> {
    if is_folder {
        let store = load_folder_store_unlocked(dir)?;
        Ok(store
            .guests
            .iter()
            .any(|g| g.guest_id == guest_id && !g.revoked && g.share_gram))
    } else {
        let store = load_legacy_store_unlocked(dir)?;
        Ok(store
            .guests
            .iter()
            .any(|g| g.guest_id == guest_id && !g.revoked && g.share_gram))
    }
}

/// What a combined load saw of `folder_guests.json`.
#[derive(Debug)]
pub(crate) enum FolderPartition {
    /// Its records are part of the loaded store.
    Loaded,
    /// It, or the mixed-scope journal that finishes it, could not be read or
    /// recovered: the loaded store holds only `guests.json`'s records. Never
    /// authoritative: a record missing from the store is unknown, not absent.
    Unreadable(io::Error),
}

impl FolderPartition {
    /// Fail closed: `Err` while unreadable, for any answer or write that
    /// depends on folder records.
    pub(crate) fn require(&self) -> io::Result<()> {
        match self {
            Self::Loaded => Ok(()),
            Self::Unreadable(err) => Err(io::Error::new(
                err.kind(),
                format!("folder guest store unavailable: {err}"),
            )),
        }
    }

    /// [`Self::require`] unless `guests.json` already resolved the answer
    /// (`resolved`): it holds the explicit target, so folder records cannot
    /// change it.
    pub(crate) fn require_unless(&self, resolved: bool) -> io::Result<()> {
        if resolved {
            Ok(())
        } else {
            self.require()
        }
    }
}

/// Both partitions as one store (`guests.json`'s records first) and whether
/// `folder_guests.json`'s records are in it.
#[derive(Debug)]
pub(crate) struct SplitStore {
    pub(crate) store: GuestStore,
    pub(crate) folder: FolderPartition,
}

/// The combined load. An unreadable `folder_guests.json` never fails it, so
/// whatever `guests.json` resolves keeps working; callers check
/// [`SplitStore::folder`] before relying on folder records being complete.
fn load_split_store_unlocked(dir: &Path) -> io::Result<SplitStore> {
    // Full journal recovery first; when it fails, the legacy-only recovery in
    // `load_legacy_store_unlocked` still finishes `guests.json`.
    let folder = load_folder_store_unlocked(dir);
    let mut store = load_legacy_store_unlocked(dir)?;
    let folder = match folder {
        Ok(folder) => {
            store.guests.extend(folder.guests);
            store.invites.extend(folder.invites);
            FolderPartition::Loaded
        }
        Err(err) => FolderPartition::Unreadable(err),
    };
    Ok(SplitStore { store, folder })
}

/// Write only the store file(s) whose content actually changed. Single-scope
/// mutations write a single file via atomic rename without ever touching the
/// unaffected store file; mixed-scope mutations journal both target states into
/// `store-tx.json` first and roll back cleanly on second-file failure (or roll
/// forward on crash recovery).
fn write_store_diff_unlocked(
    dir: &Path,
    legacy_before: &GuestStore,
    folder_before: &FolderGuestStore,
    legacy_after: &GuestStore,
    folder_after: &FolderGuestStore,
    relabel_rev: Option<Option<u64>>,
) -> io::Result<()> {
    let guests_path = dir.join(GUESTS_FILE);
    let folder_path = dir.join(FOLDER_GUESTS_FILE);
    let legacy_changed = legacy_after != legacy_before
        || (!legacy_after.guests.is_empty()
            || !legacy_after.invites.is_empty()
            || !legacy_after.owners.is_empty())
            && !guests_path.exists();
    let folder_changed = folder_after != folder_before
        || (!folder_after.guests.is_empty() || !folder_after.invites.is_empty())
            && !folder_path.exists();

    match (legacy_changed, folder_changed) {
        (false, false) => Ok(()),
        (true, false) => write_legacy_unlocked(dir, legacy_after),
        (false, true) => write_folder_unlocked(dir, folder_after),
        (true, true) => {
            let legacy_bytes = serde_json::to_vec_pretty(legacy_after)?;
            let folder_bytes = serde_json::to_vec_pretty(folder_after)?;
            let legacy_before_bytes = read_private(&guests_path)?;
            let pre_legacy_sha256 = legacy_before_bytes.as_deref().map(sha256_hex);
            let post_legacy_sha256 = Some(sha256_hex(&legacy_bytes));
            let legacy_ops = diff_legacy_ops(legacy_before, legacy_after, relabel_rev);
            let tx_path = dir.join(STORE_TX_FILE);
            let pending_tx = PendingStoreTx {
                pre_legacy_sha256,
                post_legacy_sha256,
                legacy_ops,
                legacy: legacy_after.clone(),
                folder: folder_after.clone(),
                completed: false,
            };
            let tx_bytes = serde_json::to_vec_pretty(&pending_tx)?;
            write_store_file(&tx_path, &tx_bytes)?;
            // The journal must be durable before either store file changes,
            // or a crash could keep one half of the commit with nothing to
            // finish or undo it.
            if let Err(err) = sync_dir(dir) {
                let _ = remove_store_file(&tx_path);
                return Err(err);
            }
            if let Err(err) = write_store_file(&guests_path, &legacy_bytes) {
                let _ = retire_pending_tx_unlocked(&tx_path, &pending_tx);
                invalidate_store_cache(dir);
                return Err(err);
            }
            if let Err(err) = write_store_file(&folder_path, &folder_bytes) {
                // Attempt clean rollback of `guests.json` so neither file
                // reflects a partial commit. If rollback itself fails, leave
                // `store-tx.json` in place so the next reader rolls forward to
                // the consistent committed pair.
                let rolled_back = match legacy_before_bytes {
                    Some(bytes) => write_private(&guests_path, &bytes).is_ok(),
                    None => fs::remove_file(&guests_path).is_ok(),
                };
                if rolled_back {
                    let _ = retire_pending_tx_unlocked(&tx_path, &pending_tx);
                }
                invalidate_store_cache(dir);
                return Err(err);
            }
            invalidate_store_cache(dir);
            // Both files are committed; until their entries are durable the
            // journal stays active, so a crash rolls forward to this pair.
            sync_dir(dir)?;
            retire_pending_tx_unlocked(&tx_path, &pending_tx)?;
            Ok(())
        }
    }
}

/// [`load_split_store_unlocked`] under the store lock.
pub(crate) fn load_split_store(dir: &Path) -> io::Result<SplitStore> {
    with_lock(dir, || load_split_store_unlocked(dir))
}

/// Both partitions, or the error when either cannot be read.
#[cfg(test)]
pub(crate) fn load_store(dir: &Path) -> io::Result<GuestStore> {
    let split = load_split_store(dir)?;
    match split.folder {
        FolderPartition::Loaded => Ok(split.store),
        FolderPartition::Unreadable(err) => Err(err),
    }
}

/// Load ONLY the legacy `guests.json` partition (single-agent grants, legacy
/// invites, and owner-browser grants) without failing on an unreadable
/// `folder_guests.json`.
pub(crate) fn load_legacy_store(dir: &Path) -> io::Result<GuestStore> {
    with_lock(dir, || load_legacy_store_unlocked(dir))
}

/// Load ONLY the folder `folder_guests.json` partition.
pub(crate) fn load_folder_store(dir: &Path) -> io::Result<FolderGuestStore> {
    with_lock(dir, || load_folder_store_unlocked(dir))
}

/// Cached read of ONLY `guests.json` (used by owner-browser hot paths so an
/// unreadable `folder_guests.json` never disables valid owner-browser grants).
pub(crate) fn load_legacy_store_cached(dir: &Path) -> io::Result<Arc<GuestStore>> {
    ensure_dir(dir)?;
    let path = dir.join(GUESTS_FILE);
    let tx_path = dir.join(STORE_TX_FILE);
    let current_stamp = LegacyStoreStamp {
        guests: store_file_stamp(&path)?,
        store_tx: store_file_stamp(&tx_path)?,
    };
    if current_stamp.store_tx.is_none()
        && current_stamp
            .guests
            .is_none_or(|stamp| stamp.mode == FILE_MODE)
    {
        let mut cache = LEGACY_STORE_CACHE
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = cache.get_mut(dir) {
            if entry.stamp == current_stamp {
                entry.last_used = STORE_CACHE_TICK.fetch_add(1, Ordering::Relaxed);
                return Ok(Arc::clone(&entry.store));
            }
        }
    }

    let (store, cacheable_stamp) = with_lock(dir, || {
        recover_pending_tx_legacy_only_unlocked(dir)?;
        let (store, guests_stamp) = read_store_and_verified_stamp(dir, &path, || {}, || {})?;
        let tx_stamp = store_file_stamp(&tx_path)?;
        let combined = tx_stamp
            .is_none()
            .then(|| {
                guests_stamp.map(|guests| LegacyStoreStamp {
                    guests,
                    store_tx: None,
                })
            })
            .flatten();
        Ok((store, combined))
    })?;

    let store = Arc::new(store);
    let mut cache = LEGACY_STORE_CACHE
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(loaded_stamp) = cacheable_stamp {
        if !cache.contains_key(dir) && cache.len() >= STORE_CACHE_MAX_DIRS {
            if let Some(evict) = cache
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| key.clone())
            {
                cache.remove(&evict);
            }
        }
        cache.insert(
            dir.to_path_buf(),
            CachedLegacyStore {
                stamp: loaded_stamp,
                store: Arc::clone(&store),
                last_used: STORE_CACHE_TICK.fetch_add(1, Ordering::Relaxed),
            },
        );
    } else {
        cache.remove(dir);
    }
    Ok(store)
}

/// Read-modify-write ONLY `guests.json` under the store lock (used by
/// owner-browser operations so an unreadable `folder_guests.json` never blocks
/// owner-browser admission, renewal, or removal).
pub(crate) fn update_legacy_store<T>(
    dir: &Path,
    mutate: impl FnOnce(&mut GuestStore) -> (T, bool),
) -> io::Result<T> {
    with_lock(dir, || {
        let mut store = load_legacy_store_unlocked(dir)?;
        let (value, changed) = mutate(&mut store);
        if changed {
            commit_legacy_unlocked(dir, &mut store)?;
        }
        Ok(value)
    })
}

/// Cached read of `guests.json` (and `folder_guests.json`) validated against
/// each file's metadata stamp (`dev`, `ino`, `len`, `mtime`, `ctime`, `mode`)
/// and invalidated on every local store write. Avoids lock + open + JSON parse
/// on hot paths such as per-frame `pane.input.stream` owner-gate checks while
/// observing revocations, scope changes, and external file replacements
/// immediately.
#[cfg(test)]
pub(crate) fn load_store_cached(dir: &Path) -> io::Result<Arc<GuestStore>> {
    load_store_cached_with_hooks(dir, || {}, || {})
}

#[cfg(test)]
fn load_store_cached_with_hooks(
    dir: &Path,
    before_open: impl FnOnce(),
    after_fd_read: impl FnOnce(),
) -> io::Result<Arc<GuestStore>> {
    // Preserve `load_store`'s directory creation/permission repair contract
    // before statting `guests.json` or serving a warm cache hit (handles both
    // missing search bit `0000` and widened modes like `0755`).
    ensure_dir(dir)?;
    let path = dir.join(GUESTS_FILE);
    let folder_path = dir.join(FOLDER_GUESTS_FILE);
    let tx_path = dir.join(STORE_TX_FILE);
    let current_stamp = CombinedStoreStamp {
        guests: store_file_stamp(&path)?,
        folder_guests: store_file_stamp(&folder_path)?,
        store_tx: store_file_stamp(&tx_path)?,
    };
    if current_stamp.store_tx.is_none()
        && current_stamp
            .guests
            .is_none_or(|stamp| stamp.mode == FILE_MODE)
        && current_stamp
            .folder_guests
            .is_none_or(|stamp| stamp.mode == FILE_MODE)
    {
        let mut cache = STORE_CACHE.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = cache.get_mut(dir) {
            if entry.stamp == current_stamp {
                entry.last_used = STORE_CACHE_TICK.fetch_add(1, Ordering::Relaxed);
                return Ok(Arc::clone(&entry.store));
            }
        }
    }

    let (store, cacheable_stamp) = with_lock(dir, || {
        recover_pending_tx_unlocked(dir)?;
        let (mut store, guests_stamp) =
            read_store_and_verified_stamp(dir, &path, before_open, after_fd_read)?;
        let (folder_store, folder_stamp) = read_folder_store_and_verified_stamp(&folder_path)?;
        store.guests.extend(folder_store.guests);
        store.invites.extend(folder_store.invites);
        let tx_stamp = store_file_stamp(&tx_path)?;
        let combined = tx_stamp
            .is_none()
            .then(|| {
                guests_stamp
                    .zip(folder_stamp)
                    .map(|(guests, folder_guests)| CombinedStoreStamp {
                        guests,
                        folder_guests,
                        store_tx: None,
                    })
            })
            .flatten();
        Ok((store, combined))
    })?;

    let store = Arc::new(store);
    let mut cache = STORE_CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(loaded_stamp) = cacheable_stamp {
        if !cache.contains_key(dir) && cache.len() >= STORE_CACHE_MAX_DIRS {
            if let Some(evict) = cache
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| key.clone())
            {
                cache.remove(&evict);
            }
        }
        cache.insert(
            dir.to_path_buf(),
            CachedGuestStore {
                stamp: loaded_stamp,
                store: Arc::clone(&store),
                last_used: STORE_CACHE_TICK.fetch_add(1, Ordering::Relaxed),
            },
        );
    } else {
        cache.remove(dir);
    }
    Ok(store)
}

/// [`update_partitions`] for a mutation that `guests.json` alone resolves:
/// while `folder_guests.json` is unreadable it sees only `guests.json`'s
/// records, and adding a folder record is refused.
pub(crate) fn update_store<T>(
    dir: &Path,
    mutate: impl FnOnce(&mut GuestStore) -> (T, bool),
) -> io::Result<T> {
    update_partitions(dir, None, |store, _| Ok(mutate(store)))
}

/// Read-modify-write both partitions under the lock; the one write path for
/// guest and invite records. The store is written only when `mutate` reports
/// a change, and only the partition(s) it changed.
///
/// With `folder_guests.json` unreadable, `mutate` sees `guests.json`'s records
/// only: an operation that needs folder records (a target `guests.json` does
/// not hold, or every record) must call [`FolderPartition::require`] and fail
/// closed. A mutation that would change the folder partition is refused, so
/// `folder_guests.json` is never written from a load that could not read it,
/// while `guests.json`-only changes still commit.
fn update_partitions<T>(
    dir: &Path,
    relabel_rev: Option<Option<u64>>,
    mutate: impl FnOnce(&mut GuestStore, &FolderPartition) -> io::Result<(T, bool)>,
) -> io::Result<T> {
    with_lock(dir, || {
        let SplitStore { mut store, folder } = load_split_store_unlocked(dir)?;
        let (legacy_before, folder_before) = partition_store(&store);
        let (value, changed) = mutate(&mut store, &folder)?;
        if changed {
            let (mut legacy_after, mut folder_after) = partition_store(&store);
            // Determine which partition(s) the requested operation actually
            // mutated BEFORE applying retention cleanup so a single-scope
            // folder mutation never writes `guests.json` solely for unrelated
            // legacy retention cleanup (and vice versa).
            let legacy_mutated = legacy_after != legacy_before;
            let folder_mutated = folder_after != folder_before;
            if folder_mutated {
                folder.require()?;
            }
            let now = now_ms();
            if legacy_mutated {
                retain_legacy(&mut legacy_after, now);
            }
            if folder_mutated {
                retain_folder(&mut folder_after, now);
            }
            write_store_diff_unlocked(
                dir,
                &legacy_before,
                &folder_before,
                &legacy_after,
                &folder_after,
                relabel_rev,
            )?;
        }
        Ok(value)
    })
}

/// At least one non-revoked guest, one unexpired unused invite, one live
/// owner grant, or a revoke (or an owner grant's expiry) within
/// [`REVOKED_LINK_GRACE_MS`]. Checks Legacy (`guests.json`) and Folder
/// (`folder_guests.json`) partitions independently so an unreadable Folder
/// file never disables link demand for valid Legacy/owner-browser grants.
pub(crate) fn link_wanted_in(dir: &Path, now: u64) -> bool {
    let legacy_wants = load_legacy_store(dir).is_ok_and(|store| {
        store.guests.iter().any(|guest| {
            !guest.revoked
                || guest
                    .revoked_ms
                    .is_some_and(|at| now < at.saturating_add(REVOKED_LINK_GRACE_MS))
        }) || store.invites.iter().any(|invite| invite.pending(now))
            || store.owners.iter().any(|grant| grant.wants_link(now))
    });
    if legacy_wants {
        return true;
    }
    let folder_wants = with_lock(dir, || load_folder_store_unlocked(dir)).is_ok_and(|folder| {
        folder.guests.iter().any(|guest| {
            !guest.revoked
                || guest
                    .revoked_ms
                    .is_some_and(|at| now < at.saturating_add(REVOKED_LINK_GRACE_MS))
        }) || folder.invites.iter().any(|invite| invite.pending(now))
    });
    if folder_wants {
        return true;
    }
    super::mcp::wants_link_in(dir, now)
}

/// Record a resumed agent's new harness session on an active guest's grant.
/// Returns whether the stored grant changed.
pub(crate) fn update_grant_session(
    dir: &Path,
    guest_id: &str,
    session: &crate::api::schema::AgentSessionInfo,
) -> io::Result<bool> {
    update_legacy_store(dir, |store| {
        let Some(guest) = store
            .guests
            .iter_mut()
            .find(|guest| guest.guest_id == guest_id && !guest.revoked && !guest.grant.is_folder())
        else {
            return (false, false);
        };
        let changed = guest.grant.agent_session.as_ref() != Some(session);
        if changed {
            guest.grant.agent_session = Some(session.clone());
            // In a terminal the grant followed the agent to, its new
            // session's Grams are the agent's too.
            if !guest.terminal_sessions.is_empty() && !guest.terminal_sessions.contains(session) {
                guest.terminal_sessions.push(session.clone());
            }
        }
        (changed, changed)
    })
}

/// The granted agent (this terminal, name and kind) runs `session` in a
/// terminal its grant followed it to: that session's Grams are the agent's
/// for every active guest and pending invite holding it there. Grants in the
/// terminal the guest accepted keep every session already. Returns whether
/// anything changed.
pub(crate) fn note_terminal_session(
    dir: &Path,
    terminal_id: &str,
    name: &str,
    kind: &str,
    session: &AgentSessionInfo,
) -> io::Result<bool> {
    let holds = |grant: &GuestGrantInfo, sessions: &[AgentSessionInfo]| {
        !sessions.is_empty()
            && !sessions.contains(session)
            && super::grant_names(grant, terminal_id, Some(name), kind)
    };
    update_legacy_store(dir, |store| {
        let mut changed = false;
        for guest in store
            .guests
            .iter_mut()
            .filter(|guest| !guest.revoked && holds(&guest.grant, &guest.terminal_sessions))
        {
            guest.terminal_sessions.push(session.clone());
            changed = true;
        }
        let now = now_ms();
        for invite in store
            .invites
            .iter_mut()
            .filter(|invite| invite.pending(now) && holds(&invite.grant, &invite.terminal_sessions))
        {
            invite.terminal_sessions.push(session.clone());
            changed = true;
        }
        (changed, changed)
    })
}

/// The active grant of this guest as stored now.
pub(crate) fn active_grant(dir: &Path, guest_id: &str) -> Option<GuestGrantInfo> {
    active_record(dir, guest_id).map(|guest| guest.grant)
}

/// Look up a guest record by explicit `guest_id`, checking `guests.json` first
/// so a damaged `folder_guests.json` never disconnects valid single-agent
/// guests.
fn find_guest_by_id(dir: &Path, guest_id: &str) -> io::Result<Option<GuestRecord>> {
    if let Some(guest) = load_legacy_store(dir)?
        .guests
        .into_iter()
        .find(|guest| guest.guest_id == guest_id)
    {
        return Ok(Some(guest));
    }
    Ok(load_folder_store(dir)?
        .guests
        .into_iter()
        .find(|guest| guest.guest_id == guest_id))
}

/// This guest's record as stored now, unless it was revoked or removed (or
/// the store cannot be read).
pub(crate) fn active_record(dir: &Path, guest_id: &str) -> Option<GuestRecord> {
    find_guest_by_id(dir, guest_id)
        .ok()?
        .filter(|guest| !guest.revoked)
}

/// The owner renamed the agent in `terminal_id` from `old` to `new`: every
/// active guest and pending invite granted that agent (this terminal, the
/// old name, this kind) now names it `new`, and each guest remembers the
/// name it had for its Gram from before `now`. With no `old` the agent had
/// no name, and the grants of this terminal and kind follow from whatever
/// name they last knew it by. Returns whether anything changed.
pub(crate) fn rename_grants(
    dir: &Path,
    terminal_id: &str,
    old: Option<&str>,
    new: &str,
    kind: &str,
    now: u64,
) -> io::Result<bool> {
    let follows = |grant: &GuestGrantInfo| match old {
        Some(old) => super::grant_names(grant, terminal_id, Some(old), kind),
        None => {
            grant.agent_name.as_deref().is_some_and(|name| name != new)
                && super::grant_holds(grant, terminal_id, kind)
        }
    };
    update_legacy_store(dir, |store| {
        let mut changed = false;
        for guest in store
            .guests
            .iter_mut()
            .filter(|guest| !guest.revoked && follows(&guest.grant))
        {
            if let Some(name) = guest.grant.agent_name.replace(new.to_string()) {
                guest.former_names.push(FormerName {
                    name,
                    until_ms: now,
                });
            }
            changed = true;
        }
        for invite in store
            .invites
            .iter_mut()
            .filter(|invite| invite.pending(now) && follows(&invite.grant))
        {
            invite.grant.agent_name = Some(new.to_string());
            changed = true;
        }
        (changed, changed)
    })
}

/// A grant or pending invite moved to the terminal its agent was recreated in.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Rebound {
    /// The guest id, or the invite id when `invite`.
    pub id: String,
    pub invite: bool,
    pub from: String,
    pub to: String,
}

/// Move every active guest and pending invite whose agent was recreated in
/// another terminal to that terminal: `recreated` names the one terminal now
/// holding the grant's agent session, or `None` to leave the grant alone. The
/// grant takes the agent's name there, remembering the old one, and each guest
/// remembers the terminal it left for its Gram from before `now`. A device
/// already granted the new terminal keeps that grant alone, as accepting
/// an invite there would have replaced this one. Revoked guests and used or
/// expired invites never move. Returns what moved.
pub(crate) fn rebind_grants<'a>(
    dir: &Path,
    now: u64,
    recreated: impl Fn(&GuestGrantInfo) -> Option<&'a super::SessionHolder>,
) -> io::Result<Vec<Rebound>> {
    update_legacy_store(dir, |store| {
        let mut rebound = Vec::new();
        for index in 0..store.guests.len() {
            let guest = &store.guests[index];
            if guest.revoked || guest.grant.is_folder() {
                continue;
            }
            let Some(holder) = recreated(&guest.grant) else {
                continue;
            };
            let device = &guest.device_pub;
            if store.guests.iter().any(|other| {
                !other.revoked
                    && !other.grant.is_folder()
                    && other.device_pub == *device
                    && other.grant.terminal_id == holder.terminal_id
            }) {
                continue;
            }
            let guest = &mut store.guests[index];
            let Some(grant_session) = guest.grant.agent_session.clone() else {
                continue;
            };
            let from = std::mem::replace(&mut guest.grant.terminal_id, holder.terminal_id.clone());
            guest.former_terminals.push(FormerTerminal {
                terminal_id: from.clone(),
                sessions: std::mem::replace(&mut guest.terminal_sessions, vec![grant_session]),
            });
            if let Some(name) = holder.name.as_deref() {
                if guest.grant.agent_name.as_deref() != Some(name) {
                    if let Some(old) = guest.grant.agent_name.replace(name.to_string()) {
                        guest.former_names.push(FormerName {
                            name: old,
                            until_ms: now,
                        });
                    }
                }
            }
            rebound.push(Rebound {
                id: guest.guest_id.clone(),
                invite: false,
                from,
                to: holder.terminal_id.clone(),
            });
        }
        for invite in store
            .invites
            .iter_mut()
            .filter(|invite| invite.pending(now) && !invite.grant.is_folder())
        {
            let Some(holder) = recreated(&invite.grant) else {
                continue;
            };
            let Some(grant_session) = invite.grant.agent_session.clone() else {
                continue;
            };
            let from = std::mem::replace(&mut invite.grant.terminal_id, holder.terminal_id.clone());
            if holder.name.is_some() {
                invite.grant.agent_name.clone_from(&holder.name);
            }
            invite.terminal_sessions = vec![grant_session];
            rebound.push(Rebound {
                id: invite.invite_id.clone(),
                invite: true,
                from,
                to: holder.terminal_id.clone(),
            });
        }
        let changed = !rebound.is_empty();
        (rebound, changed)
    })
}

/// Whether an active guest shares the agent's Gram. False for a revoked or
/// unknown guest, or when the store cannot be read.
pub(crate) fn shares_gram(dir: &Path, guest_id: &str) -> bool {
    find_guest_by_id(dir, guest_id)
        .ok()
        .flatten()
        .is_some_and(|guest| !guest.revoked && guest.share_gram)
}

/// Whether an active guest may access the granted agent's local loopback sites.
/// False for a revoked or unknown guest, or when the store cannot be read.
pub(crate) fn shares_sites(dir: &Path, guest_id: &str) -> bool {
    find_guest_by_id(dir, guest_id)
        .ok()
        .flatten()
        .is_some_and(|guest| !guest.revoked && guest.share_sites)
}

/// The guest was revoked or removed, or the owner removed the device with
/// `fingerprint` from its account-bound share (or the store cannot be read).
pub(crate) fn is_revoked(dir: &Path, guest_id: &str, fingerprint: &str) -> bool {
    find_guest_by_id(dir, guest_id)
        .ok()
        .flatten()
        .is_none_or(|guest| guest.revoked || !guest.admits_fingerprint(fingerprint))
}

pub(crate) struct NewInvite {
    pub record: InviteRecord,
    /// b64url secret; returned once, inside the links.
    pub secret: String,
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_invite(
    dir: &Path,
    name: &str,
    grant: GuestGrantInfo,
    owner_name: &str,
    machine_label: &str,
    machine_label_rev: u64,
    ttl_secs: u64,
    share_gram: bool,
    now: u64,
) -> io::Result<NewInvite> {
    create_invite_with_incarnation(
        dir,
        name,
        grant,
        None,
        owner_name,
        machine_label,
        machine_label_rev,
        ttl_secs,
        share_gram,
        now,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_invite_with_incarnation(
    dir: &Path,
    name: &str,
    grant: GuestGrantInfo,
    folder_incarnation: Option<String>,
    owner_name: &str,
    machine_label: &str,
    machine_label_rev: u64,
    ttl_secs: u64,
    share_gram: bool,
    now: u64,
) -> io::Result<NewInvite> {
    create_invite_with_incarnation_and_sites(
        dir,
        name,
        grant,
        folder_incarnation,
        owner_name,
        machine_label,
        machine_label_rev,
        ttl_secs,
        share_gram,
        false,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn create_invite_with_incarnation_and_sites(
    dir: &Path,
    name: &str,
    grant: GuestGrantInfo,
    folder_incarnation: Option<String>,
    owner_name: &str,
    machine_label: &str,
    machine_label_rev: u64,
    ttl_secs: u64,
    share_gram: bool,
    share_sites: bool,
    now: u64,
) -> io::Result<NewInvite> {
    let secret_bytes = random_bytes::<32>()?;
    let record = InviteRecord {
        invite_id: b64url(&random_bytes::<16>()?),
        secret_sha256: sha256_hex(&secret_bytes),
        name: name.to_string(),
        grant,
        owner_name: owner_name.to_string(),
        machine_label: machine_label.to_string(),
        machine_label_rev,
        created_ms: now,
        expires_ms: now.saturating_add(ttl_secs.saturating_mul(1000)),
        used_by: None,
        share_gram,
        share_sites,
        short: None,
        terminal_sessions: Vec::new(),
        folder_incarnation,
    };
    let stored = record.clone();
    update_store(dir, move |store| {
        store.invites.push(stored);
        ((), true)
    })?;
    Ok(NewInvite {
        record,
        secret: b64url(&secret_bytes),
    })
}

/// Turn Gram sharing on or off for an active guest. Returns the updated
/// record, or `None` when no active guest has this id.
pub(crate) fn update_share_gram(
    dir: &Path,
    guest_id: &str,
    share_gram: bool,
) -> io::Result<Option<GuestRecord>> {
    update_partitions(dir, None, |store, folder| {
        folder.require_unless(store.guests.iter().any(|guest| guest.guest_id == guest_id))?;
        let Some(guest) = store
            .guests
            .iter_mut()
            .find(|guest| guest.guest_id == guest_id && !guest.revoked)
        else {
            return Ok((None, false));
        };
        let changed = guest.share_gram != share_gram;
        guest.share_gram = share_gram;
        Ok((Some(guest.clone()), changed))
    })
}

/// Turn local site sharing on or off for an active guest.
pub(crate) fn update_share_sites(
    dir: &Path,
    guest_id: &str,
    share_sites: bool,
) -> io::Result<Option<GuestRecord>> {
    update_partitions(dir, None, |store, folder| {
        folder.require_unless(store.guests.iter().any(|guest| guest.guest_id == guest_id))?;
        let Some(guest) = store
            .guests
            .iter_mut()
            .find(|guest| guest.guest_id == guest_id && !guest.revoked)
        else {
            return Ok((None, false));
        };
        let changed = guest.share_sites != share_sites;
        guest.share_sites = share_sites;
        Ok((Some(guest.clone()), changed))
    })
}

/// Which shares `guest.update {machine_label}` relabels.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RelabelScope<'a> {
    /// One active guest.
    Guest(&'a str),
    /// One pending invite.
    Invite(&'a str),
    /// Every active guest and pending invite.
    All,
}

/// Set the machine label of the shares in `scope`. With `rev`, a record
/// takes the label only when `rev` is above its stored revision; without it
/// the label overwrites and the revision stays. Returns the matched records
/// as they now are.
pub(crate) fn relabel(
    dir: &Path,
    scope: RelabelScope<'_>,
    machine_label: &str,
    rev: Option<u64>,
    now: u64,
) -> io::Result<(Vec<GuestRecord>, Vec<InviteRecord>)> {
    fn apply(label: &mut String, stored_rev: &mut u64, new: &str, rev: Option<u64>) -> bool {
        match rev {
            Some(rev) if rev <= *stored_rev => return false,
            Some(rev) => *stored_rev = rev,
            None => {
                if label == new {
                    return false;
                }
            }
        }
        *label = new.to_owned();
        true
    }
    let (guest_id, invite_id) = match scope {
        RelabelScope::Guest(id) => (Some(id), None),
        RelabelScope::Invite(id) => (None, Some(id)),
        RelabelScope::All => (None, None),
    };
    update_partitions(dir, Some(rev), |store, folder| {
        // An explicit target `guests.json` holds needs no folder records;
        // `All` relabels every record, so it never commits only some of them.
        folder.require_unless(match scope {
            RelabelScope::Guest(id) => store.guests.iter().any(|guest| guest.guest_id == id),
            RelabelScope::Invite(id) => store.invites.iter().any(|invite| invite.invite_id == id),
            RelabelScope::All => false,
        })?;
        let mut changed = false;
        let mut guests = Vec::new();
        if invite_id.is_none() {
            for guest in store
                .guests
                .iter_mut()
                .filter(|guest| !guest.revoked && guest_id.is_none_or(|id| guest.guest_id == id))
            {
                changed |= apply(
                    &mut guest.machine_label,
                    &mut guest.machine_label_rev,
                    machine_label,
                    rev,
                );
                guests.push(guest.clone());
            }
        }
        let mut invites = Vec::new();
        if guest_id.is_none() {
            for invite in store.invites.iter_mut().filter(|invite| {
                invite.pending(now) && invite_id.is_none_or(|id| invite.invite_id == id)
            }) {
                changed |= apply(
                    &mut invite.machine_label,
                    &mut invite.machine_label_rev,
                    machine_label,
                    rev,
                );
                invites.push(invite.clone());
            }
        }
        Ok(((guests, invites), changed))
    })
}

/// The v1 invite JSON: the long links carry it b64url-encoded and the short
/// link's relay blob carries these exact bytes sealed. With `accounts`
/// (`[guest] accounts`) it carries `"acct": 1`: the guest may bind the share
/// to their HerdrUp account.
pub(crate) fn invite_payload(
    relay_url: &str,
    host: &HostIdentity,
    host_pub: &[u8; 32],
    invite: &NewInvite,
    accounts: bool,
) -> String {
    let mut payload = serde_json::json!({
        "v": 1,
        "relay": relay_url.trim_end_matches('/'),
        "host_id": host.host_id,
        "host_pub": b64url(host_pub),
        "invite_id": invite.record.invite_id,
        "secret": invite.secret,
        "machine_label": invite.record.machine_label,
        "owner_name": invite.record.owner_name,
        "agent_name": invite.record.grant.agent_name,
        "guest_name": invite.record.name,
        "expires_unix": invite.record.expires_ms / 1000,
    });
    if let Some(folder_id) = &invite.record.grant.folder_id {
        payload["folder_id"] = serde_json::json!(folder_id);
        if let Some(folder_name) = &invite.record.grant.folder_name {
            payload["folder_name"] = serde_json::json!(folder_name);
        }
    }
    if accounts {
        payload["acct"] = serde_json::json!(1);
    }
    payload.to_string()
}

/// The app link and the long web link, each carrying `payload` b64url-encoded.
pub(crate) fn invite_links(relay_url: &str, payload: &str) -> (String, String) {
    let relay = relay_url.trim_end_matches('/');
    let encoded = b64url(payload.as_bytes());
    (
        format!("herdrup://guest-invite#{encoded}"),
        format!("{relay}/i/{encoded}"),
    )
}

/// Record where an invite's short-link blob was published. `false` when the
/// invite is gone or already redeemed, so the caller deletes the blob.
pub(crate) fn set_invite_short(
    dir: &Path,
    invite_id: &str,
    short: ShortInvite,
) -> io::Result<bool> {
    update_partitions(dir, None, |store, folder| {
        folder.require_unless(
            store
                .invites
                .iter()
                .any(|invite| invite.invite_id == invite_id),
        )?;
        let Some(invite) = store
            .invites
            .iter_mut()
            .find(|invite| invite.invite_id == invite_id && invite.used_by.is_none())
        else {
            return Ok((false, false));
        };
        invite.short = Some(short);
        Ok((true, true))
    })
}

/// What a hello's `account` statement amounted to. It is checked before the
/// store is locked, since checking may fetch the issuer's keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AccountHello {
    /// No statement: a plain hello.
    Absent,
    Verified(super::account::Verified),
    /// Refused with this code. A plain share ignores it.
    Refused(&'static str),
}

/// Outcome of a Noise message-1 payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AdmitOutcome {
    /// `connected` is true when this admission should be audited as a new
    /// connection (first contact in [`CONNECTED_AUDIT_WINDOW_MS`]). `added`
    /// is a device the person just added to an account-bound share.
    Returning {
        guest: GuestRecord,
        connected: bool,
        added: Option<AccountDevice>,
    },
    /// `replaced` lists this device's (or this account's) earlier guest ids
    /// for the same terminal, now revoked. `short` is the redeemed invite's
    /// relay blob, now to be deleted.
    Accepted {
        guest: GuestRecord,
        replaced: Vec<String>,
        short: Option<ShortInvite>,
    },
    Refused(&'static str),
}

/// The authenticated device a hello came from.
struct Arriving<'a> {
    /// b64url key.
    device: &'a str,
    fingerprint: &'a str,
    /// The `device` name it gave, printable and at most 64 characters.
    name: &'a str,
}

/// Admit a device. A returning guest sends `{"v":1,"guest_id":"..."}` to select
/// a grant belonging to its authenticated device key. Omitting `guest_id` works
/// only for a single active grant; ambiguous hellos get `guest_selection_required`.
/// A new guest instead sends `invite_id`, `secret` and `device`. The secret is
/// checked in constant time before the invite's state is revealed.
///
/// A hello may also carry `account`, a statement already checked into
/// `account`. Redeeming with one binds the share to the account; every hello
/// for an account-bound share needs one for that account, and it may come from
/// any of the account's devices: one the share has not seen is added to it
/// (`added`), and a device the owner removed stays out. Plain shares work
/// exactly as before and ignore `account`.
#[cfg(test)]
pub(crate) fn admit_in(
    dir: &Path,
    device_pub: &[u8; 32],
    hello: &serde_json::Value,
    account: &AccountHello,
    now: u64,
) -> io::Result<AdmitOutcome> {
    admit_in_with_folder_check(dir, device_pub, hello, account, now, |_, _| true)
}

pub(crate) fn admit_in_with_folder_check(
    dir: &Path,
    device_pub: &[u8; 32],
    hello: &serde_json::Value,
    account: &AccountHello,
    now: u64,
    folder_is_live: impl Fn(&str, Option<&str>) -> bool,
) -> io::Result<AdmitOutcome> {
    if hello.get("v").and_then(serde_json::Value::as_u64) != Some(1) {
        return Ok(AdmitOutcome::Refused("invite_invalid"));
    }
    let device = b64url(device_pub);
    let device_name: String = hello
        .get("device")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    let fingerprint = fingerprint(device_pub);
    let Some(invite_id) = hello.get("invite_id") else {
        let guest_id = match hello.get("guest_id") {
            None => None,
            Some(serde_json::Value::String(id)) if !id.is_empty() => Some(id.as_str()),
            Some(_) => return Ok(AdmitOutcome::Refused("unknown")),
        };
        let arriving = Arriving {
            device: &device,
            fingerprint: &fingerprint,
            name: &device_name,
        };
        return admit_returning(dir, &arriving, guest_id, account, now);
    };
    let (Some(invite_id), Some(secret)) = (
        invite_id.as_str(),
        hello.get("secret").and_then(serde_json::Value::as_str),
    ) else {
        return Ok(AdmitOutcome::Refused("invite_invalid"));
    };
    let secret_hash = b64url_decode(secret)
        .filter(|bytes| bytes.len() == 32)
        .map(|bytes| sha256_hex(&bytes));
    let redeem_in = |guests: &mut Vec<GuestRecord>,
                     invites: &mut Vec<InviteRecord>,
                     index: usize|
     -> (AdmitOutcome, bool) {
        let invite = &invites[index];
        let secret_ok = secret_hash.as_deref().is_some_and(|hash| {
            crate::api::federation::constant_time_eq(
                hash.as_bytes(),
                invite.secret_sha256.as_bytes(),
            )
        });
        if !secret_ok {
            return (AdmitOutcome::Refused("invite_invalid"), false);
        }
        if invite.used_by.is_some() {
            return (AdmitOutcome::Refused("invite_used"), false);
        }
        if now >= invite.expires_ms {
            return (AdmitOutcome::Refused("invite_expired"), false);
        }
        // Reject stale folder invites BEFORE consuming the invite or revoking
        // any live grant for a replacement folder incarnation.
        if let Some(folder_id) = invite.grant.folder_id() {
            if !folder_is_live(folder_id, invite.folder_incarnation.as_deref()) {
                return (AdmitOutcome::Refused("folder_deleted"), false);
            }
        }
        // "Add to my account": the invite stays unused when the statement
        // fails, so the guest can retry or accept for this device only. The
        // redeeming device is new to the account's share, so it needs keys
        // fetched within the hour.
        let bound = match account {
            AccountHello::Absent => None,
            AccountHello::Refused(code) => return (AdmitOutcome::Refused(code), false),
            AccountHello::Verified(verified) if !verified.keys_fresh => {
                return (
                    AdmitOutcome::Refused(super::account::codes::KEYS_STALE),
                    false,
                )
            }
            AccountHello::Verified(verified) => Some(verified.sub.clone()),
        };
        let guest_id = match random_bytes::<16>() {
            Ok(bytes) => b64url(&bytes),
            Err(_) => return (AdmitOutcome::Refused("invite_invalid"), false),
        };
        // Re-inviting the same scope (same terminal, or same folder AND
        // incarnation) replaces that grant without touching independently
        // authorized shares or a replacement incarnation of the same folder id.
        let mut replaced = Vec::new();
        for existing in guests.iter_mut().filter(|guest| {
            (guest.device_pub == device
                || bound
                    .as_ref()
                    .is_some_and(|sub| guest.account.as_ref() == Some(sub)))
                && !guest.revoked
                && guest.grant.same_scope(&invite.grant)
                && (!guest.grant.is_folder()
                    || guest.folder_incarnation == invite.folder_incarnation)
        }) {
            existing.revoked = true;
            existing.revoked_ms = Some(now);
            replaced.push(existing.guest_id.clone());
        }
        let guest = GuestRecord {
            guest_id: guest_id.clone(),
            name: invite.name.clone(),
            device_pub: device.clone(),
            fingerprint: fingerprint.clone(),
            device: device_name.clone(),
            grant: invite.grant.clone(),
            owner_name: invite.owner_name.clone(),
            machine_label: invite.machine_label.clone(),
            machine_label_rev: invite.machine_label_rev,
            created_ms: now,
            last_seen_ms: Some(now),
            last_connected_ms: None,
            revoked: false,
            revoked_ms: None,
            share_gram: invite.share_gram,
            share_sites: invite.share_sites,
            former_names: Vec::new(),
            former_terminals: Vec::new(),
            terminal_sessions: invite.terminal_sessions.clone(),
            account: bound,
            devices: Vec::new(),
            folder_incarnation: invite.folder_incarnation.clone(),
        };
        invites[index].used_by = Some(guest_id);
        let short = invites[index].short.take();
        guests.push(guest.clone());
        (
            AdmitOutcome::Accepted {
                guest,
                replaced,
                short,
            },
            true,
        )
    };
    update_partitions(dir, None, |store, folder| {
        let index = store
            .invites
            .iter()
            .position(|invite| invite.invite_id == invite_id);
        folder.require_unless(index.is_some())?;
        let Some(index) = index else {
            return Ok((AdmitOutcome::Refused("invite_invalid"), false));
        };
        Ok(redeem_in(&mut store.guests, &mut store.invites, index))
    })
}

fn admit_returning_in_guests(
    guests: &mut [GuestRecord],
    arriving: &Arriving<'_>,
    guest_id: Option<&str>,
    account: &AccountHello,
    now: u64,
) -> (AdmitOutcome, bool) {
    use super::account::codes;

    let sub = match account {
        AccountHello::Verified(verified) => Some(verified.sub.as_str()),
        AccountHello::Absent | AccountHello::Refused(_) => None,
    };
    // The authenticated Noise device key, or a verified statement for the
    // share's account from that key, is always part of the lookup. A
    // guest id is a selector, never a credential or authority on its own.
    let matches = |guest: &&GuestRecord| {
        (guest.holds_device(arriving.device)
            || sub.is_some_and(|sub| guest.account.as_deref() == Some(sub)))
            && guest_id.is_none_or(|id| guest.guest_id == id)
    };
    let mut live = guests
        .iter()
        .enumerate()
        .filter(|(_, guest)| matches(guest) && !guest.revoked);
    let Some((selected, _)) = live.next() else {
        let known = guests.iter().any(|guest| matches(&guest));
        return (
            AdmitOutcome::Refused(if known { "revoked" } else { "unknown" }),
            false,
        );
    };
    // Old clients that omit the selector can reconnect only when unambiguous.
    // Never silently route one agent's request through another agent's grant.
    if live.next().is_some() {
        return (AdmitOutcome::Refused("guest_selection_required"), false);
    }
    let guest = &mut guests[selected];
    let mut added = None;
    let mut changed = false;
    // A plain share was matched by its device key alone, as always.
    if let Some(bound) = &guest.account {
        let verified = match account {
            AccountHello::Absent => return (AdmitOutcome::Refused(codes::REQUIRED), false),
            AccountHello::Refused(code) => return (AdmitOutcome::Refused(code), false),
            AccountHello::Verified(verified) => verified,
        };
        if verified.sub != *bound {
            return (AdmitOutcome::Refused(codes::MISMATCH), false);
        }
        let known = guest
            .devices
            .iter()
            .position(|device| device.device_pub == arriving.device);
        match known {
            Some(index) if guest.devices[index].removed => {
                return (AdmitOutcome::Refused(codes::DEVICE_REMOVED), false)
            }
            Some(index) => {
                let device = &mut guest.devices[index];
                if device
                    .last_seen_ms
                    .is_none_or(|at| now.saturating_sub(at) >= LAST_SEEN_RESOLUTION_MS)
                {
                    device.last_seen_ms = Some(now);
                    changed = true;
                }
            }
            None if guest.device_pub == arriving.device => {}
            // Adding a device needs keys fetched within the hour.
            None if !verified.keys_fresh => {
                return (AdmitOutcome::Refused(codes::KEYS_STALE), false)
            }
            None => {
                let device = AccountDevice {
                    device_pub: arriving.device.to_owned(),
                    fingerprint: arriving.fingerprint.to_owned(),
                    device: arriving.name.to_owned(),
                    added_ms: now,
                    last_seen_ms: Some(now),
                    removed: false,
                    removed_ms: None,
                };
                guest.devices.push(device.clone());
                added = Some(device);
                changed = true;
            }
        }
    }
    // The first returning request after acceptance is a connection, and
    // then one per window however often the client polls.
    let connected = guest
        .last_connected_ms
        .is_none_or(|at| now.saturating_sub(at) >= CONNECTED_AUDIT_WINDOW_MS);
    if connected {
        guest.last_connected_ms = Some(now);
    }
    let previous = guest.last_seen_ms.unwrap_or_default();
    let seen = now.saturating_sub(previous) >= LAST_SEEN_RESOLUTION_MS;
    if seen {
        guest.last_seen_ms = Some(now);
    }
    changed |= connected || seen;
    (
        AdmitOutcome::Returning {
            guest: guest.clone(),
            connected,
            added,
        },
        changed,
    )
}

fn admit_returning(
    dir: &Path,
    arriving: &Arriving<'_>,
    guest_id: Option<&str>,
    account: &AccountHello,
    now: u64,
) -> io::Result<AdmitOutcome> {
    update_partitions(dir, None, |store, folder| {
        let (outcome, changed) =
            admit_returning_in_guests(&mut store.guests, arriving, guest_id, account, now);
        // `guests.json` resolves an explicit id it holds. Without a selector
        // (older clients) it resolves the device's one live share there, as
        // before folder shares existed; otherwise a folder share may be the
        // device's, so "unknown" or "revoked" needs the folder records.
        folder.require_unless(match guest_id {
            Some(id) => store.guests.iter().any(|guest| guest.guest_id == id),
            None => !matches!(outcome, AdmitOutcome::Refused("unknown" | "revoked")),
        })?;
        Ok((outcome, changed))
    })
}

/// Whether an admitted account-bound session may go on with a newer statement
/// for the account (already checked into `verified`): its share is still
/// active and bound to that account, and `device_pub` was not removed.
/// `Err` is the code the session closes with.
pub(crate) fn account_session_holds(
    dir: &Path,
    guest_id: &str,
    device_pub: &[u8; 32],
    verified: &super::account::Verified,
) -> Result<(), &'static str> {
    use super::account::codes;

    let Some(guest) = find_guest_by_id(dir, guest_id)
        .map_err(|_| "revoked")?
        .filter(|guest| !guest.revoked)
    else {
        return Err("revoked");
    };
    if guest.account.as_deref() != Some(verified.sub.as_str()) {
        return Err(codes::MISMATCH);
    }
    if !guest.holds_device(&b64url(device_pub))
        || !guest.admits_fingerprint(&fingerprint(device_pub))
    {
        return Err(codes::DEVICE_REMOVED);
    }
    Ok(())
}

pub(crate) enum RevokeTarget<'a> {
    Guest(&'a str),
    Invite(&'a str),
    /// Every share of one person: an account id, or a plain share's device
    /// fingerprint (see [`GuestRecord::person`]).
    Person(&'a str),
}

/// What a revoke removed: the revoked guest record (kept, marked revoked),
/// the deleted invite, or the person's records it revoked now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Revoked {
    Guest(GuestRecord),
    Invite(InviteRecord),
    Person(Vec<GuestRecord>),
    /// The person's shares in one partition were revoked (`revoked`), but the
    /// `uncommitted` partition could not be read or written, so shares of
    /// theirs there may still be active. Carries the store error.
    PersonIncomplete {
        revoked: Vec<GuestRecord>,
        uncommitted: StorePartition,
        error: String,
    },
}

/// One of the two guest store files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StorePartition {
    /// `guests.json`: single-agent shares.
    SingleAgent,
    /// `folder_guests.json`: folder shares.
    Folder,
}

/// Revoke a guest, a person's guests, or delete an invite. `None` when the
/// id (or person) is unknown.
///
/// Revoking a guest or an invite commits through [`update_partitions`], so a
/// damaged `folder_guests.json` never blocks one `guests.json` holds. A
/// person's shares are revoked one partition at a time and both are always
/// attempted: a half that cannot be read or written never rolls back (or
/// blocks) the other, and the result names the one that did not commit.
pub(crate) fn revoke_in(
    dir: &Path,
    target: RevokeTarget<'_>,
    now: u64,
) -> io::Result<Option<Revoked>> {
    match target {
        RevokeTarget::Guest(guest_id) => update_partitions(dir, None, |store, folder| {
            let guest = store
                .guests
                .iter_mut()
                .find(|guest| guest.guest_id == guest_id);
            folder.require_unless(guest.is_some())?;
            let Some(guest) = guest else {
                return Ok((None, false));
            };
            let changed = !guest.revoked;
            if changed {
                guest.revoked = true;
                guest.revoked_ms = Some(now);
            }
            Ok((Some(Revoked::Guest(guest.clone())), changed))
        }),
        RevokeTarget::Invite(invite_id) => update_partitions(dir, None, |store, folder| {
            let index = store
                .invites
                .iter()
                .position(|invite| invite.invite_id == invite_id);
            folder.require_unless(index.is_some())?;
            let Some(index) = index else {
                return Ok((None, false));
            };
            Ok((Some(Revoked::Invite(store.invites.remove(index))), true))
        }),
        RevokeTarget::Person(person) => with_lock(dir, || {
            fn revoke_person(
                guests: &mut [GuestRecord],
                person: &str,
                now: u64,
            ) -> (bool, Vec<GuestRecord>) {
                let mut known = false;
                let mut revoked = Vec::new();
                for guest in guests.iter_mut().filter(|guest| guest.person() == person) {
                    known = true;
                    if !guest.revoked {
                        guest.revoked = true;
                        guest.revoked_ms = Some(now);
                        revoked.push(guest.clone());
                    }
                }
                (known, revoked)
            }
            let legacy = load_legacy_store_unlocked(dir).and_then(|mut legacy| {
                let (known, revoked) = revoke_person(&mut legacy.guests, person, now);
                if !revoked.is_empty() {
                    commit_legacy_unlocked(dir, &mut legacy)?;
                }
                Ok((known, revoked))
            });
            let folder = load_folder_store_unlocked(dir).and_then(|mut folder| {
                let (known, revoked) = revoke_person(&mut folder.guests, person, now);
                if !revoked.is_empty() {
                    commit_folder_unlocked(dir, &mut folder)?;
                }
                Ok((known, revoked))
            });
            let incomplete = |(known, revoked): (bool, Vec<GuestRecord>),
                              uncommitted: StorePartition,
                              err: io::Error| {
                // The person is known: report what was revoked so its live
                // sessions close, and which shares may remain. Unknown to the
                // committed half, the person cannot be resolved at all.
                if known {
                    Ok(Some(Revoked::PersonIncomplete {
                        revoked,
                        uncommitted,
                        error: err.to_string(),
                    }))
                } else {
                    Err(err)
                }
            };
            match (legacy, folder) {
                (Ok((legacy_known, mut revoked)), Ok((folder_known, folder_revoked))) => {
                    revoked.extend(folder_revoked);
                    Ok((legacy_known || folder_known).then_some(Revoked::Person(revoked)))
                }
                (Ok(legacy), Err(err)) => incomplete(legacy, StorePartition::Folder, err),
                (Err(err), Ok(folder)) => incomplete(folder, StorePartition::SingleAgent, err),
                (Err(legacy_err), Err(folder_err)) => Err(io::Error::new(
                    legacy_err.kind(),
                    format!("single-agent shares: {legacy_err}; folder shares: {folder_err}"),
                )),
            }
        }),
    }
}

/// What `guest.remove_device` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DeviceRemoval {
    /// The share after the removal.
    Removed(Box<GuestRecord>),
    /// The device was removed before; nothing changed.
    AlreadyRemoved(Box<GuestRecord>),
    UnknownGuest,
    UnknownDevice,
    /// A plain share has one device: revoke it instead.
    PlainShare,
}

fn remove_device_in_guests(
    guests: &mut [GuestRecord],
    guest_id: &str,
    fingerprint: &str,
    now: u64,
) -> (DeviceRemoval, bool) {
    let Some(guest) = guests
        .iter_mut()
        .find(|guest| guest.guest_id == guest_id && !guest.revoked)
    else {
        return (DeviceRemoval::UnknownGuest, false);
    };
    if guest.account.is_none() {
        return (DeviceRemoval::PlainShare, false);
    }
    if let Some(device) = guest
        .devices
        .iter_mut()
        .find(|device| device.fingerprint == fingerprint)
    {
        if device.removed {
            return (
                DeviceRemoval::AlreadyRemoved(Box::new(guest.clone())),
                false,
            );
        }
        device.removed = true;
        device.removed_ms = Some(now);
        return (DeviceRemoval::Removed(Box::new(guest.clone())), true);
    }
    if guest.fingerprint != fingerprint {
        return (DeviceRemoval::UnknownDevice, false);
    }
    let redeeming = AccountDevice {
        device_pub: guest.device_pub.clone(),
        fingerprint: guest.fingerprint.clone(),
        device: guest.device.clone(),
        added_ms: guest.created_ms,
        last_seen_ms: guest.last_seen_ms,
        removed: true,
        removed_ms: Some(now),
    };
    guest.devices.push(redeeming);
    (DeviceRemoval::Removed(Box::new(guest.clone())), true)
}

/// Drop one device from an active account-bound share for good: it is marked
/// removed, so no statement brings it back. The redeeming device can be
/// removed too.
pub(crate) fn remove_device_in(
    dir: &Path,
    guest_id: &str,
    fingerprint: &str,
    now: u64,
) -> io::Result<DeviceRemoval> {
    update_partitions(dir, None, |store, folder| {
        folder.require_unless(store.guests.iter().any(|guest| guest.guest_id == guest_id))?;
        Ok(remove_device_in_guests(
            &mut store.guests,
            guest_id,
            fingerprint,
            now,
        ))
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) struct TempDir(pub PathBuf);

    impl TempDir {
        pub(crate) fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("herdr-guest-{tag}-{}-{nanos}", std::process::id()));
            Self(path.join("guest"))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            if let Some(parent) = self.0.parent() {
                let _ = fs::remove_dir_all(parent);
            }
        }
    }

    /// Test clock anchored at the real time, since the store prunes stale
    /// invites against the wall clock.
    fn at(offset_ms: u64) -> u64 {
        static START: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        *START.get_or_init(now_ms) + offset_ms
    }

    pub(crate) fn grant() -> GuestGrantInfo {
        serde_json::from_value(json!({
            "terminal_id": "term_1",
            "agent_name": "llm-opt",
            "agent_session": {"source": "herdr", "agent": "pi", "kind": "id", "value": "s-1"}
        }))
        .unwrap()
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn invite(dir: &Path, now: u64) -> NewInvite {
        create_invite(
            dir,
            "plotarmordev",
            grant(),
            "Jerry",
            "Mac",
            0,
            3600,
            false,
            now,
        )
        .unwrap()
    }

    fn accept(invite: &NewInvite, device: &[u8; 32], now: u64, dir: &Path) -> AdmitOutcome {
        admit_in(
            dir,
            device,
            &json!({"v": 1, "invite_id": invite.record.invite_id, "secret": invite.secret, "device": "iPhone"}),
            &AccountHello::Absent,
            now,
        )
        .unwrap()
    }

    #[test]
    fn files_are_private_and_modes_are_repaired_on_load() {
        let dir = TempDir::new("modes");
        let (host, secret) = load_host(&dir.0).unwrap();
        invite(&dir.0, at(1_000));
        assert_eq!(mode(&dir.0), 0o700);
        for file in ["node_key", "host.json", "guests.json"] {
            assert_eq!(mode(&dir.0.join(file)), 0o600, "{file}");
        }
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755)).unwrap();
        for file in ["node_key", "host.json", "guests.json"] {
            fs::set_permissions(dir.0.join(file), fs::Permissions::from_mode(0o644)).unwrap();
        }
        let (again, again_secret) = load_host(&dir.0).unwrap();
        load_store(&dir.0).unwrap();
        assert_eq!(mode(&dir.0), 0o700);
        for file in ["node_key", "host.json", "guests.json"] {
            assert_eq!(mode(&dir.0.join(file)), 0o600, "{file} repaired");
        }
        assert_eq!(host.host_id, again.host_id, "host identity is stable");
        assert_eq!(secret, again_secret);
        assert_eq!(b64url_decode(&host.host_id).unwrap().len(), 16);
        assert_eq!(b64url_decode(&host.relay_secret).unwrap().len(), 32);
    }

    #[test]
    fn a_corrupt_node_key_is_never_silently_replaced() {
        let dir = TempDir::new("badkey");
        ensure_dir(&dir.0).unwrap();
        write_private(&dir.0.join("node_key"), b"short").unwrap();
        assert!(load_host(&dir.0).is_err());
        assert_eq!(fs::read(dir.0.join("node_key")).unwrap(), b"short");
    }

    #[test]
    fn x25519_public_matches_rfc7748_vector() {
        let secret: [u8; 32] =
            hex_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        assert_eq!(
            x25519_public(&secret),
            hex_bytes::<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
    }

    fn hex_bytes<const N: usize>(hex: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
        }
        out
    }

    /// Messaging apps (iMessage) split a link at `#` and send the fragment as a second
    /// message, so the shareable web link must carry the invite in its path. The app link
    /// keeps the fragment: it never leaves the device.
    #[test]
    fn the_web_link_carries_the_invite_in_its_path() {
        let dir = TempDir::new("links");
        let invite = invite(&dir.0, at(1_000));
        let host = HostIdentity {
            host_id: "h".repeat(22),
            relay_secret: String::new(),
        };
        let json = invite_payload("https://relay.test/", &host, &[9; 32], &invite, false);
        let (app, web) = invite_links("https://relay.test/", &json);
        assert!(
            !web.contains('#'),
            "web link must not use a fragment: {web}"
        );
        let payload = web
            .strip_prefix("https://relay.test/i/")
            .expect("path form");
        assert_eq!(app, format!("herdrup://guest-invite#{payload}"));
        let decoded: serde_json::Value =
            serde_json::from_slice(&b64url_decode(payload).expect("b64url")).unwrap();
        assert_eq!(decoded["secret"], json!(invite.secret));
        assert_eq!(decoded["relay"], json!("https://relay.test"));
        assert_eq!(b64url_decode(payload).unwrap(), json.as_bytes());
        assert!(
            decoded.get("acct").is_none(),
            "plain invites stay as they were"
        );
        let accounts = invite_payload("https://relay.test/", &host, &[9; 32], &invite, true);
        let accounts: serde_json::Value = serde_json::from_str(&accounts).unwrap();
        assert_eq!(accounts["acct"], json!(1));
        assert_eq!(accounts["secret"], decoded["secret"]);
    }

    /// The short-link blob is recorded only on a pending invite, and handed
    /// back once for deletion when the invite is redeemed or revoked.
    #[test]
    fn the_short_blob_is_handed_back_on_redeem_and_revoke() {
        let dir = TempDir::new("short");
        let short = ShortInvite {
            id: "AAAAAAAAAAAA".into(),
            relay: "https://relay.test".into(),
        };
        let redeemed = invite(&dir.0, at(1_000));
        assert!(set_invite_short(&dir.0, &redeemed.record.invite_id, short.clone()).unwrap());
        let AdmitOutcome::Accepted { short: handed, .. } =
            accept(&redeemed, &[3; 32], at(2_000), &dir.0)
        else {
            panic!("accepts");
        };
        assert_eq!(handed, Some(short.clone()));
        assert!(
            !set_invite_short(&dir.0, &redeemed.record.invite_id, short.clone()).unwrap(),
            "a redeemed invite takes no new blob"
        );
        assert!(!set_invite_short(&dir.0, "nope", short.clone()).unwrap());

        let revoked = invite(&dir.0, at(1_000));
        assert!(set_invite_short(&dir.0, &revoked.record.invite_id, short.clone()).unwrap());
        let Some(Revoked::Invite(record)) = revoke_in(
            &dir.0,
            RevokeTarget::Invite(&revoked.record.invite_id),
            at(3_000),
        )
        .unwrap() else {
            panic!("the invite is deleted");
        };
        assert_eq!(record.short, Some(short));
    }

    #[test]
    fn invite_is_single_use_and_binds_name_and_grant() {
        let dir = TempDir::new("single");
        let invite = invite(&dir.0, at(1_000));
        let AdmitOutcome::Accepted { guest, .. } = accept(&invite, &[7; 32], at(2_000), &dir.0)
        else {
            panic!("first use accepts");
        };
        assert_eq!(guest.name, "plotarmordev");
        assert_eq!(guest.grant, grant());
        assert_eq!(guest.device, "iPhone");
        assert_eq!(
            accept(&invite, &[8; 32], at(3_000), &dir.0),
            AdmitOutcome::Refused("invite_used")
        );
        assert_eq!(
            accept(&invite, &[7; 32], at(3_000), &dir.0),
            AdmitOutcome::Refused("invite_used"),
            "even the accepting device cannot reuse it"
        );
    }

    #[test]
    fn one_device_keeps_independent_agent_grants() {
        let dir = TempDir::new("multiple-grants");
        let first_invite = invite(&dir.0, at(1_000));
        let AdmitOutcome::Accepted { guest: first, .. } =
            accept(&first_invite, &[7; 32], at(2_000), &dir.0)
        else {
            panic!("first share accepts")
        };

        let mut second_grant = grant();
        second_grant.terminal_id = "term_2".into();
        second_grant.agent_name = Some("second-agent".into());
        let second_invite = create_invite(
            &dir.0,
            "plotarmordev",
            second_grant.clone(),
            "Jerry",
            "Mac",
            0,
            3600,
            true,
            at(3_000),
        )
        .unwrap();
        let AdmitOutcome::Accepted {
            guest: second,
            replaced,
            ..
        } = accept(&second_invite, &[7; 32], at(4_000), &dir.0)
        else {
            panic!("second share accepts")
        };
        assert!(
            replaced.is_empty(),
            "another agent must not revoke the first share"
        );

        for expected in [&first, &second] {
            let hello = json!({"v": 1, "guest_id": expected.guest_id});
            let AdmitOutcome::Returning { guest, .. } =
                admit_in(&dir.0, &[7; 32], &hello, &AccountHello::Absent, at(5_000)).unwrap()
            else {
                panic!("both agent shares must remain usable")
            };
            assert_eq!(guest.guest_id, expected.guest_id);
            assert_eq!(guest.grant, expected.grant);
            assert_eq!(guest.share_gram, expected.share_gram);
            assert_eq!(
                admit_in(&dir.0, &[8; 32], &hello, &AccountHello::Absent, at(5_000)).unwrap(),
                AdmitOutcome::Refused("unknown"),
                "a grant id does not authorize another device"
            );
        }
        assert_eq!(
            admit_in(
                &dir.0,
                &[7; 32],
                &json!({"v": 1}),
                &AccountHello::Absent,
                at(5_000)
            )
            .unwrap(),
            AdmitOutcome::Refused("guest_selection_required")
        );

        revoke_in(&dir.0, RevokeTarget::Guest(&first.guest_id), at(6_000)).unwrap();
        assert_eq!(
            admit_in(
                &dir.0,
                &[7; 32],
                &json!({"v": 1, "guest_id": first.guest_id}),
                &AccountHello::Absent,
                at(7_000)
            )
            .unwrap(),
            AdmitOutcome::Refused("revoked")
        );
        let AdmitOutcome::Returning { guest, .. } = admit_in(
            &dir.0,
            &[7; 32],
            &json!({"v": 1, "guest_id": second.guest_id}),
            &AccountHello::Absent,
            at(7_000),
        )
        .unwrap() else {
            panic!("revoking one share must leave the other usable")
        };
        assert_eq!(guest.grant, second_grant);
        assert!(guest.share_gram);
    }

    #[test]
    fn invite_expires() {
        let dir = TempDir::new("expiry");
        let invite = invite(&dir.0, at(1_000));
        assert_eq!(
            accept(&invite, &[7; 32], invite.record.expires_ms, &dir.0),
            AdmitOutcome::Refused("invite_expired")
        );
        assert!(!link_wanted_in(&dir.0, invite.record.expires_ms));
        assert!(link_wanted_in(&dir.0, invite.record.expires_ms - 1));
    }

    #[test]
    fn wrong_or_malformed_secret_is_invalid_and_reveals_nothing() {
        let dir = TempDir::new("secret");
        let invite = invite(&dir.0, at(1_000));
        // Flip one character of a valid secret.
        let mut forged = invite.secret.clone().into_bytes();
        forged[0] = if forged[0] == b'A' { b'B' } else { b'A' };
        let forged = String::from_utf8(forged).unwrap();
        for secret in [forged.as_str(), "", "not-base64!", &b64url(&[1; 31])] {
            let outcome = admit_in(
                &dir.0,
                &[7; 32],
                &json!({"v": 1, "invite_id": invite.record.invite_id, "secret": secret}),
                &AccountHello::Absent,
                at(2_000),
            )
            .unwrap();
            assert_eq!(
                outcome,
                AdmitOutcome::Refused("invite_invalid"),
                "{secret:?}"
            );
        }
        // A wrong secret for an expired or used invite still answers
        // invite_invalid, so state is never revealed without the secret.
        let expired = admit_in(
            &dir.0,
            &[7; 32],
            &json!({"v": 1, "invite_id": invite.record.invite_id, "secret": forged}),
            &AccountHello::Absent,
            invite.record.expires_ms + 1,
        )
        .unwrap();
        assert_eq!(expired, AdmitOutcome::Refused("invite_invalid"));
        let stored = fs::read_to_string(dir.0.join("guests.json")).unwrap();
        assert!(!stored.contains(&invite.secret), "secret is never stored");
        assert!(stored.contains(&sha256_hex(&b64url_decode(&invite.secret).unwrap())));
    }

    #[test]
    fn returning_devices_unknown_and_revoked() {
        let dir = TempDir::new("returning");
        let hello = json!({"v": 1});
        assert_eq!(
            admit_in(&dir.0, &[9; 32], &hello, &AccountHello::Absent, at(1_000)).unwrap(),
            AdmitOutcome::Refused("unknown")
        );
        let invite = invite(&dir.0, at(1_000));
        let AdmitOutcome::Accepted { guest, .. } = accept(&invite, &[9; 32], at(2_000), &dir.0)
        else {
            panic!("accepts");
        };
        let AdmitOutcome::Returning { guest: back, .. } =
            admit_in(&dir.0, &[9; 32], &hello, &AccountHello::Absent, at(3_000)).unwrap()
        else {
            panic!("returning guest admitted");
        };
        assert_eq!(back.guest_id, guest.guest_id);
        assert!(
            revoke_in(&dir.0, RevokeTarget::Guest(&guest.guest_id), at(3_500))
                .unwrap()
                .is_some()
        );
        assert_eq!(
            admit_in(&dir.0, &[9; 32], &hello, &AccountHello::Absent, at(4_000)).unwrap(),
            AdmitOutcome::Refused("revoked")
        );
        assert!(is_revoked(&dir.0, &guest.guest_id, &guest.fingerprint));
    }

    #[test]
    fn a_polling_guest_is_audited_connected_once_per_window() {
        let dir = TempDir::new("connected");
        let invite = invite(&dir.0, at(0));
        assert!(matches!(
            accept(&invite, &[2; 32], at(0), &dir.0),
            AdmitOutcome::Accepted { .. }
        ));
        let hello = json!({"v": 1});
        // A client polling every 20 s for 25 minutes.
        let connected: Vec<u64> = (1..=75)
            .map(|tick| tick * 20_000)
            .filter(|offset| {
                matches!(
                    admit_in(&dir.0, &[2; 32], &hello, &AccountHello::Absent, at(*offset)).unwrap(),
                    AdmitOutcome::Returning {
                        connected: true,
                        ..
                    }
                )
            })
            .collect();
        let window = CONNECTED_AUDIT_WINDOW_MS;
        assert_eq!(
            connected,
            vec![20_000, 20_000 + window, 20_000 + 2 * window]
        );
    }

    #[test]
    fn the_link_stays_wanted_for_a_day_after_the_latest_revoke() {
        let dir = TempDir::new("grace");
        let invite = invite(&dir.0, at(0));
        let AdmitOutcome::Accepted { guest, .. } = accept(&invite, &[1; 32], at(0), &dir.0) else {
            panic!("accepts");
        };
        let revoked_at = at(10_000);
        revoke_in(&dir.0, RevokeTarget::Guest(&guest.guest_id), revoked_at).unwrap();
        // A repeated revoke does not extend the grace period.
        revoke_in(
            &dir.0,
            RevokeTarget::Guest(&guest.guest_id),
            revoked_at + 5_000,
        )
        .unwrap();
        assert!(link_wanted_in(
            &dir.0,
            revoked_at + REVOKED_LINK_GRACE_MS - 1
        ));
        assert!(!link_wanted_in(&dir.0, revoked_at + REVOKED_LINK_GRACE_MS));
        assert_eq!(
            admit_in(
                &dir.0,
                &[1; 32],
                &json!({"v": 1}),
                &AccountHello::Absent,
                revoked_at + 1
            )
            .unwrap(),
            AdmitOutcome::Refused("revoked")
        );
    }

    #[test]
    fn a_resumed_session_updates_only_an_active_grant() {
        let dir = TempDir::new("resume");
        let invite = invite(&dir.0, at(0));
        let AdmitOutcome::Accepted { guest, .. } = accept(&invite, &[1; 32], at(0), &dir.0) else {
            panic!("accepts");
        };
        let mut session = grant().agent_session.unwrap();
        assert!(!update_grant_session(&dir.0, &guest.guest_id, &session).unwrap());
        session.value = "s-2".into();
        assert!(update_grant_session(&dir.0, &guest.guest_id, &session).unwrap());
        assert!(!update_grant_session(&dir.0, &guest.guest_id, &session).unwrap());
        let stored = load_store(&dir.0).unwrap();
        assert_eq!(
            stored.guests[0].grant.agent_session.as_ref().unwrap().value,
            "s-2"
        );
        revoke_in(&dir.0, RevokeTarget::Guest(&guest.guest_id), at(1_000)).unwrap();
        session.value = "s-3".into();
        assert!(!update_grant_session(&dir.0, &guest.guest_id, &session).unwrap());
    }

    #[test]
    fn a_new_invite_replaces_the_same_devices_old_grant() {
        let dir = TempDir::new("replace");
        let first = invite(&dir.0, at(1_000));
        let AdmitOutcome::Accepted { guest: old, .. } = accept(&first, &[5; 32], at(2_000), &dir.0)
        else {
            panic!("accepts");
        };
        let second = invite(&dir.0, at(3_000));
        let AdmitOutcome::Accepted {
            guest: new,
            replaced,
            ..
        } = accept(&second, &[5; 32], at(4_000), &dir.0)
        else {
            panic!("accepts");
        };
        assert!(is_revoked(&dir.0, &old.guest_id, &old.fingerprint));
        assert!(!is_revoked(&dir.0, &new.guest_id, &new.fingerprint));
        assert_eq!(replaced, vec![old.guest_id]);
    }

    #[test]
    fn revoking_an_invite_deletes_it_and_unknown_ids_are_reported() {
        let dir = TempDir::new("revoke-invite");
        let invite = invite(&dir.0, at(1_000));
        assert!(matches!(
            revoke_in(
                &dir.0,
                RevokeTarget::Invite(&invite.record.invite_id),
                at(3_500)
            )
            .unwrap(),
            Some(Revoked::Invite(record)) if record.invite_id == invite.record.invite_id
        ));
        assert_eq!(
            accept(&invite, &[7; 32], at(2_000), &dir.0),
            AdmitOutcome::Refused("invite_invalid")
        );
        assert_eq!(
            revoke_in(&dir.0, RevokeTarget::Guest("nope"), at(3_500)).unwrap(),
            None
        );
        assert_eq!(
            revoke_in(&dir.0, RevokeTarget::Invite("nope"), at(3_500)).unwrap(),
            None
        );
    }

    #[test]
    fn guest_name_rule() {
        for name in ["plotarmordev", "a", "A.b_c-9", &"x".repeat(32)] {
            assert!(valid_guest_name(name), "{name}");
        }
        for name in ["", ".a", "-a", "a b", "a/b", "Jerry:", &"x".repeat(33), "é"] {
            assert!(!valid_guest_name(name), "{name}");
        }
    }

    #[test]
    fn fingerprint_shape() {
        let print = fingerprint(&[0; 32]);
        assert!(print.starts_with("SHA256:"));
        let groups: Vec<&str> = print["SHA256:".len()..].split('·').collect();
        assert_eq!(groups.len(), 4);
        assert!(groups
            .iter()
            .all(|group| group.len() == 4 && group.chars().all(|c| c.is_ascii_hexdigit())));
        assert_eq!(groups.concat(), sha256_hex(&[0; 32])[..16]);
    }

    #[test]
    fn a_rename_moves_the_terminals_grants_and_pending_invites_and_survives_a_reload() {
        let dir = TempDir::new("rename");
        let accepted = invite(&dir.0, at(1_000));
        let AdmitOutcome::Accepted { guest, .. } = accept(&accepted, &[7; 32], at(2_000), &dir.0)
        else {
            panic!("accepts");
        };
        let pending = invite(&dir.0, at(3_000));
        let mut other_terminal = grant();
        other_terminal.terminal_id = "term_2".into();
        let elsewhere = create_invite(
            &dir.0,
            "friend",
            other_terminal,
            "Jerry",
            "Mac",
            0,
            3600,
            false,
            at(3_000),
        )
        .unwrap();

        // Another kind or another name in the terminal is not the grant.
        assert!(
            !rename_grants(&dir.0, "term_1", Some("llm-opt"), "x", "claude", at(4_000)).unwrap()
        );
        assert!(!rename_grants(&dir.0, "term_1", Some("other"), "x", "pi", at(4_000)).unwrap());
        assert!(rename_grants(
            &dir.0,
            "term_1",
            Some("llm-opt"),
            "llm-renamed",
            "pi",
            at(5_000)
        )
        .unwrap());

        // A fresh load: what the next admission reads.
        let store = load_store(&dir.0).unwrap();
        let record = store
            .guests
            .iter()
            .find(|record| record.guest_id == guest.guest_id)
            .unwrap();
        assert_eq!(record.grant.terminal_id, "term_1");
        assert_eq!(record.grant.agent_name.as_deref(), Some("llm-renamed"));
        assert_eq!(record.grant.agent_session, guest.grant.agent_session);
        assert_eq!(
            record.former_names,
            [FormerName {
                name: "llm-opt".into(),
                until_ms: at(5_000),
            }]
        );
        let name_of = |id: &str| {
            store
                .invites
                .iter()
                .find(|invite| invite.invite_id == id)
                .and_then(|invite| invite.grant.agent_name.clone())
        };
        assert_eq!(
            name_of(&pending.record.invite_id).as_deref(),
            Some("llm-renamed")
        );
        assert_eq!(
            name_of(&accepted.record.invite_id).as_deref(),
            Some("llm-opt"),
            "a used invite is history"
        );
        assert_eq!(
            name_of(&elsewhere.record.invite_id).as_deref(),
            Some("llm-opt"),
            "another terminal's agent keeps its own name"
        );
        assert_eq!(
            active_grant(&dir.0, &guest.guest_id)
                .unwrap()
                .agent_name
                .as_deref(),
            Some("llm-renamed")
        );

        // The pending invite binds the same terminal under the new name.
        let AdmitOutcome::Accepted { guest: late, .. } =
            accept(&pending, &[8; 32], at(6_000), &dir.0)
        else {
            panic!("accepts");
        };
        assert_eq!(late.grant.terminal_id, "term_1");
        assert_eq!(late.grant.agent_name.as_deref(), Some("llm-renamed"));
        assert!(late.former_names.is_empty());

        // Renaming back keeps both former names, oldest first.
        assert!(rename_grants(
            &dir.0,
            "term_1",
            Some("llm-renamed"),
            "llm-opt",
            "pi",
            at(7_000)
        )
        .unwrap());
        let names = || -> Vec<String> {
            load_store(&dir.0)
                .unwrap()
                .guests
                .iter()
                .find(|record| record.guest_id == guest.guest_id)
                .unwrap()
                .former_names
                .iter()
                .map(|former| former.name.clone())
                .collect()
        };
        assert_eq!(names(), ["llm-opt", "llm-renamed"]);

        // Named again after its name was cleared, the agent in the
        // terminal keeps its grants: they follow from their last name. Only
        // that terminal's agent of that kind.
        assert!(!rename_grants(&dir.0, "term_1", None, "x", "claude", at(8_000)).unwrap());
        assert!(!rename_grants(&dir.0, "term_9", None, "x", "pi", at(8_000)).unwrap());
        assert!(!rename_grants(&dir.0, "term_1", None, "llm-opt", "pi", at(8_000)).unwrap());
        assert!(rename_grants(&dir.0, "term_1", None, "llm-named", "pi", at(9_000)).unwrap());
        assert_eq!(
            active_grant(&dir.0, &guest.guest_id)
                .unwrap()
                .agent_name
                .as_deref(),
            Some("llm-named")
        );
        assert_eq!(names(), ["llm-opt", "llm-renamed", "llm-opt"]);
        let store = load_store(&dir.0).unwrap();
        assert_eq!(
            store
                .invites
                .iter()
                .find(|invite| invite.invite_id == elsewhere.record.invite_id)
                .and_then(|invite| invite.grant.agent_name.as_deref()),
            Some("llm-opt"),
            "another terminal's grant stays where it was"
        );
    }

    #[test]
    fn a_store_from_before_renames_loads_without_former_names() {
        let dir = TempDir::new("former-default");
        let accepted = invite(&dir.0, at(1_000));
        accept(&accepted, &[7; 32], at(2_000), &dir.0);
        let text = fs::read_to_string(dir.0.join("guests.json")).unwrap();
        assert!(!text.contains("former_names"), "{text}");
        let store = load_store(&dir.0).unwrap();
        assert!(store.guests[0].former_names.is_empty());
    }

    #[test]
    fn load_store_cached_does_not_cache_stale_contents_after_out_of_band_replacement() {
        let dir = TempDir::new("cached-replace-race");
        let store_path = dir.0.join("guests.json");
        let v1 = invite(&dir.0, at(1_000));
        accept(&v1, &[1; 32], at(2_000), &dir.0);
        let v1_store = load_store(&dir.0).unwrap();
        assert_eq!(v1_store.guests.len(), 1);
        let first_guest_id = v1_store.guests[0].guest_id.clone();

        // Prepare a second serialized store (with zero guests, e.g. external replacement).
        let v2_bytes = serde_json::to_vec_pretty(&GuestStore::default()).unwrap();
        invalidate_store_cache(&dir.0);

        // Simulate an out-of-band atomic rename replacing `guests.json` AFTER
        // the FD read completes and BEFORE post-read path metadata is checked.
        let replaced_during_read = load_store_cached_with_hooks(
            &dir.0,
            || {},
            || {
                let tmp = dir.0.join("external.tmp");
                fs::write(&tmp, &v2_bytes).unwrap();
                fs::set_permissions(&tmp, fs::Permissions::from_mode(FILE_MODE)).unwrap();
                fs::rename(&tmp, &store_path).unwrap();
            },
        )
        .unwrap();
        assert_eq!(
            replaced_during_read.guests.len(),
            1,
            "the in-flight read returns the consistent FD snapshot it read"
        );
        assert_eq!(replaced_during_read.guests[0].guest_id, first_guest_id);

        // The next cached lookup MUST NOT serve v1 under v2's stamp; it must read v2.
        let after = load_store_cached(&dir.0).unwrap();
        assert!(
            after.guests.is_empty(),
            "stale v1 contents must not be cached under the replacement file's stamp"
        );
    }

    #[test]
    fn load_store_cached_repairs_unreadable_mode_0000_before_open() {
        let dir = TempDir::new("cached-repair-0000");
        let store_path = dir.0.join("guests.json");
        let v1 = invite(&dir.0, at(1_000));
        accept(&v1, &[2; 32], at(2_000), &dir.0);

        // Warm the cache, then set mode 0000 on guests.json.
        assert_eq!(load_store_cached(&dir.0).unwrap().guests.len(), 1);
        fs::set_permissions(&store_path, fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(
            fs::metadata(&store_path).unwrap().permissions().mode() & 0o777,
            0o000
        );

        // Verify repair_mode restores 0600 BEFORE File::open runs (observable even as root).
        let mut mode_before_open = None;
        let reloaded = load_store_cached_with_hooks(
            &dir.0,
            || {
                mode_before_open =
                    Some(fs::metadata(&store_path).unwrap().permissions().mode() & 0o777);
            },
            || {},
        )
        .unwrap();
        assert_eq!(
            mode_before_open,
            Some(FILE_MODE),
            "guests.json permissions must be repaired to 0600 before File::open"
        );
        assert_eq!(reloaded.guests.len(), 1);
        assert_eq!(
            fs::metadata(&store_path).unwrap().permissions().mode() & 0o777,
            FILE_MODE
        );
    }

    #[test]
    fn load_store_cached_repairs_guest_directory_mode_on_warm_and_cold_cache() {
        let dir = TempDir::new("cached-repair-dir-mode");
        let v1 = invite(&dir.0, at(1_000));
        accept(&v1, &[3; 32], at(2_000), &dir.0);

        // Warm the cache.
        assert_eq!(load_store_cached(&dir.0).unwrap().guests.len(), 1);

        // 1) Widened mode 0755 on a warm cache hit must still be repaired to 0700.
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            fs::metadata(&dir.0).unwrap().permissions().mode() & 0o777,
            0o755
        );
        let warm = load_store_cached(&dir.0).unwrap();
        assert_eq!(warm.guests.len(), 1);
        assert_eq!(
            fs::metadata(&dir.0).unwrap().permissions().mode() & 0o777,
            DIR_MODE,
            "warm cache hit must repair guest directory mode from 0755 to 0700"
        );

        // 2) Missing search bit 0000 must be repaired to 0700 before statting guests.json.
        invalidate_store_cache(&dir.0);
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(
            fs::metadata(&dir.0).unwrap().permissions().mode() & 0o777,
            0o000
        );
        let mut dir_mode_before_open = None;
        let cold = load_store_cached_with_hooks(
            &dir.0,
            || {
                dir_mode_before_open =
                    Some(fs::metadata(&dir.0).unwrap().permissions().mode() & 0o777);
            },
            || {},
        )
        .unwrap();
        assert_eq!(
            dir_mode_before_open,
            Some(DIR_MODE),
            "guest directory permissions must be repaired to 0700 before opening guests.json"
        );
        assert_eq!(cold.guests.len(), 1);
        assert_eq!(
            fs::metadata(&dir.0).unwrap().permissions().mode() & 0o777,
            DIR_MODE,
            "guest directory mode 0000 must be repaired to 0700"
        );
    }

    /// [24] P1: Single-scope folder mutations never touch `guests.json` (a
    /// failure there cannot consume a folder invite); mixed-scope mutations
    /// (person-wide revoke across both stores) roll back cleanly on second
    /// write failure; an interrupted `store-tx.json` recovers on next load.
    #[test]
    fn split_store_isolates_single_scope_writes_and_recovers_mixed_scope_commits() {
        let dir = TempDir::new("split-store-atomicity");
        let single_inv = invite(&dir.0, at(1_000));
        let AdmitOutcome::Accepted {
            guest: single_guest,
            ..
        } = accept(&single_inv, &[41; 32], at(2_000), &dir.0)
        else {
            panic!("expected single guest acceptance");
        };

        let folder_inv = create_invite_with_incarnation(
            &dir.0,
            "folder-guest",
            GuestGrantInfo::folder("f1".into(), "Reviews".into()),
            Some("inc-1".into()),
            "Jerry",
            "Mac",
            0,
            3600,
            true,
            at(3_000),
        )
        .unwrap();

        // 1. Inject a write failure on `guests.json` while redeeming the folder
        //    invite: single-scope folder redemption MUST NOT touch `guests.json`
        //    and MUST succeed cleanly!
        FAIL_STORE_WRITE_PATH
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(dir.0.join(GUESTS_FILE));
        let folder_hello = serde_json::json!({
            "v": 1,
            "invite_id": folder_inv.record.invite_id,
            "secret": folder_inv.secret,
            "device": "iPhone"
        });
        let AdmitOutcome::Accepted {
            guest: folder_guest,
            ..
        } = admit_in(
            &dir.0,
            &[41; 32],
            &folder_hello,
            &AccountHello::Absent,
            at(4_000),
        )
        .expect("single-scope folder redemption must not touch guests.json")
        else {
            panic!("expected folder guest acceptance");
        };
        // The injected fault on `guests.json` was never even triggered!
        assert!(
            FAIL_STORE_WRITE_PATH
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&dir.0.join(GUESTS_FILE)),
            "guests.json must not have been written during folder redemption"
        );

        // 2. Person-wide revoke modifies BOTH `guests.json` (single_guest) and
        //    `folder_guests.json` (folder_guest, same device fingerprint).
        //    A write failure on `folder_guests.json` must not undo the
        //    single-agent revocation (rolling it back would keep a share the
        //    owner revoked usable): `guests.json` stays revoked and the result
        //    reports the folder half as incomplete.
        FAIL_STORE_WRITE_PATH
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(dir.0.join(FOLDER_GUESTS_FILE));
        let partial = revoke_in(
            &dir.0,
            RevokeTarget::Person(&single_guest.fingerprint),
            at(5_000),
        )
        .expect("the single-agent half of a person revoke commits on its own");
        let Some(Revoked::PersonIncomplete {
            revoked: records,
            uncommitted: StorePartition::Folder,
            ..
        }) = partial
        else {
            panic!("expected an incomplete person revoke, got {partial:?}");
        };
        assert_eq!(
            records
                .iter()
                .map(|guest| guest.guest_id.as_str())
                .collect::<Vec<_>>(),
            [single_guest.guest_id.as_str()]
        );
        assert!(!dir.0.join(STORE_TX_FILE).exists());
        let after_rollback = load_store(&dir.0).unwrap();
        for guest in &after_rollback.guests {
            assert_eq!(
                guest.revoked,
                guest.guest_id == single_guest.guest_id,
                "only the single-agent grant is revoked: {:?}",
                after_rollback.guests
            );
        }

        // 3. Simulate a crash after writing `store-tx.json` and `guests.json`
        //    (before `folder_guests.json` updated): the next load must recover
        //    both stores cleanly and delete `store-tx.json`.
        let mut target_store = after_rollback.clone();
        for guest in &mut target_store.guests {
            if guest.guest_id == single_guest.guest_id || guest.guest_id == folder_guest.guest_id {
                guest.revoked = true;
                guest.revoked_ms = Some(at(6_000));
            }
        }
        let (target_legacy, target_folder) = partition_store(&target_store);
        let pre_legacy_bytes = read_private(&dir.0.join(GUESTS_FILE)).unwrap();
        let target_legacy_bytes = serde_json::to_vec_pretty(&target_legacy).unwrap();
        let legacy_ops = diff_legacy_ops(&partition_store(&after_rollback).0, &target_legacy, None);
        write_private(
            &dir.0.join(STORE_TX_FILE),
            &serde_json::to_vec_pretty(&PendingStoreTx {
                pre_legacy_sha256: pre_legacy_bytes.as_deref().map(sha256_hex),
                post_legacy_sha256: Some(sha256_hex(&target_legacy_bytes)),
                legacy_ops,
                legacy: target_legacy.clone(),
                folder: target_folder,
                completed: false,
            })
            .unwrap(),
        )
        .unwrap();
        // Write only the legacy half on disk to simulate mid-commit crash.
        write_private(&dir.0.join(GUESTS_FILE), &target_legacy_bytes).unwrap();
        let recovered = load_store_cached(&dir.0).unwrap();
        assert!(!dir.0.join(STORE_TX_FILE).exists());
        assert!(
            recovered.guests.iter().all(|guest| guest.revoked),
            "crash recovery must roll forward both legacy and folder stores: {:?}",
            recovered.guests
        );
    }

    /// [1] P1: Journal recovery must NEVER undo a revocation saved in
    /// `guests.json` by a rolled-back older binary while `store-tx.json` was
    /// pending.
    #[test]
    fn journal_recovery_never_undoes_revocation_saved_after_rollback() {
        let dir = TempDir::new("journal-rollback-revocation");
        let dev_a = [0x31u8; 32];
        let dev_b = [0x32u8; 32];

        let inv_single_a = create_invite(
            &dir.0,
            "alice-a",
            grant(),
            "Jerry",
            "Old Mac",
            1,
            3600,
            false,
            at(1_000),
        )
        .unwrap();
        let inv_single_b = create_invite(
            &dir.0,
            "bob-b",
            grant(),
            "Jerry",
            "Old Mac",
            1,
            3600,
            false,
            at(1_100),
        )
        .unwrap();
        let inv_folder_a = create_invite_with_incarnation(
            &dir.0,
            "alice-folder",
            GuestGrantInfo::folder("f1".into(), "Reviews".into()),
            Some("inc-1".into()),
            "Jerry",
            "Old Mac",
            1,
            3600,
            true,
            at(1_200),
        )
        .unwrap();

        let redeem = |inv: &NewInvite| {
            serde_json::json!({
                "v": 1,
                "invite_id": inv.record.invite_id,
                "secret": inv.secret,
                "device": "iPhone",
            })
        };
        let AdmitOutcome::Accepted {
            guest: single_a, ..
        } = admit_in(
            &dir.0,
            &dev_a,
            &redeem(&inv_single_a),
            &AccountHello::Absent,
            at(2_000),
        )
        .unwrap()
        else {
            panic!("expected single_a accepted");
        };
        let AdmitOutcome::Accepted {
            guest: single_b, ..
        } = admit_in(
            &dir.0,
            &dev_b,
            &redeem(&inv_single_b),
            &AccountHello::Absent,
            at(2_100),
        )
        .unwrap()
        else {
            panic!("expected single_b accepted");
        };
        let AdmitOutcome::Accepted {
            guest: folder_a, ..
        } = admit_in(
            &dir.0,
            &dev_a,
            &redeem(&inv_folder_a),
            &AccountHello::Absent,
            at(2_200),
        )
        .unwrap()
        else {
            panic!("expected folder_a accepted");
        };

        // Snapshot a mixed-scope relabel tx before rollback (`single_b` is active in `tx.legacy`).
        let before = load_store(&dir.0).unwrap();
        let (legacy_before, _) = partition_store(&before);
        let pre_legacy_bytes = read_private(&dir.0.join(GUESTS_FILE)).unwrap().unwrap();
        let mut after_relabel = before.clone();
        for g in &mut after_relabel.guests {
            g.machine_label = "Renamed Mac".into();
            g.machine_label_rev = 5;
        }
        let (legacy_after, folder_after) = partition_store(&after_relabel);
        let post_legacy_bytes = serde_json::to_vec_pretty(&legacy_after).unwrap();
        let legacy_ops = diff_legacy_ops(&legacy_before, &legacy_after, Some(Some(5)));

        // Simulate rollback: older binary (unaware of `store-tx.json`) revokes `single_b`
        // directly in `guests.json`.
        let mut rolled_back_legacy = legacy_before.clone();
        for g in &mut rolled_back_legacy.guests {
            if g.guest_id == single_b.guest_id {
                g.revoked = true;
                g.revoked_ms = Some(at(3_000));
            }
        }
        write_private(
            &dir.0.join(GUESTS_FILE),
            &serde_json::to_vec_pretty(&rolled_back_legacy).unwrap(),
        )
        .unwrap();

        // Leave the pre-rollback `store-tx.json` pending, then upgrade & load.
        write_private(
            &dir.0.join(STORE_TX_FILE),
            &serde_json::to_vec_pretty(&PendingStoreTx {
                pre_legacy_sha256: Some(sha256_hex(&pre_legacy_bytes)),
                post_legacy_sha256: Some(sha256_hex(&post_legacy_bytes)),
                legacy_ops,
                legacy: legacy_after,
                folder: folder_after,
                completed: false,
            })
            .unwrap(),
        )
        .unwrap();

        let recovered = load_store(&dir.0).unwrap();
        assert!(!dir.0.join(STORE_TX_FILE).exists());

        let rec_b = recovered
            .guests
            .iter()
            .find(|g| g.guest_id == single_b.guest_id)
            .unwrap();
        assert!(
            rec_b.revoked,
            "recovery must NEVER resurrect single_b revoked during rollback"
        );
        let rec_a = recovered
            .guests
            .iter()
            .find(|g| g.guest_id == single_a.guest_id)
            .unwrap();
        assert_eq!(rec_a.machine_label, "Renamed Mac");
        let rec_f = recovered
            .guests
            .iter()
            .find(|g| g.guest_id == folder_a.guest_id)
            .unwrap();
        assert_eq!(rec_f.machine_label, "Renamed Mac");
    }

    /// [12] P2 & [21] P3: A single-scope folder invite redemption must NOT rewrite
    /// `guests.json` solely for unrelated expired legacy invite retention.
    #[test]
    fn folder_invite_redemption_ignores_unrelated_legacy_retention_cleanup() {
        let dir = TempDir::new("folder-redemption-legacy-retention");
        let dev = [0x44u8; 32];
        // Seed an expired legacy invite directly into `guests.json` so it is
        // definitely present past `EXPIRED_INVITE_RETENTION_MS` right before
        // folder redemption (rather than pruned during creation).
        let expired_legacy = InviteRecord {
            invite_id: "inv-expired-legacy".into(),
            secret_sha256: "00".repeat(32),
            name: "expired-legacy".into(),
            grant: grant(),
            owner_name: "Jerry".into(),
            machine_label: "Mac".into(),
            machine_label_rev: 0,
            created_ms: 1_000,
            expires_ms: 61_000,
            used_by: None,
            share_gram: false,
            share_sites: false,
            short: None,
            terminal_sessions: Vec::new(),
            folder_incarnation: None,
        };
        let legacy_store = GuestStore {
            guests: Vec::new(),
            invites: vec![expired_legacy],
            owners: Vec::new(),
        };
        ensure_dir(&dir.0).unwrap();
        write_private(
            &dir.0.join(GUESTS_FILE),
            &serde_json::to_vec_pretty(&legacy_store).unwrap(),
        )
        .unwrap();
        assert!(
            load_store(&dir.0)
                .unwrap()
                .invites
                .iter()
                .any(|inv| inv.invite_id == "inv-expired-legacy"),
            "expired legacy invite must exist immediately before folder redemption"
        );
        let now = now_ms();
        let folder_inv = create_invite_with_incarnation(
            &dir.0,
            "alice-folder",
            GuestGrantInfo::folder("f1".into(), "Reviews".into()),
            Some("inc-1".into()),
            "Jerry",
            "Mac",
            0,
            3600,
            true,
            now,
        )
        .unwrap();
        // Verify the expired legacy invite is STILL in `guests.json` right before redemption.
        assert!(
            load_store(&dir.0)
                .unwrap()
                .invites
                .iter()
                .any(|inv| inv.invite_id == "inv-expired-legacy"),
            "creating folder invite must not have pruned expired legacy invite"
        );

        // Fail any write to `guests.json`; folder redemption must NOT touch it.
        FAIL_STORE_WRITE_PATH
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(dir.0.join(GUESTS_FILE));
        let redeem = |inv: &NewInvite| {
            serde_json::json!({
                "v": 1,
                "invite_id": inv.record.invite_id,
                "secret": inv.secret,
                "device": "iPhone",
            })
        };
        let outcome = admit_in(
            &dir.0,
            &dev,
            &redeem(&folder_inv),
            &AccountHello::Absent,
            now + 10,
        )
        .expect("folder redemption must succeed without touching guests.json");
        assert!(matches!(outcome, AdmitOutcome::Accepted { .. }));
        // Confirm the injected failure on `guests.json` was never even hit.
        assert!(
            FAIL_STORE_WRITE_PATH
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&dir.0.join(GUESTS_FILE)),
            "guests.json must not have been written during folder invite redemption"
        );
    }

    /// [14] P2: Divergent-journal relabel replay must preserve whether the
    /// interrupted relabel was versioned or unversioned, plus each row's prior
    /// state:
    /// 1. An unversioned relabel on a row already at revision 7 MUST apply when
    ///    that row was untouched during rollback.
    /// 2. An unversioned relabel on a row at revision 0 MUST NOT overwrite an
    ///    intervening higher-revision relabel saved during rollback.
    #[test]
    fn divergent_journal_relabel_replay_preserves_revision_intent() {
        let dir = TempDir::new("journal-relabel-intent");
        let dev_a = [0x51u8; 32];
        let dev_b = [0x52u8; 32];
        let inv_rev7 = create_invite(
            &dir.0,
            "g-rev7",
            grant(),
            "Jerry",
            "Old-7",
            7,
            3600,
            false,
            at(1_000),
        )
        .unwrap();
        let inv_rev0 = create_invite(
            &dir.0,
            "g-rev0",
            grant(),
            "Jerry",
            "Old-0",
            0,
            3600,
            false,
            at(1_100),
        )
        .unwrap();
        let inv_folder = create_invite_with_incarnation(
            &dir.0,
            "g-folder",
            GuestGrantInfo::folder("f1".into(), "Reviews".into()),
            Some("inc-1".into()),
            "Jerry",
            "Old-F",
            0,
            3600,
            true,
            at(1_200),
        )
        .unwrap();
        let redeem = |inv: &NewInvite| {
            serde_json::json!({
                "v": 1,
                "invite_id": inv.record.invite_id,
                "secret": inv.secret,
                "device": "iPhone",
            })
        };
        let AdmitOutcome::Accepted { guest: g_rev7, .. } = admit_in(
            &dir.0,
            &dev_a,
            &redeem(&inv_rev7),
            &AccountHello::Absent,
            at(2_000),
        )
        .unwrap() else {
            panic!("expected g_rev7");
        };
        let AdmitOutcome::Accepted { guest: g_rev0, .. } = admit_in(
            &dir.0,
            &dev_b,
            &redeem(&inv_rev0),
            &AccountHello::Absent,
            at(2_100),
        )
        .unwrap() else {
            panic!("expected g_rev0");
        };
        let AdmitOutcome::Accepted { .. } = admit_in(
            &dir.0,
            &dev_a,
            &redeem(&inv_folder),
            &AccountHello::Absent,
            at(2_200),
        )
        .unwrap() else {
            panic!("expected folder guest");
        };

        // Snapshot an interrupted UNVERSIONED host-wide relabel (`rev = None`) to "Unversioned New".
        let before = load_store(&dir.0).unwrap();
        let (legacy_before, _) = partition_store(&before);
        let pre_legacy_bytes = read_private(&dir.0.join(GUESTS_FILE)).unwrap().unwrap();
        let mut after_relabel = before.clone();
        for g in &mut after_relabel.guests {
            g.machine_label = "Unversioned New".into();
        }
        let (legacy_after, folder_after) = partition_store(&after_relabel);
        let post_legacy_bytes = serde_json::to_vec_pretty(&legacy_after).unwrap();
        let legacy_ops = diff_legacy_ops(&legacy_before, &legacy_after, Some(None));

        // Simulate rollback modifying `g_rev0` to revision 5 ("Newer Rev5"),
        // while leaving `g_rev7` untouched at ("Old-7", rev 7).
        let mut rolled_back_legacy = legacy_before.clone();
        for g in &mut rolled_back_legacy.guests {
            if g.guest_id == g_rev0.guest_id {
                g.machine_label = "Newer Rev5".into();
                g.machine_label_rev = 5;
            }
        }
        write_private(
            &dir.0.join(GUESTS_FILE),
            &serde_json::to_vec_pretty(&rolled_back_legacy).unwrap(),
        )
        .unwrap();

        write_private(
            &dir.0.join(STORE_TX_FILE),
            &serde_json::to_vec_pretty(&PendingStoreTx {
                pre_legacy_sha256: Some(sha256_hex(&pre_legacy_bytes)),
                post_legacy_sha256: Some(sha256_hex(&post_legacy_bytes)),
                legacy_ops,
                legacy: legacy_after,
                folder: folder_after,
                completed: false,
            })
            .unwrap(),
        )
        .unwrap();

        let recovered = load_store(&dir.0).unwrap();
        let rec7 = recovered
            .guests
            .iter()
            .find(|g| g.guest_id == g_rev7.guest_id)
            .unwrap();
        assert_eq!(
            rec7.machine_label, "Unversioned New",
            "untouched rev-7 row must receive the interrupted unversioned relabel"
        );
        assert_eq!(rec7.machine_label_rev, 7);

        let rec0 = recovered
            .guests
            .iter()
            .find(|g| g.guest_id == g_rev0.guest_id)
            .unwrap();
        assert_eq!(
            rec0.machine_label, "Newer Rev5",
            "intervening rev-5 relabel must NOT be overwritten by an earlier unversioned relabel"
        );
        assert_eq!(rec0.machine_label_rev, 5);
    }

    /// [15] P2: Unreadable `folder_guests.json` must NOT disable valid
    /// owner-browser access or link demand in `guests.json`, while denying
    /// access to the unreadable Folder partition.
    #[test]
    fn unreadable_folder_store_does_not_disable_owner_browser_or_link_demand() {
        let dir = TempDir::new("unreadable-folder-owner-ok");
        let now = at(5_000);
        let owner_grant = super::super::owner::OwnerGrant {
            grant_id: "og-1".into(),
            device_pub: "pub-owner".into(),
            fingerprint: "SHA256:aaaa·bbbb·cccc·dddd".into(),
            device: "Safari".into(),
            account: "sub-owner".into(),
            scope: crate::api::schema::OwnerScope::Terminal,
            approved_by: "iPhone".into(),
            created_ms: now,
            expires_ms: now + 3_600_000,
            renewed_ms: None,
            last_seen_ms: None,
            revoked: false,
            revoked_ms: None,
            last_connected_ms: None,
        };
        update_legacy_store(&dir.0, |store| {
            store.owners.push(owner_grant);
            ((), true)
        })
        .unwrap();

        // Corrupt `folder_guests.json`.
        write_private(&dir.0.join(FOLDER_GUESTS_FILE), b"{not-valid-json").unwrap();

        assert!(
            link_wanted_in(&dir.0, now + 100),
            "link_wanted_in must stay true for valid owner-browser grant despite corrupt folder_guests.json"
        );
        let legacy = load_legacy_store_cached(&dir.0).expect("legacy owner read must succeed");
        assert_eq!(legacy.owners.len(), 1);
        assert_eq!(legacy.owners[0].grant_id, "og-1");

        // Combined load (folder partition) still fails closed.
        assert!(
            load_store(&dir.0).is_err(),
            "combined load must still fail closed on corrupt folder_guests.json"
        );
    }

    /// [9] P2: A damaged `folder_guests.json` must NOT disconnect or refuse
    /// explicit-ID reconnections or active lookups for valid single-agent
    /// guests stored in `guests.json`.
    #[test]
    fn damaged_folder_store_does_not_disconnect_valid_single_agent_guest() {
        let dir = TempDir::new("damaged-folder-single-agent-ok");
        let now = at(10_000);
        let invite =
            create_invite(&dir.0, "Alice", grant(), "Owner", "Mac", 1, 60, true, now).unwrap();
        let dev = [0x42u8; 32];
        let fp = fingerprint(&dev);
        let redeem = serde_json::json!({
            "v": 1,
            "invite_id": invite.record.invite_id,
            "secret": invite.secret,
            "device": "iPhone",
        });
        let AdmitOutcome::Accepted { guest, .. } =
            admit_in(&dir.0, &dev, &redeem, &AccountHello::Absent, now + 10).unwrap()
        else {
            panic!("expected invite acceptance");
        };

        // Corrupt `folder_guests.json`.
        write_private(&dir.0.join(FOLDER_GUESTS_FILE), b"{corrupt-folder-json").unwrap();

        // Active record, active grant, shares_gram, and is_revoked MUST keep
        // working for the single-agent guest without touching `folder_guests.json`.
        assert_eq!(
            active_record(&dir.0, &guest.guest_id)
                .expect("active_record must succeed")
                .guest_id,
            guest.guest_id
        );
        assert!(active_grant(&dir.0, &guest.guest_id).is_some());
        assert!(shares_gram(&dir.0, &guest.guest_id));
        assert!(!is_revoked(&dir.0, &guest.guest_id, &fp));

        // Explicit-ID returning reconnection MUST also succeed!
        let reconnect = serde_json::json!({
            "v": 1,
            "guest_id": guest.guest_id,
            "device": "iPhone",
        });
        let outcome = admit_in(
            &dir.0,
            &dev,
            &reconnect,
            &AccountHello::Absent,
            now + 120_000,
        )
        .expect("explicit-ID single-agent reconnection must succeed despite damaged folder store");
        assert!(
            matches!(outcome, AdmitOutcome::Returning { .. }),
            "expected Returning outcome, got {outcome:?}"
        );
    }

    /// [10] P2: If `store-tx.json` cannot be unlinked after recovery, it must
    /// durably record `completed: true` (or fail closed when completion cannot
    /// be recorded) so a stale journal can NEVER overwrite a later folder
    /// mutation such as a revocation.
    #[test]
    fn unretired_journal_marks_completed_or_fails_closed_without_undoing_later_revocation() {
        let dir = TempDir::new("journal-retire-failclosed");
        let now = at(20_000);
        let folder_grant = GuestGrantInfo {
            terminal_id: String::new(),
            agent_name: None,
            agent_kind: None,
            agent_session: None,
            folder_id: Some("f1".into()),
            folder_name: Some("Reviews".into()),
            folder_members: None,
            folder_deleted: None,
        };
        let invite = create_invite_with_incarnation(
            &dir.0,
            "Bob",
            folder_grant,
            Some("inc-1".into()),
            "Owner",
            "Mac",
            1,
            60,
            true,
            now,
        )
        .unwrap();
        let dev = [0x55u8; 32];
        let redeem = serde_json::json!({
            "v": 1,
            "invite_id": invite.record.invite_id,
            "secret": invite.secret,
            "device": "iPhone",
        });
        let AdmitOutcome::Accepted { guest, .. } =
            admit_in(&dir.0, &dev, &redeem, &AccountHello::Absent, now + 10).unwrap()
        else {
            panic!("expected acceptance");
        };

        let store_before = load_store(&dir.0).unwrap();
        let (legacy_snap, folder_snap) = partition_store(&store_before);
        let tx_path = dir.0.join(STORE_TX_FILE);
        let tx = PendingStoreTx {
            pre_legacy_sha256: None,
            post_legacy_sha256: None,
            legacy_ops: Vec::new(),
            legacy: legacy_snap,
            folder: folder_snap,
            completed: false,
        };
        write_private(&tx_path, &serde_json::to_vec_pretty(&tx).unwrap()).unwrap();

        // (a) Fail BOTH unlink and completion write -> recovery MUST fail closed!
        FAIL_STORE_REMOVE_PATH
            .lock()
            .unwrap()
            .insert(tx_path.clone());
        FAIL_STORE_WRITE_PATH
            .lock()
            .unwrap()
            .insert(tx_path.clone());
        assert!(
            load_store(&dir.0).is_err(),
            "recovery must fail closed if store-tx.json can neither be unlinked nor marked completed"
        );

        // (b) Fail ONLY unlink -> recovery durably writes `completed: true`!
        FAIL_STORE_REMOVE_PATH
            .lock()
            .unwrap()
            .insert(tx_path.clone());
        load_store(&dir.0).expect("recovery succeeds once completed: true is persisted");
        assert!(
            tx_path.exists(),
            "journal remained on disk after unlink failure"
        );
        let saved_tx: PendingStoreTx =
            serde_json::from_slice(&fs::read(&tx_path).unwrap()).unwrap();
        assert!(
            saved_tx.completed,
            "journal must durably record completed: true"
        );

        // Now revoke the folder guest (a folder-only write) while keeping unlink failing!
        FAIL_STORE_REMOVE_PATH
            .lock()
            .unwrap()
            .insert(tx_path.clone());
        revoke_in(&dir.0, RevokeTarget::Guest(&guest.guest_id), now + 100).unwrap();

        // Next load MUST NOT let the stale `store-tx.json` undo the revocation!
        FAIL_STORE_REMOVE_PATH
            .lock()
            .unwrap()
            .insert(tx_path.clone());
        let after = load_store(&dir.0).unwrap();
        let rec = after
            .guests
            .iter()
            .find(|g| g.guest_id == guest.guest_id)
            .unwrap();
        assert!(
            rec.revoked,
            "completed stale store-tx.json must NEVER undo a later folder revocation"
        );
    }

    /// [8] P1 (Round 6): When `folder_guests.json` is corrupt/malformed, a
    /// valid single-agent guest in `guests.json` MUST still be revocable via
    /// `revoke_in` so the revocation persists and blocks reconnection.
    #[test]
    fn damaged_folder_store_still_allows_revoking_valid_single_agent_guest() {
        let dir = TempDir::new("damaged-folder-revoke-single");
        let now = at(1_000);
        let invite =
            create_invite(&dir.0, "Alice", grant(), "Owner", "Mac", 1, 60, true, now).unwrap();
        let dev = [0x66u8; 32];
        let redeem = json!({
            "v": 1,
            "invite_id": invite.record.invite_id,
            "secret": invite.secret,
            "device": "iPhone",
        });
        let AdmitOutcome::Accepted { guest, .. } =
            admit_in(&dir.0, &dev, &redeem, &AccountHello::Absent, now + 10).unwrap()
        else {
            panic!("expected single-agent guest acceptance");
        };

        // Corrupt `folder_guests.json` with malformed JSON.
        fs::write(dir.0.join(FOLDER_GUESTS_FILE), b"{corrupt-folder-store").unwrap();

        // Explicit-ID reconnection works before revocation.
        let reconnect_hello = json!({
            "v": 1,
            "guest_id": guest.guest_id,
            "device": "iPhone",
        });
        assert!(matches!(
            admit_in(
                &dir.0,
                &dev,
                &reconnect_hello,
                &AccountHello::Absent,
                now + 20,
            )
            .unwrap(),
            AdmitOutcome::Returning { .. }
        ));

        // Revoking the single-agent guest MUST succeed despite damaged `folder_guests.json`!
        let revoked = revoke_in(&dir.0, RevokeTarget::Guest(&guest.guest_id), now + 30)
            .expect("revoking single-agent guest must not fail on corrupt folder_guests.json");
        let Some(Revoked::Guest(record)) = revoked else {
            panic!("expected Revoked::Guest, got {revoked:?}");
        };
        assert!(record.revoked);
        assert!(
            is_revoked(&dir.0, &guest.guest_id, &guest.fingerprint),
            "revoked single-agent guest must report is_revoked == true"
        );

        // Reconnecting with explicit `guest_id` MUST now be refused!
        let after_revoke = admit_in(
            &dir.0,
            &dev,
            &reconnect_hello,
            &AccountHello::Absent,
            now + 40,
        )
        .unwrap();
        assert!(
            matches!(after_revoke, AdmitOutcome::Refused("revoked")),
            "revoked single-agent guest must be refused on reconnect: {after_revoke:?}"
        );
    }

    /// A single-agent guest admitted with Gram sharing on, then `folder_guests.json` corrupted.
    fn single_agent_guest_with_damaged_folder_store(name: &str) -> (TempDir, GuestRecord, u64) {
        let dir = TempDir::new(name);
        let now = at(1_000);
        let invite =
            create_invite(&dir.0, "Alice", grant(), "Owner", "Mac", 1, 60, true, now).unwrap();
        let redeem = json!({
            "v": 1,
            "invite_id": invite.record.invite_id,
            "secret": invite.secret,
            "device": "iPhone",
        });
        let AdmitOutcome::Accepted { guest, .. } = admit_in(
            &dir.0,
            &[0x67u8; 32],
            &redeem,
            &AccountHello::Absent,
            now + 10,
        )
        .unwrap() else {
            panic!("expected single-agent guest acceptance");
        };
        assert!(guest.share_gram);
        fs::write(dir.0.join(FOLDER_GUESTS_FILE), b"{corrupt-folder-store").unwrap();
        (dir, guest, now)
    }

    #[test]
    fn damaged_folder_store_still_allows_turning_off_single_agent_gram() {
        let (dir, guest, _) =
            single_agent_guest_with_damaged_folder_store("damaged-folder-gram-off");
        let updated = update_share_gram(&dir.0, &guest.guest_id, false)
            .expect("turning Gram off must not fail on a corrupt folder_guests.json")
            .expect("the single-agent guest is known");
        assert!(!updated.share_gram);
        let legacy = load_legacy_store_unlocked(&dir.0).unwrap();
        let stored = legacy
            .guests
            .iter()
            .find(|record| record.guest_id == guest.guest_id)
            .unwrap();
        assert!(!stored.share_gram, "guests.json keeps Gram off");
    }

    #[test]
    fn invite_share_sites_round_trips_and_defaults_off() {
        // Deserializing GuestInviteCreateParams without share_sites defaults to false.
        let omitted: crate::api::schema::GuestInviteCreateParams = serde_json::from_value(json!({
            "target": "agent-a",
            "name": "Alice",
            "owner_name": "Owner",
            "machine_label": "Mac",
        }))
        .unwrap();
        assert!(!omitted.share_sites);

        let dir = TempDir::new("invite-share-sites");
        let now = at(2_000);

        // Invite without share_sites gives no site access after acceptance.
        let inv_off = create_invite_with_incarnation_and_sites(
            &dir.0,
            "NoSites",
            grant(),
            None,
            "Owner",
            "Mac",
            1,
            60,
            false,
            omitted.share_sites,
            now,
        )
        .unwrap();
        assert!(!inv_off.record.share_sites);
        let redeem_off = json!({
            "v": 1,
            "invite_id": inv_off.record.invite_id,
            "secret": inv_off.secret,
            "device": "Laptop",
        });
        let AdmitOutcome::Accepted { guest: g_off, .. } = admit_in(
            &dir.0,
            &[0x31u8; 32],
            &redeem_off,
            &AccountHello::Absent,
            now + 5,
        )
        .unwrap() else {
            panic!("expected acceptance");
        };
        assert!(!g_off.share_sites);
        assert!(!shares_sites(&dir.0, &g_off.guest_id));

        // Invite with share_sites: true persists on invite and grants site access.
        let inv_on = create_invite_with_incarnation_and_sites(
            &dir.0,
            "WithSites",
            grant(),
            None,
            "Owner",
            "Mac",
            1,
            60,
            false,
            true,
            now + 10,
        )
        .unwrap();
        assert!(inv_on.record.share_sites);
        let redeem_on = json!({
            "v": 1,
            "invite_id": inv_on.record.invite_id,
            "secret": inv_on.secret,
            "device": "Phone",
        });
        let AdmitOutcome::Accepted { guest: g_on, .. } = admit_in(
            &dir.0,
            &[0x32u8; 32],
            &redeem_on,
            &AccountHello::Absent,
            now + 15,
        )
        .unwrap() else {
            panic!("expected acceptance");
        };
        assert!(g_on.share_sites);
        assert!(shares_sites(&dir.0, &g_on.guest_id));
    }

    #[test]
    fn damaged_folder_store_still_revokes_a_persons_single_agent_shares() {
        let (dir, guest, now) =
            single_agent_guest_with_damaged_folder_store("damaged-folder-revoke-person");
        let revoked = revoke_in(&dir.0, RevokeTarget::Person(guest.person()), now + 30)
            .expect("a known person's single-agent shares are revoked despite the damaged store");
        let Some(Revoked::PersonIncomplete {
            revoked: records,
            uncommitted: StorePartition::Folder,
            ..
        }) = revoked
        else {
            panic!("expected an incomplete person revoke, got {revoked:?}");
        };
        assert_eq!(records.len(), 1);
        assert!(records[0].revoked);
        assert!(is_revoked(&dir.0, &guest.guest_id, &guest.fingerprint));

        // A person unknown to guests.json cannot be resolved without the folder store.
        assert!(revoke_in(&dir.0, RevokeTarget::Person("nobody-0123456789"), now + 40).is_err());
    }

    /// A single-agent share and a folder share of one person (same device).
    fn person_with_both_partitions(name: &str) -> (TempDir, GuestRecord, GuestRecord) {
        let dir = TempDir::new(name);
        let single_inv = invite(&dir.0, at(1_000));
        let AdmitOutcome::Accepted {
            guest: single_guest,
            ..
        } = accept(&single_inv, &[41; 32], at(2_000), &dir.0)
        else {
            panic!("expected single guest acceptance");
        };
        let folder_inv = create_invite_with_incarnation(
            &dir.0,
            "folder-guest",
            GuestGrantInfo::folder("f1".into(), "Reviews".into()),
            Some("inc-1".into()),
            "Jerry",
            "Mac",
            0,
            3600,
            true,
            at(3_000),
        )
        .unwrap();
        let folder_hello = serde_json::json!({
            "v": 1,
            "invite_id": folder_inv.record.invite_id,
            "secret": folder_inv.secret,
            "device": "iPhone"
        });
        let AdmitOutcome::Accepted {
            guest: folder_guest,
            ..
        } = admit_in(
            &dir.0,
            &[41; 32],
            &folder_hello,
            &AccountHello::Absent,
            at(4_000),
        )
        .unwrap()
        else {
            panic!("expected folder guest acceptance");
        };
        assert_eq!(single_guest.person(), folder_guest.person());
        (dir, single_guest, folder_guest)
    }

    /// A `guests.json` write failure never skips the person's folder shares:
    /// both partitions are attempted and the result names the one that did
    /// not commit.
    #[test]
    fn person_revoke_commits_folder_shares_when_guests_json_write_fails() {
        let (dir, single_guest, folder_guest) =
            person_with_both_partitions("person-revoke-legacy-write-fails");
        FAIL_STORE_WRITE_PATH
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(dir.0.join(GUESTS_FILE));
        let revoked = revoke_in(
            &dir.0,
            RevokeTarget::Person(single_guest.person()),
            at(5_000),
        )
        .expect("the folder half of a person revoke commits on its own");
        let Some(Revoked::PersonIncomplete {
            revoked: records,
            uncommitted: StorePartition::SingleAgent,
            ..
        }) = revoked
        else {
            panic!("expected the single-agent half reported uncommitted, got {revoked:?}");
        };
        assert_eq!(
            records
                .iter()
                .map(|guest| guest.guest_id.as_str())
                .collect::<Vec<_>>(),
            [folder_guest.guest_id.as_str()]
        );
        assert!(is_revoked(
            &dir.0,
            &folder_guest.guest_id,
            &folder_guest.fingerprint
        ));
        assert!(!is_revoked(
            &dir.0,
            &single_guest.guest_id,
            &single_guest.fingerprint
        ));

        // Retried once `guests.json` is writable, the person is fully revoked.
        let retried = revoke_in(
            &dir.0,
            RevokeTarget::Person(single_guest.person()),
            at(6_000),
        )
        .unwrap();
        let Some(Revoked::Person(records)) = retried else {
            panic!("expected a complete person revoke, got {retried:?}");
        };
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].guest_id, single_guest.guest_id);
    }

    /// A person revoke commits each partition through its one commit path, so
    /// it applies the same retention as every other mutation.
    #[test]
    fn person_revoke_applies_partition_retention() {
        let (dir, single_guest, _) = person_with_both_partitions("person-revoke-retention");
        // Plant an unused invite long past retention in each partition,
        // written directly so no commit has pruned it yet.
        fn plant_stale(invites: &mut Vec<InviteRecord>, id: &str) {
            let mut stale = invites[0].clone();
            stale.invite_id = id.into();
            stale.used_by = None;
            stale.short = None;
            stale.expires_ms = 1;
            invites.push(stale);
        }
        let mut legacy: GuestStore =
            serde_json::from_slice(&fs::read(dir.0.join(GUESTS_FILE)).unwrap()).unwrap();
        plant_stale(&mut legacy.invites, "stale-legacy");
        write_private(
            &dir.0.join(GUESTS_FILE),
            &serde_json::to_vec_pretty(&legacy).unwrap(),
        )
        .unwrap();
        let mut folder: FolderGuestStore =
            serde_json::from_slice(&fs::read(dir.0.join(FOLDER_GUESTS_FILE)).unwrap()).unwrap();
        plant_stale(&mut folder.invites, "stale-folder");
        write_private(
            &dir.0.join(FOLDER_GUESTS_FILE),
            &serde_json::to_vec_pretty(&folder).unwrap(),
        )
        .unwrap();

        revoke_in(
            &dir.0,
            RevokeTarget::Person(single_guest.person()),
            at(5_000),
        )
        .unwrap();
        let store = load_store(&dir.0).unwrap();
        let ids: Vec<_> = store.invites.iter().map(|i| i.invite_id.as_str()).collect();
        assert!(
            !ids.contains(&"stale-legacy") && !ids.contains(&"stale-folder"),
            "expired invites past retention must be dropped by the revoke's commits: {ids:?}"
        );
    }

    /// Retiring the journal is durable: when the directory entry of the unlink
    /// cannot be synced, the journal is durably marked completed instead, so a
    /// crash cannot bring back an active journal behind a newer mutation.
    #[test]
    fn journal_retirement_falls_back_to_completed_marker_without_directory_sync() {
        let dir = TempDir::new("journal-retire-dir-sync");
        ensure_dir(&dir.0).unwrap();
        let tx_path = dir.0.join(STORE_TX_FILE);
        let tx = PendingStoreTx {
            pre_legacy_sha256: None,
            post_legacy_sha256: None,
            legacy_ops: Vec::new(),
            legacy: GuestStore::default(),
            folder: FolderGuestStore::default(),
            completed: false,
        };
        write_private(&tx_path, &serde_json::to_vec_pretty(&tx).unwrap()).unwrap();
        FAIL_DIR_SYNC_PATH
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(dir.0.clone());
        retire_pending_tx_unlocked(&tx_path, &tx).unwrap();
        let marker: PendingStoreTx =
            serde_json::from_slice(&fs::read(&tx_path).expect("completed marker written")).unwrap();
        assert!(marker.completed);
    }

    /// The journal is durable before either store file changes: when its
    /// directory entry cannot be synced, the mixed-scope commit aborts with
    /// both store files and no journal left behind.
    #[test]
    fn mixed_scope_commit_aborts_when_journal_installation_is_not_durable() {
        let (dir, single_guest, folder_guest) =
            person_with_both_partitions("journal-install-dir-sync");
        let legacy_before = fs::read(dir.0.join(GUESTS_FILE)).unwrap();
        let folder_before = fs::read(dir.0.join(FOLDER_GUESTS_FILE)).unwrap();
        let mut legacy_after: GuestStore = serde_json::from_slice(&legacy_before).unwrap();
        legacy_after.guests[0].share_gram = !legacy_after.guests[0].share_gram;
        let mut folder_after: FolderGuestStore = serde_json::from_slice(&folder_before).unwrap();
        folder_after.guests[0].share_gram = !folder_after.guests[0].share_gram;
        FAIL_DIR_SYNC_PATH
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(dir.0.clone());
        let result = with_lock(&dir.0, || {
            write_store_diff_unlocked(
                &dir.0,
                &serde_json::from_slice(&legacy_before).unwrap(),
                &serde_json::from_slice(&folder_before).unwrap(),
                &legacy_after,
                &folder_after,
                None,
            )
        });
        assert!(
            result.is_err(),
            "a journal that is not durable aborts the commit"
        );
        assert!(!dir.0.join(STORE_TX_FILE).exists());
        assert_eq!(fs::read(dir.0.join(GUESTS_FILE)).unwrap(), legacy_before);
        assert_eq!(
            fs::read(dir.0.join(FOLDER_GUESTS_FILE)).unwrap(),
            folder_before
        );
        assert!(!is_revoked(
            &dir.0,
            &single_guest.guest_id,
            &single_guest.fingerprint
        ));
        assert!(!is_revoked(
            &dir.0,
            &folder_guest.guest_id,
            &folder_guest.fingerprint
        ));
    }
}
