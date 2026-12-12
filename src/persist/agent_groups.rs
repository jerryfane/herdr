//! The owner's agent folders and stars (`agent.groups.*`), keyed by agent
//! name.
//!
//! Each session has its own document, `agent-groups/index.json` in the
//! session's data directory (the config directory for the default session,
//! `sessions/<name>/` for a named one). Clients
//! replace it whole and pass the revision they last read; a mismatch is a
//! conflict, so two devices never silently overwrite each other. Every write is
//! a read-modify-write under `.index.lock`, so a live-handoff daemon sharing
//! the directory sees the other's change, and lands through an owner-only temp
//! file and a rename. A missing, corrupt or unreadable index reads as the empty
//! document at revision 0, and the next write replaces it: a damaged file costs
//! the folders, never the daemon or later writes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::api::schema::{AgentGroupFolder, AgentGroups};

/// Most folders a document may hold.
pub const MAX_FOLDERS: usize = 64;
/// Most folder members, summed over every folder.
pub const MAX_MEMBERS: usize = 256;
/// Most starred agents.
pub const MAX_STARS: usize = 256;
/// Longest folder id, folder name or agent name, in characters.
pub const MAX_NAME_CHARS: usize = 64;

const INDEX_FILE: &str = "index.json";
/// Dedicated sidecar for server-maintained per-folder incarnation tokens,
/// untouched by base-binary `index.json` rewrites on rollback.
const INCARNATIONS_FILE: &str = "folder-incarnations.json";
const LOCK_FILE: &str = ".index.lock";

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Staged upgraded commit written to `folder-incarnations.json` BEFORE
/// `index.json` is atomically replaced, carrying the exact `post_index_sha256`
/// and post-commit `incarnations`. An unlocked reader observing either the
/// pre-write `index.json` (`last_index_sha256`) or the post-write `index.json`
/// (`pending.post_index_sha256`) sees the exact consistent incarnations — even
/// if the process crashes or final sidecar cleanup fails after `index.json` is
/// replaced.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct PendingIncarnationCommit {
    post_index_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    continuity_token: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    incarnations: BTreeMap<String, String>,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct FolderIncarnationsFile {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    incarnations: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_index_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_continuity_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<PendingIncarnationCommit>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct IndexFile {
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    folders: Vec<AgentGroupFolder>,
    #[serde(default)]
    stars: Vec<String>,
    /// The name each terminal's agent had when the owner cleared it, kept
    /// while that name is in a folder or starred and no other agent has taken
    /// it since, so naming the agent again moves its folder and star to the
    /// new name. Entries for terminals that no longer exist are dropped on the
    /// next write. Never sent to clients.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    cleared_names: BTreeMap<String, String>,
    /// Random continuity marker written by upgraded daemons whenever folder
    /// incarnations are tracked in [`INCARNATIONS_FILE`]. Base daemons ignore
    /// unknown fields on read and omit it on write, so a rollback reset from
    /// revision 0 recreating identical folders and stars at revision 1 never
    /// reproduces the same `index.json` bytes or continuity marker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    continuity_token: Option<String>,
    /// Legacy inline incarnation map read for migration from earlier builds.
    /// New writes persist incarnations in [`INCARNATIONS_FILE`] instead so
    /// base-binary rewrites of `index.json` during rollback never drop them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    folder_incarnations: BTreeMap<String, String>,
}

/// One live non-archived local agent belonging to a folder, carrying both its
/// current agent name and its runtime occupant identity.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderMemberOccupant {
    pub agent_name: String,
    pub occupant: crate::api::schema::OccupantIdentity,
}

/// Snapshot of `agent_groups` paired with server-maintained per-folder
/// incarnation tokens and optional live member occupants (Unix guest access
/// only; never exposed on the wire).
#[cfg(unix)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentGroupsSnapshot {
    pub groups: AgentGroups,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub folder_incarnations: BTreeMap<String, String>,
    /// Live non-archived local agent occupants currently belonging to each
    /// folder (`folder_id -> Vec<FolderMemberOccupant>`), populated by the app
    /// loop when serving snapshots. `None` only when loaded directly from disk
    /// without app-loop terminal state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_member_occupants: Option<BTreeMap<String, Vec<FolderMemberOccupant>>>,
}

#[cfg(unix)]
impl AgentGroupsSnapshot {
    pub fn incarnation(&self, folder_id: &str) -> Option<&str> {
        self.folder_incarnations
            .get(folder_id)
            .map(String::as_str)
            .filter(|inc| !inc.is_empty())
    }

    /// Find the live folder matching BOTH `folder_id` and
    /// `expected_incarnation`. Fails closed if `expected_incarnation` is
    /// missing, empty, or differs from the folder's current incarnation.
    pub fn folder_matching(
        &self,
        folder_id: &str,
        expected_incarnation: Option<&str>,
    ) -> Option<&AgentGroupFolder> {
        let expected = expected_incarnation.filter(|inc| !inc.is_empty())?;
        let current = self.incarnation(folder_id)?;
        if current != expected {
            return None;
        }
        self.groups
            .folders
            .iter()
            .find(|folder| folder.id == folder_id)
    }
}

fn new_folder_incarnation() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::getrandom(&mut bytes).is_ok() {
        return bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    }
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_nanos())
        .unwrap_or_default();
    format!(
        "fi-{nanos:x}-{:x}-{:x}",
        std::process::id(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )
}

impl IndexFile {
    fn document(&self) -> AgentGroups {
        AgentGroups {
            revision: self.revision,
            folders: self.folders.clone(),
            stars: self.stars.clone(),
        }
    }

    #[cfg(unix)]
    fn snapshot(&self) -> AgentGroupsSnapshot {
        AgentGroupsSnapshot {
            groups: self.document(),
            folder_incarnations: self.folder_incarnations.clone(),
            folder_member_occupants: None,
        }
    }

    /// Whether a folder or a star holds `name`.
    fn holds(&self, name: &str) -> bool {
        self.stars.iter().any(|star| star == name)
            || self
                .folders
                .iter()
                .any(|folder| folder.members.iter().any(|member| member == name))
    }

    /// Give `old`'s folder and star to `new`. Whatever `new` held before
    /// belonged to an agent that no longer has the name, so it goes.
    fn rename(&mut self, old: &str, new: &str) {
        for folder in &mut self.folders {
            folder.members.retain(|member| member != new);
            for member in &mut folder.members {
                if *member == old {
                    *member = new.to_string();
                }
            }
        }
        self.stars.retain(|star| star != new);
        for star in &mut self.stars {
            if *star == old {
                *star = new.to_string();
            }
        }
    }

    /// The agent in `terminal_id` now goes by `name`. A name another
    /// terminal remembered from a clear now means this agent, so that
    /// terminal's claim on it ends; this terminal's own remembered name is
    /// spent. Returns whether anything was forgotten.
    fn name_taken(&mut self, terminal_id: &str, name: &str) -> bool {
        let before = self.cleared_names.len();
        self.cleared_names
            .retain(|id, remembered| id != terminal_id && remembered != name);
        self.cleared_names.len() != before
    }

    /// Apply an owner rename of the agent in `terminal_id` from `previous` to
    /// `new` (`None` = no name). Returns whether the file changed.
    fn follow_rename(
        &mut self,
        terminal_id: &str,
        previous: Option<&str>,
        new: Option<&str>,
    ) -> bool {
        match (previous, new) {
            // A clear keeps the folder and star under the old name and
            // remembers it for the next name.
            (Some(old), None) => {
                let mut changed = self.name_taken(terminal_id, old);
                if self.holds(old) {
                    self.cleared_names
                        .insert(terminal_id.to_string(), old.to_string());
                    changed = true;
                }
                changed
            }
            (previous, Some(new)) => {
                let remembered = self.cleared_names.get(terminal_id).cloned();
                let mut changed = self.name_taken(terminal_id, new);
                let old = previous
                    .map(str::to_string)
                    .or(remembered)
                    .filter(|old| old != new && self.holds(old));
                if let Some(old) = old {
                    self.rename(&old, new);
                    self.revision += 1;
                    changed = true;
                }
                changed
            }
            (None, None) => false,
        }
    }
}

/// Outcome of resolving and ensuring a folder's incarnation token atomically.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderEnsureOutcome {
    Found {
        folder_id: String,
        snapshot: AgentGroupsSnapshot,
    },
    NotFound,
    Ambiguous,
}

/// Why `agent.groups.set` refused a document.
#[derive(Debug)]
pub enum GroupsError {
    /// The document breaks a limit or rule; the message says which.
    Invalid(String),
    /// The caller's revision is not the stored one; here is the stored
    /// document.
    Conflict(AgentGroups),
    Io(io::Error),
}

pub struct AgentGroupsStore {
    root: PathBuf,
}

impl AgentGroupsStore {
    /// The production location, `agent-groups` in the session's data
    /// directory: a named session's folders are its own, never the default
    /// session's.
    pub fn default_root() -> PathBuf {
        crate::session::data_dir().join("agent-groups")
    }

    /// Root of the guest-serving (default) session's `agent-groups` store,
    /// independent of the current process's named session.
    #[cfg(unix)]
    pub fn default_session_root() -> PathBuf {
        crate::session::data_dir_for(None).join("agent-groups")
    }

    /// A unique, not-yet-created root under the temp dir, for a daemon that
    /// does not persist its session (tests).
    pub fn ephemeral_root() -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "herdr-agent-groups-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ))
    }

    /// Nothing is read or created until the first call.
    pub fn open(root: PathBuf) -> Self {
        Self { root }
    }

    #[cfg(unix)]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The stored document; the empty one at revision 0 before the first set
    /// or when the file is damaged.
    pub fn get(&self) -> AgentGroups {
        read_index(&self.root).document()
    }

    /// Strict snapshot read: returns `Ok(default)` only when `index.json` does
    /// not exist, and `Err` when either `index.json` or the incarnations
    /// sidecar is unreadable or corrupt — so callers never mistake a
    /// damaged/unavailable store for "all folders deleted".
    #[cfg(unix)]
    pub fn try_get_snapshot(&self) -> io::Result<AgentGroupsSnapshot> {
        Ok(self.try_get_existing_snapshot()?.unwrap_or_default())
    }

    /// Strict snapshot read that distinguishes an absent `index.json`
    /// (`Ok(None)`) from an existing empty index (`Ok(Some(empty))`) and from
    /// unreadable/corrupt JSON (`Err`). Used by destructive folder mirror
    /// cleanup so a temporarily absent `index.json` during restoration never
    /// erases folder history.
    #[cfg(unix)]
    pub fn try_get_existing_snapshot(&self) -> io::Result<Option<AgentGroupsSnapshot>> {
        // Double-read seqlock over `index.json` paired with the staged sidecar
        // (`last_index_sha256` before write, `pending.post_index_sha256` before
        // finalization): if `index.json`'s digest is unchanged across reading
        // `folder-incarnations.json`, the pair is guaranteed consistent without
        // blocking; on concurrent write churn, fall back to `.index.lock`.
        for _ in 0..3 {
            let Some((mut index, sha_before)) = read_index_existing_strict(&self.root)? else {
                return Ok(None);
            };
            let sidecar = read_incarnations_sidecar_strict(&self.root)?;
            let Some((_, sha_after)) = read_index_existing_strict(&self.root)? else {
                return Ok(None);
            };
            if sha_before == sha_after {
                index.folder_incarnations =
                    merge_effective_incarnations(&index, Some(sha_before.as_str()), &sidecar);
                return Ok(Some(index.snapshot()));
            }
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.root.join(LOCK_FILE))?;
        lock.lock()?;
        let Some((mut index, index_sha256)) = read_index_existing_strict(&self.root)? else {
            return Ok(None);
        };
        let sidecar = read_incarnations_sidecar_strict(&self.root)?;
        index.folder_incarnations =
            merge_effective_incarnations(&index, Some(index_sha256.as_str()), &sidecar);
        Ok(Some(index.snapshot()))
    }

    /// Atomically resolve `query` (exact `folder.id` first; when
    /// `allow_display_name` is true, falling back to a unique exact
    /// `folder.name`) and ensure the matched folder has a persisted incarnation
    /// token, all under the `agent-groups` file lock.
    #[cfg(unix)]
    pub fn ensure_folder_incarnation_matching(
        &self,
        query: &str,
        allow_display_name: bool,
    ) -> io::Result<FolderEnsureOutcome> {
        let path = self.root.join(INDEX_FILE);
        if !path.exists() {
            return Ok(FolderEnsureOutcome::NotFound);
        }
        create_private_dir(&self.root)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.root.join(LOCK_FILE))?;
        lock.lock()?;
        let Some((mut index, index_sha256)) = read_index_existing_strict(&self.root)? else {
            return Ok(FolderEnsureOutcome::NotFound);
        };
        let sidecar = read_incarnations_sidecar_strict(&self.root)?;
        let resolved_id =
            if let Some(exact) = index.folders.iter().find(|folder| folder.id == query) {
                exact.id.clone()
            } else if allow_display_name {
                let named: Vec<&str> = index
                    .folders
                    .iter()
                    .filter(|folder| folder.name == query)
                    .map(|folder| folder.id.as_str())
                    .collect();
                match named.as_slice() {
                    [only] => (*only).to_string(),
                    [_, _, ..] => return Ok(FolderEnsureOutcome::Ambiguous),
                    [] => return Ok(FolderEnsureOutcome::NotFound),
                }
            } else {
                return Ok(FolderEnsureOutcome::NotFound);
            };
        let effective_before =
            merge_effective_incarnations(&index, Some(index_sha256.as_str()), &sidecar);
        let mut effective = effective_before.clone();
        let needs_mint = effective.get(&resolved_id).is_none_or(|inc| inc.is_empty());
        if needs_mint {
            effective.insert(resolved_id.clone(), new_folder_incarnation());
        }
        let existing_token = index
            .continuity_token
            .as_deref()
            .filter(|tok| !tok.is_empty())
            .map(str::to_string);
        if existing_token.is_none() {
            // Stamp a random continuity token into `index.json` without bumping
            // `revision`, staging `pending` first so unlocked readers see
            // uninterrupted continuity across the atomic rename.
            let new_token = new_folder_incarnation();
            index.continuity_token = Some(new_token.clone());
            index.folder_incarnations.clear();
            let index_json = serde_json::to_string_pretty(&index)?;
            let new_index_sha256 = sha256_hex(index_json.as_bytes());
            let staged_sidecar = FolderIncarnationsFile {
                incarnations: effective_before,
                last_index_sha256: Some(index_sha256),
                last_continuity_token: None,
                pending: Some(PendingIncarnationCommit {
                    post_index_sha256: new_index_sha256.clone(),
                    continuity_token: Some(new_token.clone()),
                    incarnations: effective.clone(),
                }),
            };
            save_incarnations_sidecar(&self.root, &staged_sidecar)?;
            super::devices::save_owner_only_bytes(&path, index_json.as_bytes())?;
            let final_sidecar = FolderIncarnationsFile {
                incarnations: effective.clone(),
                last_index_sha256: Some(new_index_sha256),
                last_continuity_token: Some(new_token),
                pending: None,
            };
            if let Err(err) = save_incarnations_sidecar(&self.root, &final_sidecar) {
                tracing::warn!(err = %err, "failed to finalize folder incarnations sidecar after continuity stamp");
            }
        } else {
            let next_sidecar = FolderIncarnationsFile {
                incarnations: effective.clone(),
                last_index_sha256: Some(index_sha256),
                last_continuity_token: existing_token,
                pending: None,
            };
            if needs_mint || sidecar != next_sidecar {
                save_incarnations_sidecar(&self.root, &next_sidecar)?;
            }
        }
        index.folder_incarnations = effective;
        Ok(FolderEnsureOutcome::Found {
            folder_id: resolved_id,
            snapshot: index.snapshot(),
        })
    }

    /// Replace the document when `revision` is the stored one, and return it
    /// at the next revision. `exists` says whether a terminal id is still
    /// held by this server (live or archived).
    pub fn set(
        &self,
        revision: u64,
        folders: Vec<AgentGroupFolder>,
        stars: Vec<String>,
        exists: impl Fn(&str) -> bool,
    ) -> Result<AgentGroups, GroupsError> {
        validate(&folders, &stars).map_err(GroupsError::Invalid)?;
        create_private_dir(&self.root).map_err(GroupsError::Io)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.root.join(LOCK_FILE))
            .map_err(GroupsError::Io)?;
        lock.lock().map_err(GroupsError::Io)?;
        let (mut index, old_index_sha256) = read_index_with_sha256(&self.root);
        if index.revision != revision {
            return Err(GroupsError::Conflict(index.document()));
        }
        // Fail closed when `folder-incarnations.json` exists but is unreadable
        // so an unrelated groups edit never treats a damaged sidecar as empty
        // and replaces live incarnation tokens.
        let sidecar = read_incarnations_sidecar_strict(&self.root).map_err(GroupsError::Io)?;
        let effective_before =
            merge_effective_incarnations(&index, old_index_sha256.as_deref(), &sidecar);
        let mut next_incarnations = BTreeMap::new();
        for folder in &folders {
            let inc = effective_before
                .get(&folder.id)
                .cloned()
                .unwrap_or_else(new_folder_incarnation);
            next_incarnations.insert(folder.id.clone(), inc);
        }
        let old_continuity_token = index
            .continuity_token
            .as_deref()
            .filter(|tok| !tok.is_empty())
            .map(str::to_string);
        index.revision += 1;
        index.folders = folders;
        index.stars = stars;
        index.continuity_token = (!next_incarnations.is_empty()).then(new_folder_incarnation);
        index.folder_incarnations.clear();
        // A remembered clear whose name the owner has since unfiled must
        // not move a later folder or star of that name.
        let unfiled: Vec<String> = index
            .cleared_names
            .iter()
            .filter(|(_, name)| !index.holds(name))
            .map(|(terminal_id, _)| terminal_id.clone())
            .collect();
        for terminal_id in unfiled {
            index.cleared_names.remove(&terminal_id);
        }
        index
            .cleared_names
            .retain(|terminal_id, _| exists(terminal_id));
        let index_json = serde_json::to_string_pretty(&index)
            .map_err(|err| GroupsError::Io(io::Error::other(err)))?;
        let new_index_sha256 = sha256_hex(index_json.as_bytes());
        let staged_sidecar = FolderIncarnationsFile {
            incarnations: effective_before,
            last_index_sha256: old_index_sha256,
            last_continuity_token: old_continuity_token,
            pending: Some(PendingIncarnationCommit {
                post_index_sha256: new_index_sha256.clone(),
                continuity_token: index.continuity_token.clone(),
                incarnations: next_incarnations.clone(),
            }),
        };
        if !staged_sidecar.incarnations.is_empty()
            || !next_incarnations.is_empty()
            || self.root.join(INCARNATIONS_FILE).exists()
        {
            save_incarnations_sidecar(&self.root, &staged_sidecar).map_err(GroupsError::Io)?;
        }
        let index_path = self.root.join(INDEX_FILE);
        super::devices::save_owner_only_bytes(&index_path, index_json.as_bytes())
            .map_err(GroupsError::Io)?;
        let final_sidecar = FolderIncarnationsFile {
            incarnations: next_incarnations.clone(),
            last_index_sha256: Some(new_index_sha256),
            last_continuity_token: index.continuity_token.clone(),
            pending: None,
        };
        if !next_incarnations.is_empty() || self.root.join(INCARNATIONS_FILE).exists() {
            if let Err(err) = save_incarnations_sidecar(&self.root, &final_sidecar) {
                tracing::warn!(err = %err, "failed to update folder incarnations sidecar after commit");
            }
        }
        Ok(index.document())
    }

    /// The owner renamed the agent in `terminal_id` from `previous` to `new`
    /// (`None` = no name, as after `agent rename --clear`). Its folder and
    /// star move to the new name, also when it is named again after a clear.
    /// A clear alone leaves them under the old name. Returns whether the
    /// document changed.
    pub fn follow_rename(
        &self,
        terminal_id: &str,
        previous: Option<&str>,
        new: Option<&str>,
        exists: impl Fn(&str) -> bool,
    ) -> io::Result<bool> {
        // No index: nothing is filed or starred, so nothing follows.
        if previous == new || !self.root.join(INDEX_FILE).exists() {
            return Ok(false);
        }
        let mut revised = false;
        self.mutate(exists, |index| {
            let revision = index.revision;
            let changed = index.follow_rename(terminal_id, previous, new);
            revised = index.revision != revision;
            changed
        })?;
        Ok(revised)
    }

    /// The agent in `terminal_id` took `name` other than by a rename (it was
    /// started or unarchived with it). A clear another terminal remembered
    /// for `name` no longer moves this agent's folder and star.
    pub fn name_taken(
        &self,
        terminal_id: &str,
        name: &str,
        exists: impl Fn(&str) -> bool,
    ) -> io::Result<()> {
        if !self.root.join(INDEX_FILE).exists() {
            return Ok(());
        }
        self.mutate(exists, |index| index.name_taken(terminal_id, name))
    }

    /// The owner cleared an agent that no longer runs in `terminal_id`, and
    /// with it the pane's claim. Its folder and star stay under the old name
    /// for whichever agent takes that name next; the pane remembers no name.
    pub fn forget_terminal(
        &self,
        terminal_id: &str,
        exists: impl Fn(&str) -> bool,
    ) -> io::Result<()> {
        if !self.root.join(INDEX_FILE).exists() {
            return Ok(());
        }
        self.mutate(exists, |index| {
            index.cleared_names.remove(terminal_id).is_some()
        })
    }

    /// Read-modify-write the index under `.index.lock`, so a daemon sharing
    /// the directory never loses the other's write. `change` returns whether
    /// to write. Remembered clears of terminals `exists` no longer knows are
    /// dropped, so they never pile up.
    fn mutate(
        &self,
        exists: impl Fn(&str) -> bool,
        change: impl FnOnce(&mut IndexFile) -> bool,
    ) -> io::Result<()> {
        create_private_dir(&self.root)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.root.join(LOCK_FILE))?;
        lock.lock()?;
        let (mut index, old_index_sha256) = read_index_with_sha256(&self.root);
        let sidecar = read_incarnations_sidecar_strict(&self.root)?;
        let effective = merge_effective_incarnations(&index, old_index_sha256.as_deref(), &sidecar);
        let changed = change(&mut index);
        let remembered = index.cleared_names.len();
        index
            .cleared_names
            .retain(|terminal_id, _| exists(terminal_id));
        if changed || index.cleared_names.len() != remembered {
            let old_continuity_token = index
                .continuity_token
                .as_deref()
                .filter(|tok| !tok.is_empty())
                .map(str::to_string);
            index.continuity_token = (!effective.is_empty()).then(new_folder_incarnation);
            index.folder_incarnations.clear();
            let index_json = serde_json::to_string_pretty(&index)?;
            let new_index_sha256 = sha256_hex(index_json.as_bytes());
            let sidecar_needed =
                !effective.is_empty() || self.root.join(INCARNATIONS_FILE).exists();
            if sidecar_needed {
                let staged_sidecar = FolderIncarnationsFile {
                    incarnations: effective.clone(),
                    last_index_sha256: old_index_sha256,
                    last_continuity_token: old_continuity_token,
                    pending: Some(PendingIncarnationCommit {
                        post_index_sha256: new_index_sha256.clone(),
                        continuity_token: index.continuity_token.clone(),
                        incarnations: effective.clone(),
                    }),
                };
                save_incarnations_sidecar(&self.root, &staged_sidecar)?;
            }
            let index_path = self.root.join(INDEX_FILE);
            super::devices::save_owner_only_bytes(&index_path, index_json.as_bytes())?;
            if sidecar_needed {
                let updated_sidecar = FolderIncarnationsFile {
                    incarnations: effective,
                    last_index_sha256: Some(new_index_sha256),
                    last_continuity_token: index.continuity_token.clone(),
                    pending: None,
                };
                if let Err(err) = save_incarnations_sidecar(&self.root, &updated_sidecar) {
                    tracing::warn!(err = %err, "failed to sync folder incarnations sidecar after index mutation");
                }
            }
        }
        Ok(())
    }
}

/// Strict read of an existing `index.json`: `Ok(None)` when absent (`NotFound`),
/// `Ok(Some((index, sha256)))` when valid, and `Err` when corrupt or unreadable.
#[cfg(unix)]
fn read_index_existing_strict(root: &Path) -> io::Result<Option<(IndexFile, String)>> {
    let path = root.join(INDEX_FILE);
    match fs::read(&path) {
        Ok(bytes) => {
            let sha256 = sha256_hex(&bytes);
            let index = serde_json::from_slice(&bytes)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            Ok(Some((index, sha256)))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn read_incarnations_sidecar_strict(root: &Path) -> io::Result<FolderIncarnationsFile> {
    let path = root.join(INCARNATIONS_FILE);
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(FolderIncarnationsFile::default()),
        Err(err) => Err(err),
    }
}

fn save_incarnations_sidecar(root: &Path, sidecar: &FolderIncarnationsFile) -> io::Result<()> {
    let path = root.join(INCARNATIONS_FILE);
    if sidecar.incarnations.is_empty() && sidecar.pending.is_none() {
        return match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        };
    }
    super::devices::save_owner_only_json(&path, sidecar)
}

/// Resolve effective folder incarnations for `index` from `sidecar` (or legacy
/// inline `index.folder_incarnations` when no sidecar history exists),
/// restricted strictly to folder IDs currently present in `index.folders`.
///
/// Continuity requires an exact SHA-256 match between `index.json` and either:
/// - `sidecar.pending.post_index_sha256` (an upgraded write whose `index.json`
///   landed before final sidecar cleanup finished, including after a crash), OR
/// - `sidecar.last_index_sha256` (the last finalized upgraded write).
///
/// Equal final folder contents after an untracked external rewrite (e.g. a
/// rolled-back legacy binary deleting and recreating an identical folder) do
/// NOT establish uninterrupted identity and MUST fail closed.
fn merge_effective_incarnations(
    index: &IndexFile,
    index_sha256: Option<&str>,
    sidecar: &FolderIncarnationsFile,
) -> BTreeMap<String, String> {
    let index_token = index
        .continuity_token
        .as_deref()
        .filter(|tok| !tok.is_empty());
    let source_map: Option<&BTreeMap<String, String>> = if let Some(pending) =
        sidecar.pending.as_ref().filter(|pending| {
            index_sha256.is_some_and(|sha| sha == pending.post_index_sha256.as_str())
                && pending
                    .continuity_token
                    .as_deref()
                    .is_none_or(|tok| index_token == Some(tok))
        }) {
        Some(&pending.incarnations)
    } else if sidecar.last_index_sha256.is_some()
        && sidecar.last_index_sha256.as_deref() == index_sha256
        && sidecar
            .last_continuity_token
            .as_deref()
            .is_none_or(|tok| index_token == Some(tok))
    {
        Some(&sidecar.incarnations)
    } else if sidecar.last_index_sha256.is_none()
        && sidecar.pending.is_none()
        && sidecar.incarnations.is_empty()
    {
        Some(&index.folder_incarnations)
    } else {
        None
    };

    let mut merged = BTreeMap::new();
    let Some(source) = source_map else {
        return merged;
    };
    for folder in &index.folders {
        if let Some(inc) = source
            .get(&folder.id)
            .map(String::as_str)
            .filter(|inc| !inc.is_empty())
        {
            merged.insert(folder.id.clone(), inc.to_string());
        }
    }
    merged
}

/// The stored index paired with its raw file SHA-256; empty when missing,
/// corrupt or unreadable.
fn read_index_with_sha256(root: &Path) -> (IndexFile, Option<String>) {
    let path = root.join(INDEX_FILE);
    match fs::read(&path) {
        Ok(bytes) => {
            let sha256 = sha256_hex(&bytes);
            match serde_json::from_slice(&bytes) {
                Ok(index) => (index, Some(sha256)),
                Err(err) => {
                    tracing::warn!(path = %path.display(), err = %err, "agent groups index unreadable; reading it as empty");
                    (IndexFile::default(), None)
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => (IndexFile::default(), None),
        Err(err) => {
            tracing::warn!(path = %path.display(), err = %err, "agent groups index unreadable; reading it as empty");
            (IndexFile::default(), None)
        }
    }
}

/// The stored index; empty when missing, corrupt or unreadable.
fn read_index(root: &Path) -> IndexFile {
    read_index_with_sha256(root).0
}

/// Check the limits and rules of a document a client sent.
pub fn validate(folders: &[AgentGroupFolder], stars: &[String]) -> Result<(), String> {
    if folders.len() > MAX_FOLDERS {
        return Err(format!("at most {MAX_FOLDERS} folders"));
    }
    let members: usize = folders.iter().map(|folder| folder.members.len()).sum();
    if members > MAX_MEMBERS {
        return Err(format!("at most {MAX_MEMBERS} folder members in total"));
    }
    if stars.len() > MAX_STARS {
        return Err(format!("at most {MAX_STARS} stars"));
    }
    let mut ids = BTreeSet::new();
    let mut filed = BTreeSet::new();
    for folder in folders {
        check_name("folder id", &folder.id)?;
        check_name("folder name", &folder.name)?;
        if !ids.insert(folder.id.as_str()) {
            return Err(format!("duplicate folder id {:?}", folder.id));
        }
        for member in &folder.members {
            check_name("agent name", member)?;
            if !filed.insert(member.as_str()) {
                return Err(format!("agent {member:?} is in more than one folder"));
            }
        }
    }
    let mut starred = BTreeSet::new();
    for star in stars {
        check_name("agent name", star)?;
        if !starred.insert(star.as_str()) {
            return Err(format!("agent {star:?} is starred twice"));
        }
    }
    Ok(())
}

fn check_name(what: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{what} must not be empty"));
    }
    if value.chars().count() > MAX_NAME_CHARS {
        return Err(format!(
            "{what} {value:?} is longer than {MAX_NAME_CHARS} characters"
        ));
    }
    Ok(())
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A store under a fresh temp root, deleted when dropped.
    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let root = AgentGroupsStore::ephemeral_root();
            let _ = fs::remove_dir_all(&root);
            Self { root }
        }

        /// A fresh store over the same directory, as after a daemon restart.
        fn store(&self) -> AgentGroupsStore {
            AgentGroupsStore::open(self.root.clone())
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn folder(id: &str, name: &str, order: i64, members: &[&str]) -> AgentGroupFolder {
        AgentGroupFolder {
            id: id.into(),
            name: name.into(),
            order,
            members: members.iter().map(|member| member.to_string()).collect(),
        }
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    /// Every terminal still exists.
    fn all(_: &str) -> bool {
        true
    }

    /// The remembered clears in the file, terminal id to name.
    fn remembered(fixture: &Fixture) -> BTreeMap<String, String> {
        read_index(&fixture.root).cleared_names
    }

    #[test]
    fn a_set_document_reads_back_and_survives_a_reload() {
        let fixture = Fixture::new();
        let store = fixture.store();
        assert_eq!(store.get(), AgentGroups::default());
        assert!(!fixture.root.exists(), "a read creates nothing");

        let folders = vec![
            folder("f1", "Reviews", 1, &["enyo-review", "enyo-efm"]),
            folder("f2", "Builds", 0, &[]),
        ];
        let set = store
            .set(0, folders.clone(), names(&["llm-opt"]), |_| true)
            .expect("set");
        assert_eq!(set.revision, 1);
        assert_eq!(set.folders, folders);
        assert_eq!(set.stars, names(&["llm-opt"]));
        assert_eq!(store.get(), set);

        let reloaded = fixture.store().get();
        assert_eq!(reloaded, set);
        let next = fixture
            .store()
            .set(1, Vec::new(), Vec::new(), |_| true)
            .expect("second set");
        assert_eq!(next.revision, 2);
        assert_eq!(fixture.store().get(), next);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(fixture.root.join(INDEX_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            assert!(!fixture.root.join("index.json.tmp").exists());
        }
    }

    #[test]
    fn a_stale_revision_is_a_conflict_carrying_the_stored_document() {
        let fixture = Fixture::new();
        let phone = fixture.store();
        let mac = fixture.store();
        let stored = phone
            .set(
                0,
                vec![folder("f1", "Reviews", 0, &["a"])],
                Vec::new(),
                |_| true,
            )
            .expect("first writer");

        match mac.set(0, Vec::new(), names(&["b"]), |_| true) {
            Err(GroupsError::Conflict(current)) => assert_eq!(current, stored),
            other => panic!("expected a conflict, got {other:?}"),
        }
        match mac.set(7, Vec::new(), Vec::new(), |_| true) {
            Err(GroupsError::Conflict(current)) => assert_eq!(current, stored),
            other => panic!("expected a conflict, got {other:?}"),
        }
        assert_eq!(fixture.store().get(), stored, "a conflict writes nothing");

        let merged = mac
            .set(
                stored.revision,
                stored.folders.clone(),
                names(&["b"]),
                |_| true,
            )
            .expect("retry at the current revision");
        assert_eq!(merged.revision, 2);
        assert_eq!(merged.stars, names(&["b"]));
    }

    #[test]
    fn invalid_documents_are_refused_and_change_nothing() {
        let fixture = Fixture::new();
        let store = fixture.store();
        let long = "x".repeat(MAX_NAME_CHARS + 1);
        let at_limit = "é".repeat(MAX_NAME_CHARS);
        let too_many_folders: Vec<_> = (0..=MAX_FOLDERS)
            .map(|index| folder(&format!("f{index}"), "F", 0, &[]))
            .collect();
        // Two folders that each fit, but not together.
        let too_many_members: Vec<_> = ["a", "b"]
            .into_iter()
            .map(|prefix| AgentGroupFolder {
                id: prefix.into(),
                name: prefix.into(),
                order: 0,
                members: (0..=MAX_MEMBERS / 2)
                    .map(|index| format!("{prefix}{index}"))
                    .collect(),
            })
            .collect();
        let too_many_stars: Vec<String> =
            (0..=MAX_STARS).map(|index| format!("s{index}")).collect();
        let cases: Vec<(Vec<AgentGroupFolder>, Vec<String>, &str)> = vec![
            (too_many_folders, Vec::new(), "folders"),
            (too_many_members, Vec::new(), "members"),
            (Vec::new(), too_many_stars, "stars"),
            (vec![folder("f1", &long, 0, &[])], Vec::new(), "longer"),
            (vec![folder(&long, "A", 0, &[])], Vec::new(), "longer"),
            (
                vec![folder("f1", "A", 0, &[long.as_str()])],
                Vec::new(),
                "longer",
            ),
            (Vec::new(), vec![long.clone()], "longer"),
            (vec![folder("f1", " ", 0, &[])], Vec::new(), "empty"),
            (vec![folder("", "A", 0, &[])], Vec::new(), "empty"),
            (Vec::new(), names(&[""]), "empty"),
            (
                vec![folder("f1", "A", 0, &[]), folder("f1", "B", 1, &[])],
                Vec::new(),
                "duplicate folder id",
            ),
            (
                vec![folder("f1", "A", 0, &["a"]), folder("f2", "B", 1, &["a"])],
                Vec::new(),
                "more than one folder",
            ),
            (
                vec![folder("f1", "A", 0, &["a", "a"])],
                Vec::new(),
                "more than one folder",
            ),
            (Vec::new(), names(&["a", "a"]), "starred twice"),
        ];
        for (folders, stars, expected) in cases {
            match store.set(0, folders, stars, |_| true) {
                Err(GroupsError::Invalid(message)) => {
                    assert!(message.contains(expected), "{message:?} lacks {expected:?}")
                }
                other => panic!("expected invalid ({expected}), got {other:?}"),
            }
        }
        assert!(!fixture.root.join(INDEX_FILE).exists());

        // The limits themselves are allowed.
        let full: Vec<_> = (0..MAX_FOLDERS)
            .map(|index| {
                let members: Vec<String> = (0..MAX_MEMBERS / MAX_FOLDERS)
                    .map(|member| format!("a{index}-{member}"))
                    .collect();
                AgentGroupFolder {
                    id: format!("f{index}"),
                    name: at_limit.clone(),
                    order: index as i64,
                    members,
                }
            })
            .collect();
        let stars: Vec<String> = (0..MAX_STARS).map(|index| format!("s{index}")).collect();
        let stored = store
            .set(0, full, stars, |_| true)
            .expect("a document at every limit");
        assert_eq!(stored.folders.len(), MAX_FOLDERS);
    }

    #[test]
    fn a_rename_moves_the_folder_and_star_to_the_new_name() {
        let fixture = Fixture::new();
        let store = fixture.store();
        store
            .set(
                0,
                vec![
                    folder("f1", "Reviews", 0, &["enyo-review", "gone"]),
                    folder("f2", "Other", 1, &["keep"]),
                ],
                names(&["enyo-review", "keep"]),
                |_| true,
            )
            .unwrap();

        assert!(store
            .follow_rename("t1", Some("enyo-review"), Some("enyo-rev"), all)
            .unwrap());
        let after = fixture.store().get();
        assert_eq!(
            after.revision, 2,
            "clients holding the old revision re-read"
        );
        assert_eq!(after.folders[0].members, names(&["enyo-rev", "gone"]));
        assert_eq!(after.folders[1].members, names(&["keep"]));
        assert_eq!(after.stars, names(&["enyo-rev", "keep"]));

        // A name nothing files changes nothing, not even the revision.
        assert!(!store
            .follow_rename("t2", Some("loose"), Some("looser"), all)
            .unwrap());
        assert_eq!(store.get().revision, 2);

        // Renaming onto a stale entry of a forgotten agent: the renamed
        // agent's own folder wins and the name stays in one folder.
        assert!(store
            .follow_rename("t1", Some("enyo-rev"), Some("keep"), all)
            .unwrap());
        let after = store.get();
        assert_eq!(after.folders[0].members, names(&["keep", "gone"]));
        assert!(after.folders[1].members.is_empty());
        assert_eq!(after.stars, names(&["keep"]));
    }

    #[test]
    fn a_clear_keeps_the_folder_and_naming_again_moves_it() {
        let fixture = Fixture::new();
        let store = fixture.store();
        store
            .set(
                0,
                vec![folder("f1", "Reviews", 0, &["enyo-review"])],
                names(&["enyo-review"]),
                |_| true,
            )
            .unwrap();

        assert!(!store
            .follow_rename("t1", Some("enyo-review"), None, all)
            .unwrap());
        let cleared = fixture.store().get();
        assert_eq!(cleared.revision, 1, "a clear leaves the document alone");
        assert_eq!(cleared.folders[0].members, names(&["enyo-review"]));
        assert_eq!(cleared.stars, names(&["enyo-review"]));

        // Another terminal's agent named for the first time moves nothing.
        assert!(!fixture
            .store()
            .follow_rename("t2", None, Some("fresh"), all)
            .unwrap());
        // Named again after a restart: the remembered name follows.
        assert!(fixture
            .store()
            .follow_rename("t1", None, Some("enyo-again"), all)
            .unwrap());
        let named = store.get();
        assert_eq!(named.revision, 2);
        assert_eq!(named.folders[0].members, names(&["enyo-again"]));
        assert_eq!(named.stars, names(&["enyo-again"]));

        // Followed once: a later clear-free naming of t1 has nothing pending.
        assert!(!store.follow_rename("t1", None, Some("other"), all).unwrap());
        assert_eq!(store.get(), named);
    }

    #[test]
    fn a_clear_whose_name_the_owner_unfiled_is_forgotten() {
        let fixture = Fixture::new();
        let store = fixture.store();
        store
            .set(0, vec![folder("f1", "A", 0, &["old"])], Vec::new(), |_| {
                true
            })
            .unwrap();
        store
            .follow_rename("t1", Some("old"), None, |_| true)
            .unwrap();
        // The owner takes "old" out of its folder, then files a new "old".
        store
            .set(1, vec![folder("f1", "A", 0, &[])], Vec::new(), |_| true)
            .unwrap();
        store
            .set(2, vec![folder("f1", "A", 0, &["old"])], Vec::new(), |_| {
                true
            })
            .unwrap();
        assert!(!store.follow_rename("t1", None, Some("new"), all).unwrap());
        assert_eq!(store.get().folders[0].members, names(&["old"]));
    }

    #[test]
    fn a_corrupt_index_reads_as_empty_and_the_next_set_rewrites_it() {
        let fixture = Fixture::new();
        let store = fixture.store();
        store
            .set(0, vec![folder("f1", "A", 0, &["a"])], names(&["a"]), |_| {
                true
            })
            .unwrap();
        for damage in [
            &b"{\"revision\": 3, \"folders\": [{\"id\""[..],
            b"\xff\xfe",
            b"{\"revision\": 5, \"folders\": 7}",
        ] {
            fs::write(fixture.root.join(INDEX_FILE), damage).unwrap();
            let reloaded = fixture.store();
            assert_eq!(reloaded.get(), AgentGroups::default());
            // Renames on the damaged file are harmless.
            assert!(!reloaded
                .follow_rename("t1", Some("a"), Some("b"), all)
                .unwrap());

            let rewritten = reloaded
                .set(0, vec![folder("f2", "B", 0, &["b"])], Vec::new(), |_| true)
                .expect("a set replaces the damaged file");
            assert_eq!(rewritten.revision, 1);
            assert_eq!(fixture.store().get(), rewritten);
        }
    }

    /// t1 is cleared while "old" is filed, then t2 takes "old" (renamed to it,
    /// or started or unarchived with it). The folder and star now mean t2:
    /// naming t1 again must not carry them off.
    #[test]
    fn a_name_another_terminal_took_after_a_clear_stays_with_that_terminal() {
        type Take = fn(&AgentGroupsStore, &str, &str);
        let by_rename: Take = |store, terminal_id, name| {
            store
                .follow_rename(terminal_id, Some("x"), Some(name), all)
                .unwrap();
        };
        let by_start: Take = |store, terminal_id, name| {
            store.name_taken(terminal_id, name, all).unwrap();
        };
        for take in [by_rename, by_start] {
            let fixture = Fixture::new();
            let store = fixture.store();
            store
                .set(
                    0,
                    vec![folder("f1", "Reviews", 0, &["old"])],
                    names(&["old"]),
                    all,
                )
                .unwrap();
            store.follow_rename("t1", Some("old"), None, all).unwrap();
            take(&store, "t2", "old");
            assert!(remembered(&fixture).is_empty());

            assert!(!store.follow_rename("t1", None, Some("new"), all).unwrap());
            let groups = store.get();
            assert_eq!(groups.revision, 1);
            assert_eq!(groups.folders[0].members, names(&["old"]));
            assert_eq!(groups.stars, names(&["old"]));
        }
    }

    #[test]
    fn remembered_clears_of_terminals_that_are_gone_are_dropped() {
        let fixture = Fixture::new();
        let store = fixture.store();
        store
            .set(0, vec![folder("f1", "A", 0, &["a", "b"])], Vec::new(), all)
            .unwrap();
        store.follow_rename("t1", Some("a"), None, all).unwrap();
        store.follow_rename("t2", Some("b"), None, all).unwrap();
        assert_eq!(remembered(&fixture).len(), 2);

        // t1's pane was closed: the next write forgets it, even one that
        // changes nothing else.
        let live = |terminal_id: &str| terminal_id == "t2";
        store.name_taken("t3", "unfiled", live).unwrap();
        assert_eq!(
            remembered(&fixture),
            BTreeMap::from([("t2".to_string(), "b".to_string())])
        );
        store
            .set(
                1,
                vec![folder("f1", "A", 0, &["a", "b"])],
                Vec::new(),
                |_| false,
            )
            .unwrap();
        assert!(remembered(&fixture).is_empty());
        assert!(!store.follow_rename("t2", None, Some("c"), all).unwrap());
        assert_eq!(store.get().folders[0].members, names(&["a", "b"]));
    }

    /// [3] P1: Any untracked external rewrite of `index.json` by a rolled-back
    /// legacy binary cannot establish uninterrupted folder continuity and MUST
    /// fail closed — even when the restored folder definition has the identical
    /// ID, name, and members.
    #[cfg(unix)]
    #[test]
    fn untracked_legacy_index_rewrite_fails_closed_even_for_identical_restored_folder() {
        let fixture = Fixture::new();
        let store = fixture.store();
        store
            .set(0, vec![folder("f1", "Reviews", 0, &["a"])], Vec::new(), all)
            .unwrap();
        let FolderEnsureOutcome::Found { snapshot, .. } = store
            .ensure_folder_incarnation_matching("f1", false)
            .unwrap()
        else {
            panic!("expected folder f1");
        };
        let inc1 = snapshot.incarnation("f1").unwrap().to_string();
        assert!(fixture.root.join(INCARNATIONS_FILE).exists());

        // 1. Simulate rollback: legacy binary deletes `f1` and restores the
        //    EXACT identical folder definition (`f1`, `Reviews`, `["a"]`) at a
        //    higher revision without updating `folder-incarnations.json`.
        let legacy_identical_restore = serde_json::json!({
            "revision": 3,
            "folders": [{ "id": "f1", "name": "Reviews", "order": 0, "members": ["a"] }],
            "stars": [],
        });
        fs::write(
            fixture.root.join(INDEX_FILE),
            serde_json::to_vec_pretty(&legacy_identical_restore).unwrap(),
        )
        .unwrap();

        let after_rollback = store.try_get_snapshot().unwrap();
        assert!(
            after_rollback.folder_matching("f1", Some(&inc1)).is_none(),
            "identical folder restored during rollback must fail closed and never revive old share"
        );

        // Ensuring incarnation or saving via upgraded `set` MUST mint a fresh token != inc1.
        let FolderEnsureOutcome::Found {
            snapshot: ensured, ..
        } = store
            .ensure_folder_incarnation_matching("f1", false)
            .unwrap()
        else {
            panic!("expected folder f1");
        };
        let inc2 = ensured.incarnation("f1").unwrap().to_string();
        assert_ne!(
            inc2, inc1,
            "fresh incarnation after rollback must differ from pre-rollback token"
        );

        // 2. Upgraded binary deletes `f1` -> sidecar removes `f1`, so even a
        //    subsequent base-binary rewrite creating `f1` never restores `inc2`.
        store.set(3, Vec::new(), Vec::new(), all).unwrap();
        let legacy_recreated = serde_json::json!({
            "revision": 5,
            "folders": [{ "id": "f1", "name": "Reviews", "order": 0, "members": ["a"] }],
            "stars": [],
        });
        fs::write(
            fixture.root.join(INDEX_FILE),
            serde_json::to_vec_pretty(&legacy_recreated).unwrap(),
        )
        .unwrap();
        assert!(
            store
                .try_get_snapshot()
                .unwrap()
                .folder_matching("f1", Some(&inc2))
                .is_none(),
            "upgraded delete followed by legacy recreate must never reuse old incarnation"
        );
    }

    /// [8] P2: A staged upgraded write whose `index.json` landed before final
    /// sidecar cleanup finished (crash or concurrent unlocked read) MUST still
    /// recognize the folder's live incarnation and never be mistaken for
    /// folder deletion.
    #[cfg(unix)]
    #[test]
    fn partial_upgraded_write_preserves_live_incarnation_across_crash_or_unlocked_read() {
        let fixture = Fixture::new();
        let store = fixture.store();
        store
            .set(
                0,
                vec![folder("f1", "Reviews", 0, &["alpha"])],
                Vec::new(),
                all,
            )
            .unwrap();
        let snap1 = store.try_get_snapshot().unwrap();
        let inc1 = snap1.incarnation("f1").unwrap().to_string();
        let pre_bytes = fs::read(fixture.root.join(INDEX_FILE)).unwrap();
        let pre_sha = sha256_hex(&pre_bytes);

        // Simulate an in-place membership/name update that wrote the staged
        // sidecar and replaced `index.json`, then crashed before finalizing
        // `folder-incarnations.json`.
        let post_index = IndexFile {
            revision: 2,
            folders: vec![folder("f1", "Reviews Renamed", 0, &["alpha", "beta"])],
            stars: Vec::new(),
            cleared_names: BTreeMap::new(),
            continuity_token: Some("tok-post".into()),
            folder_incarnations: BTreeMap::new(),
        };
        let post_json = serde_json::to_string_pretty(&post_index).unwrap();
        let post_sha = sha256_hex(post_json.as_bytes());
        let staged = FolderIncarnationsFile {
            incarnations: BTreeMap::from([("f1".to_string(), inc1.clone())]),
            last_index_sha256: Some(pre_sha),
            last_continuity_token: None,
            pending: Some(PendingIncarnationCommit {
                post_index_sha256: post_sha,
                continuity_token: Some("tok-post".into()),
                incarnations: BTreeMap::from([("f1".to_string(), inc1.clone())]),
            }),
        };
        save_incarnations_sidecar(&fixture.root, &staged).unwrap();

        // (a) Before `index.json` is replaced: unlocked reader sees pre-write
        //     `index.json` with live `inc1`.
        let snap_pre = store.try_get_existing_snapshot().unwrap().unwrap();
        assert_eq!(snap_pre.incarnation("f1"), Some(inc1.as_str()));

        // (b) After `index.json` is replaced (simulating crash before final
        //     sidecar write): unlocked reader STILL sees live `inc1`!
        fs::write(fixture.root.join(INDEX_FILE), post_json.as_bytes()).unwrap();
        let snap_post = store.try_get_existing_snapshot().unwrap().unwrap();
        assert_eq!(
            snap_post.incarnation("f1"),
            Some(inc1.as_str()),
            "staged upgraded commit must preserve live incarnation if final sidecar write did not run"
        );
        assert_eq!(snap_post.groups.folders[0].name, "Reviews Renamed");

        // (c) Subsequent upgraded `set` recovers cleanly and preserves `inc1`.
        store
            .set(
                2,
                vec![folder("f1", "Reviews Final", 0, &["alpha", "beta"])],
                Vec::new(),
                all,
            )
            .unwrap();
        let snap_final = store.try_get_existing_snapshot().unwrap().unwrap();
        assert_eq!(snap_final.incarnation("f1"), Some(inc1.as_str()));
        let finalized_sidecar = read_incarnations_sidecar_strict(&fixture.root).unwrap();
        assert!(
            finalized_sidecar.pending.is_none(),
            "next write must finalize and clear pending commit record"
        );
    }

    /// [17] P2: An unreadable `folder-incarnations.json` must fail closed on
    /// `set()` rather than treating the sidecar as empty and replacing live
    /// incarnation tokens.
    #[test]
    fn unreadable_incarnations_sidecar_fails_closed_on_set_without_replacing_file() {
        let fixture = Fixture::new();
        let store = fixture.store();
        store
            .set(
                0,
                vec![folder("f1", "Reviews", 0, &["alpha"])],
                Vec::new(),
                all,
            )
            .unwrap();
        let sidecar_path = fixture.root.join(INCARNATIONS_FILE);
        assert!(sidecar_path.exists());
        let damaged = b"{temporarily-unreadable-sidecar";
        fs::write(&sidecar_path, damaged).unwrap();

        // Owner tries to star an unrelated agent while sidecar is unreadable.
        let res = store.set(
            1,
            vec![folder("f1", "Reviews", 0, &["alpha"])],
            names(&["unrelated"]),
            all,
        );
        assert!(
            matches!(res, Err(GroupsError::Io(_))),
            "set() must fail closed when folder-incarnations.json is unreadable"
        );
        assert_eq!(
            fs::read(&sidecar_path).unwrap(),
            damaged,
            "unreadable folder-incarnations.json must remain untouched"
        );
    }

    /// [16] P2: `try_get_existing_snapshot` distinguishes missing `index.json`
    /// (`Ok(None)`) from an explicit empty `index.json` (`Ok(Some(empty))`).
    #[cfg(unix)]
    #[test]
    fn try_get_existing_snapshot_distinguishes_missing_from_empty_index() {
        let fixture = Fixture::new();
        let store = fixture.store();
        assert_eq!(store.try_get_existing_snapshot().unwrap(), None);

        store.set(0, Vec::new(), Vec::new(), all).unwrap();
        let existing = store
            .try_get_existing_snapshot()
            .unwrap()
            .expect("written empty index must return Some");
        assert!(existing.groups.folders.is_empty());
    }

    /// [7] P1 (Round 6): Resetting `index.json` during rollback (missing or
    /// corrupt -> base daemon reads revision 0 -> owner recreates the EXACT
    /// identical folder and stars at revision 1) MUST fail closed and NEVER
    /// revive an old folder grant or pending invite.
    #[cfg(unix)]
    #[test]
    fn rollback_reset_and_rev1_recreate_of_identical_folder_fails_closed() {
        // Case A: Folder originally created by a base daemon at rev 1 (no
        // continuity_token), then first shared on upgraded daemon via
        // `ensure_folder_incarnation_matching`.
        {
            let fixture = Fixture::new();
            let store = fixture.store();
            let base_rev1 = serde_json::json!({
                "revision": 1,
                "folders": [{ "id": "f1", "name": "Reviews", "order": 0, "members": ["alpha"] }],
                "stars": ["star-1"],
            });
            let base_rev1_bytes = serde_json::to_vec_pretty(&base_rev1).unwrap();
            fs::create_dir_all(&fixture.root).unwrap();
            fs::write(fixture.root.join(INDEX_FILE), &base_rev1_bytes).unwrap();

            let FolderEnsureOutcome::Found { snapshot, .. } = store
                .ensure_folder_incarnation_matching("f1", false)
                .unwrap()
            else {
                panic!("expected folder f1");
            };
            assert_eq!(
                snapshot.groups.revision, 1,
                "continuity stamp must not bump client-visible revision"
            );
            let inc1 = snapshot.incarnation("f1").unwrap().to_string();

            // Rollback: index.json is deleted/corrupted, base daemon reads rev 0
            // and recreates the EXACT byte-for-byte rev-1 JSON (without
            // `continuity_token`)!
            fs::remove_file(fixture.root.join(INDEX_FILE)).unwrap();
            fs::write(fixture.root.join(INDEX_FILE), &base_rev1_bytes).unwrap();

            let after_upgrade = store.try_get_snapshot().unwrap();
            assert!(
                after_upgrade.folder_matching("f1", Some(&inc1)).is_none(),
                "base rev-0 -> rev-1 recreation of identical folder must NEVER revive old grant"
            );
        }

        // Case B: Folder originally created by upgraded `set(0, ...)` at rev 1,
        // then wiped/recreated identically at rev 1 by a base daemon.
        {
            let fixture = Fixture::new();
            let store = fixture.store();
            store
                .set(
                    0,
                    vec![folder("f1", "Reviews", 0, &["alpha"])],
                    names(&["star-1"]),
                    all,
                )
                .unwrap();
            let snap1 = store.try_get_snapshot().unwrap();
            assert_eq!(snap1.groups.revision, 1);
            let inc1 = snap1.incarnation("f1").unwrap().to_string();

            let base_rev1 = serde_json::json!({
                "revision": 1,
                "folders": [{ "id": "f1", "name": "Reviews", "order": 0, "members": ["alpha"] }],
                "stars": ["star-1"],
            });
            fs::write(
                fixture.root.join(INDEX_FILE),
                serde_json::to_vec_pretty(&base_rev1).unwrap(),
            )
            .unwrap();

            let after_upgrade = store.try_get_snapshot().unwrap();
            assert!(
                after_upgrade.folder_matching("f1", Some(&inc1)).is_none(),
                "recreating identical rev-1 index on base daemon must fail closed"
            );
        }
    }
}
