//! Persistent prompt log store (`prompt-log.json` in the session data dir).
//!
//! Records owner and guest prompts sent to agents, tracks their reply state by
//! stable `terminal_id` and order (surviving restarts, restores, and live
//! handoffs), and persists off the main loop using a `.prompt-log.lock` sidecar
//! and atomic owner-only writes (mirroring [`crate::persist::gram`]).
//!
//! The store lives next to `session.json` ([`crate::session::data_dir`]), so a
//! named session keeps its own log.

use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::api::schema::{
    PromptLogAuthor, PromptLogEntry, PromptLogGuest, PromptLogListEntry, PromptLogState,
    PromptLogVia,
};
use crate::terminal::TurnOutcome;

const PROMPT_LOG_FILE: &str = "prompt-log.json";
const PROMPT_LOG_LOCK_FILE: &str = ".prompt-log.lock";

/// Maximum entries kept in the store.
pub const MAX_ENTRIES: usize = 500;
/// Maximum age of an entry before retention drops it (30 days in milliseconds).
pub const MAX_AGE_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Maximum stored bytes for a prompt's `text`.
pub const MAX_TEXT_BYTES: usize = 4 * 1024;
/// Maximum stored bytes for a turn reply preview (`reply`).
pub const MAX_REPLY_BYTES: usize = 512;
/// Default page size for `prompt_log.list`.
pub const DEFAULT_LIST_LIMIT: u32 = 200;
/// Encoded-size budget for the entries of one `prompt_log.list` page: half of
/// the 1 MiB response cap a saved-machine or federation bridge enforces
/// (`FEDERATION_MAX_RESPONSE_BYTES`), leaving ample room for the envelope.
pub const LIST_PAGE_MAX_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PromptLogFile {
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    entries: Vec<PromptLogEntry>,
}

/// Snapshot passed to the background writer thread so no file I/O runs on the
/// main loop or in render/view paths.
#[derive(Debug, Clone)]
pub(crate) struct PromptLogSnapshot {
    revision: u64,
    entries: Vec<PromptLogEntry>,
}

impl PromptLogSnapshot {
    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }
}

/// Result of querying `PromptLog::list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PromptLogListView {
    pub entries: Vec<PromptLogListEntry>,
    pub open: u32,
    pub unread: u32,
    pub revision: u64,
    /// `before_id` for the next page when older entries remain.
    pub next_before_id: Option<String>,
}

/// A terminal entry created since the last [`PromptLog::take_new_terminal_entries`],
/// with the transcript watermark its text lookup must stay after.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NewTerminalEntry {
    pub entry_id: String,
    pub terminal_id: String,
    /// The prompt was written after this instant (the start of the idle state
    /// the agent left), so earlier transcript prompts are never this one.
    pub after_unix_ms: u64,
}

/// In-memory prompt log owned by `AppState`. Pure data; disk I/O happens only
/// through [`load_in`] on boot and [`save_snapshot_in`] on a background thread.
#[derive(Debug, Clone, Default)]
pub struct PromptLog {
    /// Stored oldest-first.
    entries: Vec<PromptLogEntry>,
    revision: u64,
    /// Latest revision known to be on disk.
    saved_revision: u64,
    /// Chat entries whose Enter has not been acknowledged yet. Hidden from
    /// `list` and snapshots; they only hold their place in the turn order.
    pending: HashSet<String>,
    /// Queued chat entries with no unlogged turn ahead of them: they queued
    /// only behind a logged `working` entry (the agent was idle at submit), or
    /// were queued when the turn ahead of the queue finished
    /// ([`Self::complete_turn`]). The oldest queued entry takes the turn once
    /// it is acknowledged, is one of these, and nothing on its terminal is
    /// `working` (see [`Self::advance_ready`]).
    queued_behind_log: HashSet<String>,
    new_terminal_entries: Vec<NewTerminalEntry>,
    /// When the oldest entry passes [`MAX_AGE_MS`].
    next_expiry_unix_ms: Option<u64>,
}

impl PromptLog {
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn is_dirty(&self) -> bool {
        self.revision != self.saved_revision
    }

    #[cfg(test)]
    pub fn entries(&self) -> &[PromptLogEntry] {
        &self.entries
    }

    pub(crate) fn dirty_snapshot(&self) -> Option<PromptLogSnapshot> {
        if !self.is_dirty() {
            return None;
        }
        Some(PromptLogSnapshot {
            revision: self.revision,
            entries: self
                .entries
                .iter()
                .filter(|entry| !self.pending.contains(&entry.id))
                .cloned()
                .collect(),
        })
    }

    /// Record that `revision` is committed to disk.
    pub(crate) fn mark_saved(&mut self, revision: u64) {
        self.saved_revision = self.saved_revision.max(revision).min(self.revision);
    }

    /// True if `terminal_id` has a `working` entry (pending ones included).
    pub fn has_working(&self, terminal_id: &str) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.terminal_id == terminal_id && entry.state == PromptLogState::Working)
    }

    /// True if `terminal_id` has an open (`queued` or `working`) chat entry.
    pub fn has_open_chat_entry(&self, terminal_id: &str) -> bool {
        self.entries.iter().any(|entry| {
            entry.terminal_id == terminal_id
                && entry.via == PromptLogVia::Chat
                && entry.state.is_open()
        })
    }

    /// Record a prompt sent via `agent.prompt` (owner `input_source: app` or
    /// guest). The entry stays pending (unlisted, unsaved) until
    /// [`Self::settle_chat_prompt`] reports whether Enter reached the agent.
    #[allow(clippy::too_many_arguments)]
    pub fn record_chat_prompt(
        &mut self,
        now_ms: u64,
        pane_id: String,
        terminal_id: String,
        agent: Option<String>,
        agent_name: Option<String>,
        author: PromptLogAuthor,
        guest: Option<PromptLogGuest>,
        text: &str,
        agent_was_working: bool,
    ) -> String {
        // Any open entry is ahead of this one, including a queued entry still
        // waiting for its Enter after the turn ahead of it finished.
        let state = if agent_was_working
            || self
                .entries
                .iter()
                .any(|entry| entry.terminal_id == terminal_id && entry.state.is_open())
        {
            PromptLogState::Queued
        } else {
            PromptLogState::Working
        };
        let (truncated_text, text_truncated) = truncate_text(text);
        let id = new_id(now_ms);
        self.pending.insert(id.clone());
        if state == PromptLogState::Queued && !agent_was_working {
            self.queued_behind_log.insert(id.clone());
        }
        self.entries.push(PromptLogEntry {
            id: id.clone(),
            created_unix_ms: now_ms,
            pane_id,
            terminal_id,
            agent,
            agent_name,
            author,
            guest,
            via: PromptLogVia::Chat,
            text: Some(truncated_text),
            text_truncated,
            state,
            replied_unix_ms: None,
            reply: None,
            read: false,
        });
        self.refresh_expiry();
        id
    }

    /// Resolve a pending chat entry from its submission result. A delivered
    /// prompt becomes visible; a failed one is removed. Either way, a queued
    /// entry with nothing left ahead of it takes the turn
    /// ([`Self::advance_ready`]). Returns true if the visible log changed.
    pub fn settle_chat_prompt(&mut self, entry_id: &str, delivered: bool, now_ms: u64) -> bool {
        if !self.pending.remove(entry_id) {
            return false;
        }
        if delivered {
            if let Some(terminal_id) = self
                .entries
                .iter()
                .find(|entry| entry.id == entry_id)
                .map(|entry| entry.terminal_id.clone())
            {
                self.advance_ready(&terminal_id);
            }
            self.bump(now_ms);
            return true;
        }
        self.queued_behind_log.remove(entry_id);
        let Some(idx) = self.entries.iter().position(|entry| entry.id == entry_id) else {
            return false;
        };
        let removed = self.entries.remove(idx);
        self.refresh_expiry();
        if !self.advance_ready(&removed.terminal_id) {
            return false;
        }
        self.bump(now_ms);
        true
    }

    /// Promote the oldest `queued` entry on `terminal_id` to `working` when
    /// nothing there is `working`, its Enter was acknowledged, and no unlogged
    /// turn is ahead of it (it is in `queued_behind_log`). A pending entry
    /// keeps its state until its submission result. The one promotion path for
    /// settlement and turn completion. Returns true if promoted.
    fn advance_ready(&mut self, terminal_id: &str) -> bool {
        if self.has_working(terminal_id) {
            return false;
        }
        let Some(next) = self.entries.iter_mut().find(|entry| {
            entry.terminal_id == terminal_id && entry.state == PromptLogState::Queued
        }) else {
            return false;
        };
        if self.pending.contains(&next.id) || !self.queued_behind_log.remove(&next.id) {
            return false;
        }
        next.state = PromptLogState::Working;
        true
    }

    /// Record a prompt typed by the owner in a terminal (`Idle -> Working` with
    /// `TurnOrigin::Mine` and no waiting chat entry for `terminal_id`).
    /// Returns the new entry id if one was created, or `None` if an open chat
    /// entry already owns this turn. `after_unix_ms` is when the agent became
    /// idle; the entry's text lookup ignores transcript prompts before it.
    /// When it is unknown no lookup is queued and the entry stays textless.
    pub fn record_terminal_prompt(
        &mut self,
        now_ms: u64,
        pane_id: String,
        terminal_id: String,
        agent: Option<String>,
        agent_name: Option<String>,
        after_unix_ms: Option<u64>,
    ) -> Option<String> {
        if self.has_open_chat_entry(&terminal_id) {
            return None;
        }
        // If there's already an open working terminal entry for this terminal,
        // don't duplicate it on a spurious state bounce.
        if self.has_working(&terminal_id) {
            return None;
        }
        let id = new_id(now_ms);
        if let Some(after_unix_ms) = after_unix_ms {
            self.new_terminal_entries.push(NewTerminalEntry {
                entry_id: id.clone(),
                terminal_id: terminal_id.clone(),
                after_unix_ms,
            });
        }
        self.entries.push(PromptLogEntry {
            id: id.clone(),
            created_unix_ms: now_ms,
            pane_id,
            terminal_id,
            agent,
            agent_name,
            author: PromptLogAuthor::Owner,
            guest: None,
            via: PromptLogVia::Terminal,
            text: None,
            text_truncated: false,
            state: PromptLogState::Working,
            replied_unix_ms: None,
            reply: None,
            read: false,
        });
        self.bump(now_ms);
        Some(id)
    }

    /// Terminal entries created since the last call.
    pub(crate) fn take_new_terminal_entries(&mut self) -> Vec<NewTerminalEntry> {
        std::mem::take(&mut self.new_terminal_entries)
    }

    /// Complete the turn the agent just finished on `terminal_id`.
    ///
    /// The oldest acknowledged `working` entry gets the outcome and reply. If no
    /// `working` entry remains, nothing runs ahead of the queue any more: every
    /// `queued` entry is recorded as behind the log only, and the oldest one
    /// takes the next turn through [`Self::advance_ready`] once its Enter is
    /// acknowledged (a still-pending one is promoted by its settle or, if its
    /// Enter fails, by the next entry's). When no logged entry was working (an
    /// unlogged turn finished, e.g. one typed while a queued chat prompt
    /// waited), only the queue advances: that turn's reply belongs to no entry.
    /// Returns true if any entry changed.
    pub fn complete_turn(
        &mut self,
        terminal_id: &str,
        outcome: TurnOutcome,
        completed_unix_ms: u64,
        message: Option<&str>,
    ) -> bool {
        let mut changed = false;
        if let Some(working) = self.entries.iter_mut().find(|entry| {
            entry.terminal_id == terminal_id
                && entry.state == PromptLogState::Working
                && !self.pending.contains(&entry.id)
        }) {
            working.state = match outcome {
                TurnOutcome::Aborted => PromptLogState::Stopped,
                TurnOutcome::Completed => PromptLogState::Replied,
            };
            working.replied_unix_ms = Some(completed_unix_ms);
            working.reply = message
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .map(truncate_reply);
            changed = true;
        }
        if !self.has_working(terminal_id) {
            self.queued_behind_log.extend(
                self.entries
                    .iter()
                    .filter(|entry| {
                        entry.terminal_id == terminal_id && entry.state == PromptLogState::Queued
                    })
                    .map(|entry| entry.id.clone()),
            );
            changed |= self.advance_ready(terminal_id);
        }
        if changed {
            self.bump(completed_unix_ms);
        }
        changed
    }

    /// Mark all open (`working` / `queued`) entries for `terminal_id` as `gone`
    /// when the agent exits or the pane closes. Returns true if any entry changed.
    pub fn mark_terminal_gone(&mut self, terminal_id: &str, now_ms: u64) -> bool {
        self.mark_open_gone(|entry| entry.terminal_id == terminal_id, now_ms)
    }

    /// Mark every open (`working` / `queued`) entry as `gone` after a cold
    /// start: the agents run as new processes, so the turns and queued input
    /// those entries waited on did not survive. A live handoff keeps them, as
    /// its agents keep running. Returns true if any entry changed.
    pub fn mark_open_entries_gone(&mut self, now_ms: u64) -> bool {
        self.mark_open_gone(|_| true, now_ms)
    }

    fn mark_open_gone(&mut self, matches: impl Fn(&PromptLogEntry) -> bool, now_ms: u64) -> bool {
        let mut changed = false;
        for entry in &mut self.entries {
            if entry.state.is_open() && matches(entry) {
                entry.state = PromptLogState::Gone;
                self.queued_behind_log.remove(&entry.id);
                changed = true;
            }
        }
        if changed {
            self.bump(now_ms);
        }
        changed
    }

    /// The terminal-authored entry `entry_id` while its `text` is still unknown.
    pub(crate) fn unresolved_terminal_entry(&self, entry_id: &str) -> Option<&PromptLogEntry> {
        self.entries.iter().find(|entry| {
            entry.id == entry_id && entry.via == PromptLogVia::Terminal && entry.text.is_none()
        })
    }

    /// Cache resolved transcript text into a terminal-authored entry whose
    /// `text` is still `None`. Returns true if updated.
    pub fn fill_text(&mut self, entry_id: &str, text: &str, now_ms: u64) -> bool {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return false;
        }
        let Some(entry) = self.entries.iter_mut().find(|entry| {
            entry.id == entry_id && entry.via == PromptLogVia::Terminal && entry.text.is_none()
        }) else {
            return false;
        };
        let (truncated, was_truncated) = truncate_text(trimmed);
        entry.text = Some(truncated);
        entry.text_truncated = was_truncated;
        self.bump(now_ms);
        true
    }

    /// Mark finished (`replied`/`stopped`/`gone`) entries as read.
    /// Returns `(marked_count, current_revision)`.
    pub fn mark_read(&mut self, ids: Option<&[String]>, all: bool, now_ms: u64) -> (u32, u64) {
        let mut marked: u32 = 0;
        if all {
            for entry in &mut self.entries {
                if !entry.state.is_open() && !entry.read && !self.pending.contains(&entry.id) {
                    entry.read = true;
                    marked = marked.saturating_add(1);
                }
            }
        } else if let Some(ids) = ids {
            let wanted: HashSet<&str> = ids.iter().map(String::as_str).collect();
            for entry in &mut self.entries {
                if wanted.contains(entry.id.as_str())
                    && !entry.state.is_open()
                    && !entry.read
                    && !self.pending.contains(&entry.id)
                {
                    entry.read = true;
                    marked = marked.saturating_add(1);
                }
            }
        }
        if marked > 0 {
            self.bump(now_ms);
        }
        (marked, self.revision)
    }

    /// Drop entries past [`MAX_AGE_MS`] once the oldest one is due. Returns
    /// true if entries were dropped (the revision is bumped and the store dirty).
    pub(crate) fn expire_due(&mut self, now_ms: u64) -> bool {
        if self
            .next_expiry_unix_ms
            .is_none_or(|due_ms| now_ms < due_ms)
        {
            return false;
        }
        let before = self.entries.len();
        self.normalize(now_ms);
        if self.entries.len() == before {
            return false;
        }
        self.revision = self.revision.saturating_add(1);
        true
    }

    /// When the oldest entry expires.
    pub(crate) fn next_expiry_unix_ms(&self) -> Option<u64> {
        self.next_expiry_unix_ms
    }

    fn is_listed(&self, entry: &PromptLogEntry, include_guests: bool) -> bool {
        (include_guests || entry.author != PromptLogAuthor::Guest)
            && !self.pending.contains(&entry.id)
    }

    /// Build a newest-first page for `prompt_log.list`: at most `limit`
    /// entries whose encoded size stays within `max_bytes` (one entry is
    /// always returned, so a page never stalls). `needs_you_terminals`
    /// contains the `terminal_id`s whose live pane is currently blocked or has
    /// `input_pending`.
    pub(crate) fn list(
        &self,
        include_guests: bool,
        limit: Option<u32>,
        before_id: Option<&str>,
        max_bytes: usize,
        needs_you_terminals: &HashSet<&str>,
    ) -> Result<PromptLogListView, &'static str> {
        // Identify the oldest open entry per terminal_id (among listed entries).
        let mut oldest_open_by_terminal: HashMap<&str, &str> = HashMap::new();
        let mut open: u32 = 0;
        let mut unread: u32 = 0;

        for entry in &self.entries {
            if !self.is_listed(entry, include_guests) {
                continue;
            }
            if entry.state.is_open() {
                open = open.saturating_add(1);
                oldest_open_by_terminal
                    .entry(entry.terminal_id.as_str())
                    .or_insert(entry.id.as_str());
            } else if !entry.read {
                unread = unread.saturating_add(1);
            }
        }

        let max_entries = limit
            .unwrap_or(DEFAULT_LIST_LIMIT)
            .clamp(1, MAX_ENTRIES as u32) as usize;

        let mut entries: Vec<PromptLogListEntry> = Vec::new();
        let mut used_bytes = 0usize;
        let mut next_before_id = None;
        let mut past_cursor = before_id.is_none();

        for entry in self.entries.iter().rev() {
            if !self.is_listed(entry, include_guests) {
                continue;
            }
            if !past_cursor {
                if before_id == Some(entry.id.as_str()) {
                    past_cursor = true;
                }
                continue;
            }
            let is_oldest_open = oldest_open_by_terminal
                .get(entry.terminal_id.as_str())
                .is_some_and(|oldest_id| *oldest_id == entry.id.as_str());
            let listed = PromptLogListEntry {
                entry: entry.clone(),
                needs_you: is_oldest_open
                    && needs_you_terminals.contains(entry.terminal_id.as_str()),
            };
            // `+ 1` for the separating comma.
            let size = crate::agent_transcript::json_len(&listed) + 1;
            let full = entries.len() >= max_entries
                || (!entries.is_empty() && used_bytes + size > max_bytes);
            if full {
                next_before_id = entries.last().map(|last| last.entry.id.clone());
                break;
            }
            used_bytes += size;
            entries.push(listed);
        }

        // An unknown cursor (evicted, expired, or never listed) must not read
        // as the last page: the caller restarts from the newest page.
        if !past_cursor {
            return Err("before_id is not an entry in this list");
        }

        Ok(PromptLogListView {
            entries,
            open,
            unread,
            revision: self.revision,
            next_before_id,
        })
    }

    /// The sorted `terminal_id`s whose oldest open entry carries `needs_you`
    /// for the given live needs-you terminals. Changes here alter `list`
    /// output without a revision bump.
    pub(crate) fn needs_you_projection<'a>(
        &'a self,
        needs_you_terminals: &HashSet<&str>,
    ) -> Vec<&'a str> {
        let mut terminals: Vec<&str> = self
            .entries
            .iter()
            .filter(|entry| {
                entry.state.is_open()
                    && !self.pending.contains(&entry.id)
                    && needs_you_terminals.contains(entry.terminal_id.as_str())
            })
            .map(|entry| entry.terminal_id.as_str())
            .collect();
        terminals.sort_unstable();
        terminals.dedup();
        terminals
    }

    fn bump(&mut self, now_ms: u64) {
        self.normalize(now_ms);
        self.revision = self.revision.saturating_add(1);
    }

    /// Apply retention (age, then count) and drop bookkeeping for removed entries.
    fn normalize(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(MAX_AGE_MS);
        self.entries.retain(|entry| entry.created_unix_ms >= cutoff);
        if self.entries.len() > MAX_ENTRIES {
            let excess = self.entries.len() - MAX_ENTRIES;
            self.entries.drain(0..excess);
        }
        if !self.pending.is_empty()
            || !self.queued_behind_log.is_empty()
            || !self.new_terminal_entries.is_empty()
        {
            let ids: HashSet<&str> = self.entries.iter().map(|entry| entry.id.as_str()).collect();
            self.pending.retain(|id| ids.contains(id.as_str()));
            self.queued_behind_log
                .retain(|id| ids.contains(id.as_str()));
            self.new_terminal_entries
                .retain(|new| ids.contains(new.entry_id.as_str()));
        }
        self.refresh_expiry();
    }

    fn refresh_expiry(&mut self) {
        // An entry is kept while `created >= now - MAX_AGE_MS`.
        self.next_expiry_unix_ms = self
            .entries
            .iter()
            .map(|entry| entry.created_unix_ms)
            .min()
            .map(|created_ms| created_ms.saturating_add(MAX_AGE_MS).saturating_add(1));
    }
}

/// Mint a server-unique prompt log id: `pl-<unix_ms hex>-<seq hex>`.
pub fn new_id(created_unix_ms: u64) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("pl-{created_unix_ms:x}-{seq:x}")
}

/// Truncate prompt text to at most [`MAX_TEXT_BYTES`] on a UTF-8 char boundary.
pub fn truncate_text(text: &str) -> (String, bool) {
    if text.len() <= MAX_TEXT_BYTES {
        return (text.to_owned(), false);
    }
    let end = floor_char_boundary(text, MAX_TEXT_BYTES);
    (text[..end].to_owned(), true)
}

/// Truncate reply preview to at most [`MAX_REPLY_BYTES`] on a UTF-8 char boundary.
pub fn truncate_reply(reply: &str) -> String {
    if reply.len() <= MAX_REPLY_BYTES {
        return reply.to_owned();
    }
    let end = floor_char_boundary(reply, MAX_REPLY_BYTES);
    reply[..end].to_owned()
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn store_path_in(dir: &Path) -> PathBuf {
    dir.join(PROMPT_LOG_FILE)
}

fn lock_path_in(dir: &Path) -> PathBuf {
    dir.join(PROMPT_LOG_LOCK_FILE)
}

fn with_lock_in<T>(
    dir: &Path,
    operation: impl FnOnce() -> std::io::Result<T>,
) -> std::io::Result<T> {
    let lock_path = lock_path_in(dir);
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

fn write_atomic_owner_only(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = path.with_extension("json.tmp");
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    // Replaces the old file in one step on every platform; a failure leaves
    // the previous log intact.
    if let Err(err) = crate::platform::replace_file(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Load the prompt log from `dir` leniently. Entries past retention are
/// dropped and the store comes back dirty, so the next save persists the drop.
/// Open entries load as saved, for a live handoff whose agents keep running;
/// a cold start retires them ([`PromptLog::mark_open_entries_gone`]).
pub fn load_in(dir: &Path, now_ms: u64) -> PromptLog {
    let path = store_path_in(dir);
    let content = match std::fs::read_to_string(&path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return PromptLog::default(),
        Err(err) => {
            warn!(path = %path.display(), err = %err, "failed to read prompt log; starting empty");
            return PromptLog::default();
        }
    };
    let parsed: PromptLogFile = match serde_json::from_str(&content) {
        Ok(parsed) => parsed,
        Err(err) => {
            warn!(path = %path.display(), err = %err, "failed to parse prompt log; starting empty");
            return PromptLog::default();
        }
    };
    let stored = parsed.entries.len();
    let mut log = PromptLog {
        entries: parsed.entries,
        revision: parsed.revision,
        saved_revision: parsed.revision,
        ..PromptLog::default()
    };
    log.normalize(now_ms);
    if log.entries.len() != stored {
        log.revision = log.revision.saturating_add(1);
    }
    log
}

/// Persist a snapshot to `dir` under the lock sidecar with an atomic
/// owner-only write.
pub(crate) fn save_snapshot_in(dir: &Path, snapshot: &PromptLogSnapshot) -> std::io::Result<()> {
    with_lock_in(dir, || {
        let path = store_path_in(dir);
        let file = PromptLogFile {
            revision: snapshot.revision,
            entries: snapshot.entries.clone(),
        };
        let json = serde_json::to_vec_pretty(&file)?;
        write_atomic_owner_only(&path, &json)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Record a chat prompt and acknowledge its submission.
    fn chat(
        log: &mut PromptLog,
        now_ms: u64,
        terminal_id: &str,
        author: PromptLogAuthor,
        text: &str,
        agent_was_working: bool,
    ) -> String {
        let id = pending_chat(log, now_ms, terminal_id, author, text, agent_was_working);
        assert!(log.settle_chat_prompt(&id, true, now_ms));
        id
    }

    fn pending_chat(
        log: &mut PromptLog,
        now_ms: u64,
        terminal_id: &str,
        author: PromptLogAuthor,
        text: &str,
        agent_was_working: bool,
    ) -> String {
        let guest = (author == PromptLogAuthor::Guest).then(|| PromptLogGuest {
            id: "g-1".into(),
            name: "alice".into(),
        });
        log.record_chat_prompt(
            now_ms,
            "w1:p1".into(),
            terminal_id.into(),
            Some("omp".into()),
            Some("jarvis".into()),
            author,
            guest,
            text,
            agent_was_working,
        )
    }

    fn state_of(log: &PromptLog, id: &str) -> Option<PromptLogState> {
        log.entries()
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| entry.state)
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "herdr-prompt-log-{tag}-{}-{}",
            std::process::id(),
            new_id(5_000)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn record_chat_queued_vs_working_and_turn_completion() {
        let mut log = PromptLog::default();
        let id1 = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "first prompt",
            false,
        );
        let id2 = chat(
            &mut log,
            2_000,
            "term-1",
            PromptLogAuthor::Owner,
            "second prompt",
            true,
        );
        assert_eq!(log.entries()[0].id, id1);
        assert_eq!(log.entries()[0].state, PromptLogState::Working);
        assert_eq!(log.entries()[1].id, id2);
        assert_eq!(log.entries()[1].state, PromptLogState::Queued);

        // Complete first turn -> id1 replied with preview, id2 promoted to working.
        assert!(log.complete_turn("term-1", TurnOutcome::Completed, 3_000, Some("  done!  ")));
        assert_eq!(log.entries()[0].state, PromptLogState::Replied);
        assert_eq!(log.entries()[0].replied_unix_ms, Some(3_000));
        assert_eq!(log.entries()[0].reply.as_deref(), Some("done!"));
        assert_eq!(log.entries()[1].state, PromptLogState::Working);

        // Abort second turn -> id2 stopped.
        assert!(log.complete_turn("term-1", TurnOutcome::Aborted, 4_000, None));
        assert_eq!(log.entries()[1].state, PromptLogState::Stopped);
        assert_eq!(log.entries()[1].replied_unix_ms, Some(4_000));
        assert_eq!(log.entries()[1].reply, None);
    }

    #[test]
    fn unacknowledged_chat_prompt_is_hidden_and_removed_when_enter_fails() {
        let mut log = PromptLog::default();
        let rev = log.revision();
        let failed = pending_chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "a",
            false,
        );
        // Queued only behind the pending entry: the agent was idle at submit.
        let behind = pending_chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "b",
            false,
        );
        assert_eq!(state_of(&log, &behind), Some(PromptLogState::Queued));
        // Pending entries are neither listed, counted, nor saved.
        assert_eq!(log.revision(), rev);
        assert!(log.dirty_snapshot().is_none());
        let view = log
            .list(true, None, None, LIST_PAGE_MAX_BYTES, &HashSet::new())
            .unwrap();
        assert!(view.entries.is_empty());
        assert_eq!(view.open, 0);
        // A pending working entry still owns the turn: no terminal duplicate.
        assert!(log
            .record_terminal_prompt(1_200, "w1:p1".into(), "term-1".into(), None, None, Some(0))
            .is_none());

        // `behind` is acknowledged first, then `failed` reports a write error.
        assert!(log.settle_chat_prompt(&behind, true, 1_300));
        assert!(log.settle_chat_prompt(&failed, false, 1_400));
        assert_eq!(state_of(&log, &failed), None);
        // The agent is running `behind`'s turn now.
        assert_eq!(state_of(&log, &behind), Some(PromptLogState::Working));
        let snapshot = log.dirty_snapshot().expect("dirty");
        assert_eq!(snapshot.entries.len(), 1);

        // A failed prompt queued behind a busy agent is just dropped.
        let busy = pending_chat(&mut log, 2_000, "term-1", PromptLogAuthor::Owner, "c", true);
        assert!(!log.settle_chat_prompt(&busy, false, 2_100));
        assert_eq!(state_of(&log, &busy), None);
        assert_eq!(state_of(&log, &behind), Some(PromptLogState::Working));
        // Settling twice is a no-op.
        assert!(!log.settle_chat_prompt(&busy, true, 2_200));
    }

    #[test]
    fn unlogged_turn_completion_advances_the_queue_without_a_reply() {
        let mut log = PromptLog::default();
        // The agent is busy with a turn the log never saw (e.g. typed while
        // the chat prompt below waited): the chat prompt queues.
        let queued = chat(&mut log, 1_000, "term-1", PromptLogAuthor::Owner, "q", true);
        assert_eq!(state_of(&log, &queued), Some(PromptLogState::Queued));

        // The unlogged turn completes: its reply belongs to no entry, but the
        // queued prompt now runs.
        assert!(log.complete_turn("term-1", TurnOutcome::Completed, 2_000, Some("other")));
        let entry = &log.entries()[0];
        assert_eq!(entry.state, PromptLogState::Working);
        assert_eq!(entry.reply, None);
        assert_eq!(entry.replied_unix_ms, None);

        // Its own turn then completes it.
        assert!(log.complete_turn("term-1", TurnOutcome::Completed, 3_000, Some("mine")));
        assert_eq!(log.entries()[0].state, PromptLogState::Replied);
        assert_eq!(log.entries()[0].reply.as_deref(), Some("mine"));

        // Nothing open: completion changes nothing.
        let rev = log.revision();
        assert!(!log.complete_turn("term-1", TurnOutcome::Completed, 4_000, None));
        assert_eq!(log.revision(), rev);

        // A pending working entry is not completed by a turn that finished
        // before its Enter was acknowledged.
        let pending = pending_chat(
            &mut log,
            5_000,
            "term-1",
            PromptLogAuthor::Owner,
            "p",
            false,
        );
        assert!(!log.complete_turn("term-1", TurnOutcome::Completed, 5_100, None));
        assert_eq!(state_of(&log, &pending), Some(PromptLogState::Working));
    }

    #[test]
    fn pending_queued_entry_takes_the_turn_only_once_its_enter_lands() {
        let mut log = PromptLog::default();
        // Two prompts sent while the agent is busy with an unlogged turn.
        let refused = pending_chat(&mut log, 1_000, "term-1", PromptLogAuthor::Owner, "a", true);
        let next = pending_chat(&mut log, 1_100, "term-1", PromptLogAuthor::Owner, "b", true);
        // That turn finishes before either Enter result: nothing is promoted.
        log.complete_turn("term-1", TurnOutcome::Completed, 1_200, Some("earlier"));
        assert_eq!(state_of(&log, &refused), Some(PromptLogState::Queued));
        assert_eq!(state_of(&log, &next), Some(PromptLogState::Queued));
        // The submission guard refuses the first Enter; the second lands on
        // the idle agent and runs.
        assert!(!log.settle_chat_prompt(&refused, false, 1_300));
        assert!(log.settle_chat_prompt(&next, true, 1_400));
        assert_eq!(state_of(&log, &next), Some(PromptLogState::Working));
        // Its completion stores its own reply.
        assert!(log.complete_turn("term-1", TurnOutcome::Completed, 1_500, Some("b done")));
        let entry = &log.entries()[0];
        assert_eq!(
            (entry.id.as_str(), entry.state),
            (next.as_str(), PromptLogState::Replied)
        );
        assert_eq!(entry.reply.as_deref(), Some("b done"));

        // A pending entry whose Enter lands after the turn ahead finished runs
        // then; a prompt sent in between queues behind it.
        let first = pending_chat(&mut log, 2_000, "term-1", PromptLogAuthor::Owner, "c", true);
        log.complete_turn("term-1", TurnOutcome::Completed, 2_100, Some("unlogged"));
        let second = pending_chat(
            &mut log,
            2_150,
            "term-1",
            PromptLogAuthor::Owner,
            "d",
            false,
        );
        assert_eq!(state_of(&log, &second), Some(PromptLogState::Queued));
        assert!(log.settle_chat_prompt(&first, true, 2_200));
        assert!(log.settle_chat_prompt(&second, true, 2_250));
        assert_eq!(state_of(&log, &first), Some(PromptLogState::Working));
        assert_eq!(state_of(&log, &second), Some(PromptLogState::Queued));
        assert!(log.complete_turn("term-1", TurnOutcome::Completed, 2_300, Some("c done")));
        let first_entry = log
            .entries()
            .iter()
            .find(|entry| entry.id == first)
            .unwrap();
        assert_eq!(first_entry.reply.as_deref(), Some("c done"));
        assert_eq!(state_of(&log, &second), Some(PromptLogState::Working));
    }

    #[test]
    fn terminal_typing_creates_textless_entry_and_skips_when_chat_waiting() {
        let mut log = PromptLog::default();
        let term_id = log
            .record_terminal_prompt(
                1_000,
                "w1:p1".into(),
                "term-1".into(),
                Some("omp".into()),
                Some("jarvis".into()),
                Some(400),
            )
            .expect("terminal entry created");
        assert_eq!(log.entries().len(), 1);
        assert_eq!(log.entries()[0].via, PromptLogVia::Terminal);
        assert_eq!(log.entries()[0].text, None);
        assert!(!log.entries()[0].text_truncated);
        assert_eq!(log.entries()[0].state, PromptLogState::Working);
        assert_eq!(
            log.take_new_terminal_entries(),
            vec![NewTerminalEntry {
                entry_id: term_id.clone(),
                terminal_id: "term-1".into(),
                after_unix_ms: 400,
            }]
        );
        assert!(log.take_new_terminal_entries().is_empty());
        assert!(log.unresolved_terminal_entry(&term_id).is_some());

        // Filling text from transcript caches it and bumps revision.
        let rev_before = log.revision();
        assert!(log.fill_text(&term_id, "fix the bug", 1_500));
        assert_eq!(log.entries()[0].text.as_deref(), Some("fix the bug"));
        assert!(log.revision() > rev_before);
        assert!(log.unresolved_terminal_entry(&term_id).is_none());

        // Second fill is a no-op once text is cached.
        assert!(!log.fill_text(&term_id, "other", 1_600));

        // If a chat entry is already open for a terminal, terminal typing does not create a duplicate.
        chat(
            &mut log,
            2_000,
            "term-2",
            PromptLogAuthor::Owner,
            "chat",
            false,
        );
        assert!(log
            .record_terminal_prompt(2_100, "w1:p2".into(), "term-2".into(), None, None, Some(0))
            .is_none());
    }

    #[test]
    fn exit_marks_open_entries_gone_and_leaves_finished_entries_intact() {
        let mut log = PromptLog::default();
        chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "done",
            false,
        );
        log.complete_turn("term-1", TurnOutcome::Completed, 1_500, Some("ok"));
        chat(
            &mut log,
            2_000,
            "term-1",
            PromptLogAuthor::Owner,
            "working",
            false,
        );
        chat(
            &mut log,
            2_100,
            "term-1",
            PromptLogAuthor::Owner,
            "queued",
            true,
        );

        assert!(log.mark_terminal_gone("term-1", 3_000));
        assert_eq!(log.entries()[0].state, PromptLogState::Replied);
        assert_eq!(log.entries()[1].state, PromptLogState::Gone);
        assert_eq!(log.entries()[2].state, PromptLogState::Gone);
    }

    #[test]
    fn caps_and_retention_enforce_count_age_text_and_reply_limits() {
        let mut log = PromptLog::default();
        let base_ms: u64 = 100 * 24 * 60 * 60 * 1000;
        // Very old entry (> 30 days) is dropped when a new entry arrives.
        chat(
            &mut log,
            base_ms - MAX_AGE_MS - 10_000,
            "term-old",
            PromptLogAuthor::Owner,
            "ancient",
            false,
        );
        assert_eq!(log.entries().len(), 1);

        // Long UTF-8 text (> 4 KiB) is truncated cleanly on a char boundary.
        let long_text = "é".repeat(MAX_TEXT_BYTES); // 2 bytes each -> 8 KiB
        chat(
            &mut log,
            base_ms,
            "term-long",
            PromptLogAuthor::Owner,
            &long_text,
            false,
        );
        assert_eq!(log.entries().len(), 1); // ancient dropped
        assert!(log.entries()[0].text_truncated);
        assert!(log.entries()[0].text.as_deref().unwrap().len() <= MAX_TEXT_BYTES);

        // Long reply (> 512 bytes) is truncated cleanly.
        let long_reply = "r".repeat(MAX_REPLY_BYTES + 100);
        log.complete_turn(
            "term-long",
            TurnOutcome::Completed,
            base_ms + 1,
            Some(&long_reply),
        );
        assert_eq!(
            log.entries()[0].reply.as_deref().unwrap().len(),
            MAX_REPLY_BYTES
        );

        // Count cap: 500 entries max.
        for i in 0..(MAX_ENTRIES + 25) {
            chat(
                &mut log,
                base_ms + 10 + i as u64,
                &format!("term-{i}"),
                PromptLogAuthor::Owner,
                &format!("msg {i}"),
                false,
            );
        }
        assert_eq!(log.entries().len(), MAX_ENTRIES);
        assert_eq!(
            log.entries().last().and_then(|e| e.text.as_deref()),
            Some(&format!("msg {}", MAX_ENTRIES + 24)[..])
        );
    }

    #[test]
    fn expiry_runs_when_due_without_a_mutation() {
        let mut log = PromptLog::default();
        let old = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "old",
            false,
        );
        chat(
            &mut log,
            5_000,
            "term-2",
            PromptLogAuthor::Owner,
            "new",
            false,
        );
        log.mark_saved(log.revision());
        assert_eq!(log.next_expiry_unix_ms(), Some(1_000 + MAX_AGE_MS + 1));

        // Not due yet: nothing happens.
        assert!(!log.expire_due(1_000 + MAX_AGE_MS));
        assert!(!log.is_dirty());

        // Due: the old entry is dropped and the drop is dirty (persisted).
        assert!(log.expire_due(1_000 + MAX_AGE_MS + 1));
        assert_eq!(state_of(&log, &old), None);
        assert_eq!(log.entries().len(), 1);
        assert!(log.is_dirty());
        assert_eq!(log.next_expiry_unix_ms(), Some(5_000 + MAX_AGE_MS + 1));
    }

    #[test]
    fn load_drops_expired_rows_and_marks_the_store_dirty() {
        let dir = temp_dir("load-expiry");
        let mut log = PromptLog::default();
        chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "old",
            false,
        );
        chat(
            &mut log,
            9_000,
            "term-2",
            PromptLogAuthor::Owner,
            "new",
            false,
        );
        save_snapshot_in(&dir, &log.dirty_snapshot().expect("dirty")).unwrap();

        let fresh = load_in(&dir, 2_000);
        assert!(!fresh.is_dirty());
        assert_eq!(fresh.revision(), log.revision());

        let mut loaded = load_in(&dir, 1_000 + MAX_AGE_MS + 1);
        assert_eq!(loaded.entries().len(), 1);
        assert!(loaded.is_dirty());
        let snapshot = loaded.dirty_snapshot().expect("expiry is persisted");
        assert!(snapshot.revision() > log.revision());
        save_snapshot_in(&dir, &snapshot).unwrap();
        loaded.mark_saved(snapshot.revision());
        assert!(!loaded.is_dirty());
        assert_eq!(load_in(&dir, 1_000 + MAX_AGE_MS + 1).entries().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_filters_guests_computes_needs_you_and_paginates() {
        let mut log = PromptLog::default();
        let id1 = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "owner 1",
            false,
        );
        let id2 = chat(
            &mut log,
            2_000,
            "term-1",
            PromptLogAuthor::Owner,
            "owner 2",
            true,
        );
        let id_guest = chat(
            &mut log,
            3_000,
            "term-2",
            PromptLogAuthor::Guest,
            "guest hi",
            false,
        );
        log.complete_turn("term-2", TurnOutcome::Completed, 3_500, Some("hello alice"));

        let needs_you: HashSet<&str> = ["term-1"].into_iter().collect();

        // Default: exclude guests.
        let view = log
            .list(false, None, None, LIST_PAGE_MAX_BYTES, &needs_you)
            .unwrap();
        assert_eq!(view.entries.len(), 2);
        assert_eq!(view.open, 2);
        assert_eq!(view.unread, 0);
        assert_eq!(view.next_before_id, None);
        // Newest first: id2 then id1. Only oldest open (id1) has needs_you=true.
        assert_eq!(view.entries[0].entry.id, id2);
        assert!(!view.entries[0].needs_you);
        assert_eq!(view.entries[1].entry.id, id1);
        assert!(view.entries[1].needs_you);
        assert_eq!(log.needs_you_projection(&needs_you), vec!["term-1"]);

        // Include guests: guest entry appears newest first and counts toward unread.
        let view_all = log
            .list(true, None, None, LIST_PAGE_MAX_BYTES, &needs_you)
            .unwrap();
        assert_eq!(view_all.entries.len(), 3);
        assert_eq!(view_all.entries[0].entry.id, id_guest);
        assert_eq!(view_all.open, 2);
        assert_eq!(view_all.unread, 1);

        // Pagination with before_id and limit; the cursor names the next page.
        let page2 = log
            .list(
                true,
                Some(1),
                Some(&id_guest),
                LIST_PAGE_MAX_BYTES,
                &needs_you,
            )
            .unwrap();
        assert_eq!(page2.entries.len(), 1);
        assert_eq!(page2.entries[0].entry.id, id2);
        assert_eq!(page2.next_before_id.as_deref(), Some(id2.as_str()));
        let page3 = log
            .list(true, Some(1), Some(&id2), LIST_PAGE_MAX_BYTES, &needs_you)
            .unwrap();
        assert_eq!(page3.entries[0].entry.id, id1);
        assert_eq!(page3.next_before_id, None);

        // A cursor that is not a listed entry is an error, not an empty last
        // page: evicted or expired ids, and guest ids when guests are hidden.
        for cursor in ["missing-id", id_guest.as_str()] {
            assert_eq!(
                log.list(
                    false,
                    Some(1),
                    Some(cursor),
                    LIST_PAGE_MAX_BYTES,
                    &needs_you
                ),
                Err("before_id is not an entry in this list"),
                "{cursor}"
            );
        }
    }

    #[test]
    fn list_pages_stay_under_the_bridge_response_cap() {
        // Worst case: every entry at the text and reply caps, made of a
        // character JSON escapes to six bytes.
        let mut log = PromptLog::default();
        let text = "\u{1}".repeat(MAX_TEXT_BYTES);
        let reply = "\u{1}".repeat(MAX_REPLY_BYTES);
        for i in 0..MAX_ENTRIES {
            let id = chat(
                &mut log,
                1_000 + i as u64,
                &format!("term-{i}"),
                PromptLogAuthor::Owner,
                &text,
                false,
            );
            assert!(log.complete_turn(
                &format!("term-{i}"),
                TurnOutcome::Completed,
                2_000 + i as u64,
                Some(&reply),
            ));
            assert_eq!(state_of(&log, &id), Some(PromptLogState::Replied));
        }

        let mut seen = HashSet::new();
        let mut before_id: Option<String> = None;
        let mut pages = 0;
        loop {
            let view = log
                .list(
                    false,
                    Some(MAX_ENTRIES as u32),
                    before_id.as_deref(),
                    LIST_PAGE_MAX_BYTES,
                    &HashSet::new(),
                )
                .unwrap();
            let response = crate::api::schema::ResponseResult::PromptLogList {
                entries: view.entries.clone(),
                open: view.open,
                unread: view.unread,
                revision: view.revision,
                next_before_id: view.next_before_id.clone(),
            };
            let encoded = serde_json::to_vec(&crate::api::schema::SuccessResponse {
                id: "page".into(),
                result: response,
            })
            .unwrap();
            assert!(
                encoded.len() < crate::api::FEDERATION_MAX_RESPONSE_BYTES,
                "page of {} entries is {} bytes",
                view.entries.len(),
                encoded.len()
            );
            assert!(!view.entries.is_empty());
            for listed in &view.entries {
                assert!(seen.insert(listed.entry.id.clone()), "entry listed twice");
            }
            pages += 1;
            match view.next_before_id {
                Some(next) => before_id = Some(next),
                None => break,
            }
        }
        assert!(pages > 1);
        assert_eq!(seen.len(), MAX_ENTRIES);
    }

    #[test]
    fn mark_read_by_ids_and_all_only_affects_finished_entries() {
        let mut log = PromptLog::default();
        let open_id = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "open",
            false,
        );
        let done_1 = chat(
            &mut log,
            2_000,
            "term-2",
            PromptLogAuthor::Owner,
            "done 1",
            false,
        );
        log.complete_turn("term-2", TurnOutcome::Completed, 2_500, None);
        let done_2 = chat(
            &mut log,
            3_000,
            "term-3",
            PromptLogAuthor::Owner,
            "done 2",
            false,
        );
        log.mark_terminal_gone("term-3", 3_500);

        // Trying to mark open_id read does nothing; done_1 becomes read.
        let (marked, _) = log.mark_read(Some(&[open_id.clone(), done_1.clone()]), false, 4_000);
        assert_eq!(marked, 1);
        assert!(!log.entries()[0].read);
        assert!(log.entries()[1].read);
        assert!(!log.entries()[2].read);

        // Mark all marks done_2 only.
        let (marked_all, _) = log.mark_read(None, true, 4_100);
        assert_eq!(marked_all, 1);
        assert!(!log.entries()[0].read);
        assert!(log.entries()[2].read);
        assert_eq!(done_2, log.entries()[2].id);

        // Repeat mark_read all is a no-op (marked=0, revision unchanged).
        let rev = log.revision();
        let (marked_again, rev_after) = log.mark_read(None, true, 4_200);
        assert_eq!(marked_again, 0);
        assert_eq!(rev, rev_after);
    }

    #[test]
    fn persist_round_trip_with_lock_and_owner_only_permissions() {
        let dir = temp_dir("round-trip");
        let mut log = PromptLog::default();
        chat(
            &mut log,
            5_000,
            "term-1",
            PromptLogAuthor::Owner,
            "persist me",
            false,
        );
        let snap = log.dirty_snapshot().expect("dirty snapshot");
        // Taking a snapshot does not mark it saved; only a committed write does.
        assert!(log.is_dirty());
        save_snapshot_in(&dir, &snap).unwrap();
        log.mark_saved(snap.revision());
        assert!(!log.is_dirty());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(store_path_in(&dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Saving again replaces the file in place.
        chat(
            &mut log,
            5_100,
            "term-2",
            PromptLogAuthor::Owner,
            "again",
            false,
        );
        save_snapshot_in(&dir, &log.dirty_snapshot().expect("dirty")).unwrap();
        assert!(!dir.join("prompt-log.json.tmp").exists());

        let loaded = load_in(&dir, 6_000);
        assert_eq!(loaded.revision(), log.revision());
        assert_eq!(loaded.entries(), log.entries());
        assert!(!loaded.is_dirty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_cold_start_retires_open_entries_so_the_next_prompt_gets_its_own_reply() {
        let dir = temp_dir("cold-start");
        let mut log = PromptLog::default();
        // Saved while one agent was busy with an unlogged turn (so the prompt
        // queued) and another ran a logged prompt.
        let stale = chat(&mut log, 1_000, "term-1", PromptLogAuthor::Owner, "q", true);
        let running = chat(
            &mut log,
            1_100,
            "term-2",
            PromptLogAuthor::Owner,
            "w",
            false,
        );
        assert_eq!(state_of(&log, &stale), Some(PromptLogState::Queued));
        assert_eq!(state_of(&log, &running), Some(PromptLogState::Working));
        save_snapshot_in(&dir, &log.dirty_snapshot().expect("dirty")).unwrap();

        // A live handoff loads them as saved: its agents keep running.
        let handed_off = load_in(&dir, 2_000);
        assert_eq!(state_of(&handed_off, &stale), Some(PromptLogState::Queued));
        assert_eq!(
            state_of(&handed_off, &running),
            Some(PromptLogState::Working)
        );
        assert!(!handed_off.is_dirty());

        // A cold start retires them. The restarted agent is idle: the next
        // prompt runs at once and its completion stores its own reply.
        let mut log = load_in(&dir, 2_000);
        let retired = log.mark_open_entries_gone(2_000);
        let next = chat(
            &mut log,
            3_000,
            "term-1",
            PromptLogAuthor::Owner,
            "n",
            false,
        );
        assert_eq!(state_of(&log, &next), Some(PromptLogState::Working));
        assert!(log.complete_turn("term-1", TurnOutcome::Completed, 3_100, Some("n done")));
        let entry = log.entries().iter().find(|entry| entry.id == next).unwrap();
        assert_eq!(entry.state, PromptLogState::Replied);
        assert_eq!(entry.reply.as_deref(), Some("n done"));
        assert!(retired);
        assert_eq!(state_of(&log, &stale), Some(PromptLogState::Gone));
        assert_eq!(state_of(&log, &running), Some(PromptLogState::Gone));
        // A prompt typed in the other agent is logged again.
        assert!(log
            .record_terminal_prompt(3_200, "w1:p2".into(), "term-2".into(), None, None, None)
            .is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_write_keeps_the_log_dirty() {
        let dir = temp_dir("failed-write");
        // The store path is a directory, so the replace step fails.
        std::fs::create_dir_all(store_path_in(&dir).join("blocker")).unwrap();
        let mut log = PromptLog::default();
        chat(
            &mut log,
            5_000,
            "term-1",
            PromptLogAuthor::Owner,
            "keep me",
            false,
        );
        let snap = log.dirty_snapshot().expect("dirty snapshot");
        assert!(save_snapshot_in(&dir, &snap).is_err());
        assert!(log.is_dirty());
        assert!(log.dirty_snapshot().is_some());
        assert!(!dir.join("prompt-log.json.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
