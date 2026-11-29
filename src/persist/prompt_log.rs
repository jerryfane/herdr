//! Persistent prompt log store (`~/.config/herdr/prompt-log.json`).
//!
//! Records owner and guest prompts sent to agents, tracks their reply state by
//! stable `terminal_id` and order (surviving restarts, restores, and live
//! handoffs), and persists off the main loop using a `.prompt-log.lock` sidecar
//! and atomic owner-only writes (mirroring [`crate::persist::gram`]).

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

/// Result of querying `PromptLog::list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PromptLogListView {
    pub entries: Vec<PromptLogListEntry>,
    pub open: u32,
    pub unread: u32,
    pub revision: u64,
}

/// In-memory prompt log owned by `AppState`. Pure data; disk I/O happens only
/// through [`load`] on boot and [`save_snapshot`] on a background thread.
#[derive(Debug, Clone, Default)]
pub struct PromptLog {
    /// Stored oldest-first.
    entries: Vec<PromptLogEntry>,
    revision: u64,
    dirty: bool,
}

impl PromptLog {
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    #[cfg(test)]
    pub fn entries(&self) -> &[PromptLogEntry] {
        &self.entries
    }

    pub(crate) fn dirty_snapshot(&self) -> Option<PromptLogSnapshot> {
        if !self.dirty {
            return None;
        }
        Some(PromptLogSnapshot {
            revision: self.revision,
            entries: self.entries.clone(),
        })
    }

    pub(crate) fn clear_dirty(&mut self) {
        self.dirty = false;
    }

    pub(crate) fn take_dirty_snapshot(&mut self) -> Option<PromptLogSnapshot> {
        let snapshot = self.dirty_snapshot()?;
        self.clear_dirty();
        Some(snapshot)
    }

    /// True if `terminal_id` has an open (`queued` or `working`) entry.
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

    /// Record a prompt sent via `agent.prompt` (owner `input_source: app` or guest).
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
        let state = if agent_was_working || self.has_working(&terminal_id) {
            PromptLogState::Queued
        } else {
            PromptLogState::Working
        };
        let (truncated_text, text_truncated) = truncate_text(text);
        let id = new_id(now_ms);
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
        self.bump(now_ms);
        id
    }

    /// Record a prompt typed by the owner in a terminal (`Idle -> Working` with
    /// `TurnOrigin::Mine` and no waiting chat entry for `terminal_id`).
    /// Returns the new entry id if one was created, or `None` if an open chat
    /// entry already owns this turn.
    pub fn record_terminal_prompt(
        &mut self,
        now_ms: u64,
        pane_id: String,
        terminal_id: String,
        agent: Option<String>,
        agent_name: Option<String>,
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

    /// Complete the oldest `working` entry for `terminal_id` and promote the
    /// next `queued` entry (if any) to `working`. Returns true if any entry changed.
    pub fn complete_turn(
        &mut self,
        terminal_id: &str,
        outcome: TurnOutcome,
        completed_unix_ms: u64,
        message: Option<&str>,
    ) -> bool {
        let Some(working_idx) = self.entries.iter().position(|entry| {
            entry.terminal_id == terminal_id && entry.state == PromptLogState::Working
        }) else {
            return false;
        };
        let next_state = match outcome {
            TurnOutcome::Aborted => PromptLogState::Stopped,
            TurnOutcome::Completed => PromptLogState::Replied,
        };
        let reply = message
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(truncate_reply);
        if let Some(entry) = self.entries.get_mut(working_idx) {
            entry.state = next_state;
            entry.replied_unix_ms = Some(completed_unix_ms);
            entry.reply = reply;
        }
        if let Some(queued) = self
            .entries
            .iter_mut()
            .find(|entry| entry.terminal_id == terminal_id && entry.state == PromptLogState::Queued)
        {
            queued.state = PromptLogState::Working;
        }
        self.bump(completed_unix_ms);
        true
    }

    /// Mark all open (`working` / `queued`) entries for `terminal_id` as `gone`
    /// when the agent exits or the pane closes. Returns true if any entry changed.
    pub fn mark_terminal_gone(&mut self, terminal_id: &str, now_ms: u64) -> bool {
        let mut changed = false;
        for entry in &mut self.entries {
            if entry.terminal_id == terminal_id && entry.state.is_open() {
                entry.state = PromptLogState::Gone;
                changed = true;
            }
        }
        if changed {
            self.bump(now_ms);
        }
        changed
    }

    /// Cache resolved transcript text into a terminal-authored entry whose
    /// `text` is still `None`. Returns true if updated.
    pub fn fill_text(&mut self, entry_id: &str, text: &str, now_ms: u64) -> bool {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return false;
        }
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.id == entry_id && entry.text.is_none())
        else {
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
                if !entry.state.is_open() && !entry.read {
                    entry.read = true;
                    marked = marked.saturating_add(1);
                }
            }
        } else if let Some(ids) = ids {
            let wanted: HashSet<&str> = ids.iter().map(String::as_str).collect();
            for entry in &mut self.entries {
                if wanted.contains(entry.id.as_str()) && !entry.state.is_open() && !entry.read {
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

    /// Build a newest-first page for `prompt_log.list`.
    /// `needs_you_terminals` contains the `terminal_id`s whose live pane is
    /// currently blocked or has `input_pending`.
    pub(crate) fn list(
        &self,
        include_guests: bool,
        limit: Option<u32>,
        before_id: Option<&str>,
        needs_you_terminals: &HashSet<&str>,
    ) -> PromptLogListView {
        // Identify the oldest open entry per terminal_id (among visible entries).
        let mut oldest_open_by_terminal: HashMap<&str, &str> = HashMap::new();
        let mut open: u32 = 0;
        let mut unread: u32 = 0;

        for entry in &self.entries {
            if !include_guests && entry.author == PromptLogAuthor::Guest {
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

        let mut entries = Vec::new();
        let mut past_cursor = before_id.is_none();

        for entry in self.entries.iter().rev() {
            if !include_guests && entry.author == PromptLogAuthor::Guest {
                continue;
            }
            if !past_cursor {
                if before_id == Some(entry.id.as_str()) {
                    past_cursor = true;
                }
                continue;
            }
            if entries.len() >= max_entries {
                break;
            }
            let is_oldest_open = oldest_open_by_terminal
                .get(entry.terminal_id.as_str())
                .is_some_and(|oldest_id| *oldest_id == entry.id.as_str());
            let needs_you =
                is_oldest_open && needs_you_terminals.contains(entry.terminal_id.as_str());
            entries.push(PromptLogListEntry {
                entry: entry.clone(),
                needs_you,
            });
        }

        PromptLogListView {
            entries,
            open,
            unread,
            revision: self.revision,
        }
    }

    /// Return `(entry_id, terminal_id, created_unix_ms)` for terminal entries
    /// whose `text` is still `None`, newest first.
    pub(crate) fn unresolved_terminal_entries(&self) -> Vec<(String, String, u64)> {
        self.entries
            .iter()
            .rev()
            .filter(|entry| entry.via == PromptLogVia::Terminal && entry.text.is_none())
            .map(|entry| {
                (
                    entry.id.clone(),
                    entry.terminal_id.clone(),
                    entry.created_unix_ms,
                )
            })
            .collect()
    }

    fn bump(&mut self, now_ms: u64) {
        normalize(&mut self.entries, now_ms);
        self.revision = self.revision.saturating_add(1);
        self.dirty = true;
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

fn normalize(entries: &mut Vec<PromptLogEntry>, now_ms: u64) {
    let cutoff = now_ms.saturating_sub(MAX_AGE_MS);
    entries.retain(|entry| entry.created_unix_ms >= cutoff);
    if entries.len() > MAX_ENTRIES {
        let excess = entries.len() - MAX_ENTRIES;
        entries.drain(0..excess);
    }
}

fn config_base() -> PathBuf {
    crate::config::config_dir()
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

/// Load the prompt log from `~/.config/herdr/prompt-log.json` leniently.
pub fn load(now_ms: u64) -> PromptLog {
    load_in(&config_base(), now_ms)
}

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
    let mut parsed: PromptLogFile = match serde_json::from_str(&content) {
        Ok(parsed) => parsed,
        Err(err) => {
            warn!(path = %path.display(), err = %err, "failed to parse prompt log; starting empty");
            return PromptLog::default();
        }
    };
    normalize(&mut parsed.entries, now_ms);
    PromptLog {
        entries: parsed.entries,
        revision: parsed.revision,
        dirty: false,
    }
}

/// Persist a snapshot to `~/.config/herdr/prompt-log.json` under the lock
/// sidecar with an atomic owner-only write.
pub(crate) fn save_snapshot(snapshot: &PromptLogSnapshot) -> std::io::Result<()> {
    save_snapshot_in(&config_base(), snapshot)
}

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

    #[test]
    fn record_chat_queued_vs_working_and_turn_completion() {
        let mut log = PromptLog::default();
        let id1 = log.record_chat_prompt(
            1_000,
            "w1:p1".into(),
            "term-1".into(),
            Some("omp".into()),
            Some("jarvis".into()),
            PromptLogAuthor::Owner,
            None,
            "first prompt",
            false,
        );
        let id2 = log.record_chat_prompt(
            2_000,
            "w1:p1".into(),
            "term-1".into(),
            Some("omp".into()),
            Some("jarvis".into()),
            PromptLogAuthor::Owner,
            None,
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
    fn terminal_typing_creates_textless_entry_and_skips_when_chat_waiting() {
        let mut log = PromptLog::default();
        let term_id = log
            .record_terminal_prompt(
                1_000,
                "w1:p1".into(),
                "term-1".into(),
                Some("omp".into()),
                Some("jarvis".into()),
            )
            .expect("terminal entry created");
        assert_eq!(log.entries().len(), 1);
        assert_eq!(log.entries()[0].via, PromptLogVia::Terminal);
        assert_eq!(log.entries()[0].text, None);
        assert!(!log.entries()[0].text_truncated);
        assert_eq!(log.entries()[0].state, PromptLogState::Working);

        // Filling text from transcript caches it and bumps revision.
        let rev_before = log.revision();
        assert!(log.fill_text(&term_id, "fix the bug", 1_500));
        assert_eq!(log.entries()[0].text.as_deref(), Some("fix the bug"));
        assert!(log.revision() > rev_before);

        // Second fill is a no-op once text is cached.
        assert!(!log.fill_text(&term_id, "other", 1_600));

        // If a chat entry is already open for a terminal, terminal typing does not create a duplicate.
        log.record_chat_prompt(
            2_000,
            "w1:p2".into(),
            "term-2".into(),
            Some("claude".into()),
            None,
            PromptLogAuthor::Owner,
            None,
            "chat prompt",
            false,
        );
        assert!(log
            .record_terminal_prompt(
                2_100,
                "w1:p2".into(),
                "term-2".into(),
                Some("claude".into()),
                None,
            )
            .is_none());
    }

    #[test]
    fn exit_marks_open_entries_gone_and_leaves_finished_entries_intact() {
        let mut log = PromptLog::default();
        log.record_chat_prompt(
            1_000,
            "w1:p1".into(),
            "term-1".into(),
            Some("omp".into()),
            None,
            PromptLogAuthor::Owner,
            None,
            "done one",
            false,
        );
        log.complete_turn("term-1", TurnOutcome::Completed, 1_500, Some("ok"));
        log.record_chat_prompt(
            2_000,
            "w1:p1".into(),
            "term-1".into(),
            Some("omp".into()),
            None,
            PromptLogAuthor::Owner,
            None,
            "working one",
            false,
        );
        log.record_chat_prompt(
            2_100,
            "w1:p1".into(),
            "term-1".into(),
            Some("omp".into()),
            None,
            PromptLogAuthor::Owner,
            None,
            "queued one",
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
        log.record_chat_prompt(
            base_ms - MAX_AGE_MS - 10_000,
            "w1:p1".into(),
            "term-old".into(),
            None,
            None,
            PromptLogAuthor::Owner,
            None,
            "ancient",
            false,
        );
        assert_eq!(log.entries().len(), 1);

        // Long UTF-8 text (> 4 KiB) is truncated cleanly on a char boundary.
        let long_text = "é".repeat(MAX_TEXT_BYTES); // 2 bytes each -> 8 KiB
        log.record_chat_prompt(
            base_ms,
            "w1:p1".into(),
            "term-long".into(),
            None,
            None,
            PromptLogAuthor::Owner,
            None,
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
            log.record_chat_prompt(
                base_ms + 10 + i as u64,
                "w1:p1".into(),
                format!("term-{i}"),
                None,
                None,
                PromptLogAuthor::Owner,
                None,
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
    fn list_filters_guests_computes_needs_you_and_paginates() {
        let mut log = PromptLog::default();
        let id1 = log.record_chat_prompt(
            1_000,
            "w1:p1".into(),
            "term-1".into(),
            Some("omp".into()),
            Some("jarvis".into()),
            PromptLogAuthor::Owner,
            None,
            "owner 1",
            false,
        );
        let id2 = log.record_chat_prompt(
            2_000,
            "w1:p1".into(),
            "term-1".into(),
            Some("omp".into()),
            Some("jarvis".into()),
            PromptLogAuthor::Owner,
            None,
            "owner 2 queued",
            true,
        );
        let id_guest = log.record_chat_prompt(
            3_000,
            "w1:p2".into(),
            "term-2".into(),
            Some("claude".into()),
            Some("bob".into()),
            PromptLogAuthor::Guest,
            Some(PromptLogGuest {
                id: "g-1".into(),
                name: "alice".into(),
            }),
            "guest hi",
            false,
        );
        log.complete_turn("term-2", TurnOutcome::Completed, 3_500, Some("hello alice"));

        let needs_you: HashSet<&str> = ["term-1"].into_iter().collect();

        // Default: exclude guests.
        let view = log.list(false, None, None, &needs_you);
        assert_eq!(view.entries.len(), 2);
        assert_eq!(view.open, 2);
        assert_eq!(view.unread, 0);
        // Newest first: id2 then id1. Only oldest open (id1) has needs_you=true.
        assert_eq!(view.entries[0].entry.id, id2);
        assert!(!view.entries[0].needs_you);
        assert_eq!(view.entries[1].entry.id, id1);
        assert!(view.entries[1].needs_you);

        // Include guests: guest entry appears newest first and counts toward unread.
        let view_all = log.list(true, None, None, &needs_you);
        assert_eq!(view_all.entries.len(), 3);
        assert_eq!(view_all.entries[0].entry.id, id_guest);
        assert_eq!(view_all.open, 2);
        assert_eq!(view_all.unread, 1);

        // Pagination with before_id and limit.
        let page2 = log.list(true, Some(1), Some(&id_guest), &needs_you);
        assert_eq!(page2.entries.len(), 1);
        assert_eq!(page2.entries[0].entry.id, id2);
    }

    #[test]
    fn mark_read_by_ids_and_all_only_affects_finished_entries() {
        let mut log = PromptLog::default();
        let open_id = log.record_chat_prompt(
            1_000,
            "w1:p1".into(),
            "term-1".into(),
            None,
            None,
            PromptLogAuthor::Owner,
            None,
            "still working",
            false,
        );
        let done_1 = log.record_chat_prompt(
            2_000,
            "w1:p2".into(),
            "term-2".into(),
            None,
            None,
            PromptLogAuthor::Owner,
            None,
            "done 1",
            false,
        );
        log.complete_turn("term-2", TurnOutcome::Completed, 2_500, None);
        let done_2 = log.record_chat_prompt(
            3_000,
            "w1:p3".into(),
            "term-3".into(),
            None,
            None,
            PromptLogAuthor::Owner,
            None,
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
        let dir = std::env::temp_dir().join(format!(
            "herdr-prompt-log-test-{}-{}",
            std::process::id(),
            new_id(5_000)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut log = PromptLog::default();
        log.record_chat_prompt(
            5_000,
            "w1:p1".into(),
            "term-1".into(),
            Some("omp".into()),
            Some("jarvis".into()),
            PromptLogAuthor::Owner,
            None,
            "persist me",
            false,
        );
        let snap = log.take_dirty_snapshot().expect("dirty snapshot");
        assert!(!log.is_dirty());
        save_snapshot_in(&dir, &snap).unwrap();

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

        let loaded = load_in(&dir, 6_000);
        assert_eq!(loaded.revision(), log.revision());
        assert_eq!(loaded.entries(), log.entries());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
