//! Persistent prompt log store (`prompt-log.json` in the session data dir).
//!
//! Records owner and guest prompts sent to agents, tracks their reply state by
//! stable `terminal_id` and order (surviving restarts, restores, and live
//! handoffs), and persists off the main loop using a `.prompt-log.lock` sidecar
//! and atomic owner-only writes (mirroring [`crate::persist::gram`]).
//!
//! The store lives next to `session.json` ([`crate::session::data_dir`]), so a
//! named session keeps its own log.

use std::collections::{HashMap, HashSet, VecDeque};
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
/// Consumption report request ids remembered to recognise a transport retry.
const RECENT_REPORT_IDS: usize = 64;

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
    /// Entries an integration reported entering the conversation
    /// ([`Self::advance_consumed`]), by entry id: a later report with the same
    /// text names the next such prompt.
    consumed_reports: HashMap<String, ConsumedReport>,
    /// Request ids of the latest consumption reports, matched or not, oldest
    /// first: a report repeating one is a transport retry. Kept apart from the
    /// entries so a retry stays one after its prompt is removed (failed Enter).
    recent_report_ids: VecDeque<String>,
    new_terminal_entries: Vec<NewTerminalEntry>,
    /// When the oldest entry passes [`MAX_AGE_MS`].
    next_expiry_unix_ms: Option<u64>,
}

/// An integration's report that a logged prompt entered the conversation.
#[derive(Debug, Clone)]
struct ConsumedReport {
    /// Not applied yet: the Enter of this prompt, or of one ahead of it on its
    /// terminal, is not acknowledged ([`PromptLog::apply_parked_reports`]).
    parked: bool,
    /// The reply the report carries for the prompts ahead, kept while parked.
    reply: Option<String>,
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
    /// An owner prompt marks every earlier entry on the terminal read at once
    /// ([`Self::mark_terminal_read`]), and they stay read if this Enter fails;
    /// a guest prompt leaves the owner's read state alone.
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
        if author == PromptLogAuthor::Owner && self.mark_terminal_read(&terminal_id) {
            self.bump(now_ms);
        }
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
    /// prompt becomes visible; a failed one is removed, with any consumption
    /// report naming it. Either way, a queued entry with nothing left ahead of
    /// it takes the turn ([`Self::advance_ready`]), and the consumption
    /// reports this Enter held back apply ([`Self::apply_parked_reports`]).
    /// Returns true if the visible log changed.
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
                self.apply_parked_reports(&terminal_id, now_ms);
            }
            self.bump(now_ms);
            return true;
        }
        self.queued_behind_log.remove(entry_id);
        self.consumed_reports.remove(entry_id);
        let Some(idx) = self.entries.iter().position(|entry| entry.id == entry_id) else {
            return false;
        };
        let removed = self.entries.remove(idx);
        self.refresh_expiry();
        let promoted = self.advance_ready(&removed.terminal_id);
        let applied = self.apply_parked_reports(&removed.terminal_id, now_ms);
        if !promoted && !applied {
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
    /// Like an owner chat prompt, it marks the earlier entries read.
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
        self.mark_terminal_read(&terminal_id);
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

    /// Mark every entry on `terminal_id` read, open ones included so they do
    /// not count as new replies once they finish: the owner just sent this
    /// agent a new prompt, so they read what came before it. Returns true if
    /// a listed (acknowledged) entry changed; the caller bumps the revision.
    fn mark_terminal_read(&mut self, terminal_id: &str) -> bool {
        let mut changed = false;
        for entry in &mut self.entries {
            if entry.terminal_id == terminal_id && !entry.read {
                entry.read = true;
                changed |= !self.pending.contains(&entry.id);
            }
        }
        changed
    }

    /// Complete the run the agent just finished on `terminal_id`.
    ///
    /// The run consumed every acknowledged open entry on the terminal: the
    /// `working` one and each `queued` prompt whose Enter reached the agent
    /// while it worked. Agents take such prompts into the running turn and go
    /// idle once, after answering all of them, so they all get the outcome. The
    /// reply goes to the newest, the prompt the run's final message answers;
    /// the older ones finish without one. This holds for an unlogged run too
    /// (e.g. one typed in the terminal): prompts queued behind it were its
    /// input as well. A pending entry (Enter not acknowledged yet) was not
    /// consumed and keeps its place, unless the integration reported it or a
    /// later prompt entering the run: the run then took it, and the parked
    /// reports up to that prompt apply first, so each reply lands on the
    /// prompt it answered (an Enter failing afterwards still removes its
    /// entry). With nothing `working` left, every remaining `queued` entry is
    /// recorded as behind the log only, and the oldest takes the next turn
    /// through [`Self::advance_ready`] once its Enter is acknowledged (or, if
    /// its Enter fails, the next entry's). Returns true if any entry changed.
    pub fn complete_turn(
        &mut self,
        terminal_id: &str,
        outcome: TurnOutcome,
        completed_unix_ms: u64,
        message: Option<&str>,
    ) -> bool {
        let state = match outcome {
            TurnOutcome::Aborted => PromptLogState::Stopped,
            TurnOutcome::Completed => PromptLogState::Replied,
        };
        // Waiting for the Enter would let this completion answer the prompts
        // ahead of the reported one with the run's final message.
        let reported_through = self.entries.iter().rposition(|entry| {
            entry.terminal_id == terminal_id
                && self
                    .consumed_reports
                    .get(&entry.id)
                    .is_some_and(|report| report.parked)
        });
        let mut changed = false;
        if let Some(last) = reported_through {
            for idx in 0..=last {
                let entry = &self.entries[idx];
                if entry.terminal_id != terminal_id {
                    continue;
                }
                let Some(report) = self
                    .consumed_reports
                    .get_mut(&entry.id)
                    .filter(|report| report.parked)
                else {
                    continue;
                };
                report.parked = false;
                let reply = report.reply.take();
                changed |= self.take_into_run(terminal_id, idx, reply, completed_unix_ms);
            }
        }
        let mut newest_closed = None;
        for (idx, entry) in self.entries.iter_mut().enumerate() {
            if entry.terminal_id == terminal_id
                && entry.state.is_open()
                && (!self.pending.contains(&entry.id)
                    || reported_through.is_some_and(|last| idx <= last))
            {
                entry.state = state;
                entry.replied_unix_ms = Some(completed_unix_ms);
                entry.reply = None;
                self.queued_behind_log.remove(&entry.id);
                newest_closed = Some(idx);
            }
        }
        if let Some(idx) = newest_closed {
            self.entries[idx].reply = message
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

    /// The agent on `terminal_id` took a user prompt into the run it is
    /// working on (its integration reports each user message entering the
    /// conversation, e.g. omp steering and follow-up input). `request_id` is
    /// the report's request id: one repeating the id of a recent report
    /// ([`RECENT_REPORT_IDS`]) is a transport retry and changes nothing, even
    /// if the first one matched no prompt or its prompt is gone.
    ///
    /// The prompt is the oldest open entry no earlier report named whose
    /// submitted text matches `text` ([`prompt_text_matches`]), or without
    /// `text` the oldest such `queued` entry, so prompts with the same text are
    /// taken in order. The report can arrive before the prompt's submission
    /// settles: it applies once the Enter of the prompt and of every prompt
    /// ahead of it was acknowledged ([`Self::apply_parked_reports`]), and is
    /// dropped with a prompt whose Enter failed ([`Self::settle_chat_prompt`]).
    /// Applied to a `queued` prompt, every open entry ahead of it was answered
    /// by the run so far: they become `replied`, the newest of them with
    /// `reply`, and the prompt becomes `working`. A prompt already `working`
    /// (the one the run started with) and text no entry has (typed in the
    /// terminal) change nothing; [`Self::complete_turn`] still closes what the
    /// run consumed. Returns true if any entry changed.
    pub fn advance_consumed(
        &mut self,
        terminal_id: &str,
        request_id: &str,
        text: Option<&str>,
        reply: Option<&str>,
        now_ms: u64,
    ) -> bool {
        if self.recent_report_ids.iter().any(|id| id == request_id) {
            return false;
        }
        if self.recent_report_ids.len() == RECENT_REPORT_IDS {
            self.recent_report_ids.pop_front();
        }
        self.recent_report_ids.push_back(request_id.to_owned());
        let reported = text
            .map(collapse_whitespace)
            .filter(|text| !text.is_empty());
        let Some(target) = self
            .entries
            .iter()
            .find(|entry| {
                entry.terminal_id == terminal_id
                    && entry.state.is_open()
                    && !self.consumed_reports.contains_key(&entry.id)
                    && match reported.as_deref() {
                        Some(reported) => prompt_text_matches(entry, reported),
                        None => entry.state == PromptLogState::Queued,
                    }
            })
            .map(|entry| entry.id.clone())
        else {
            return false;
        };
        self.consumed_reports.insert(
            target,
            ConsumedReport {
                parked: true,
                reply: reply
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .map(truncate_reply),
            },
        );
        if !self.apply_parked_reports(terminal_id, now_ms) {
            return false;
        }
        self.bump(now_ms);
        true
    }

    /// Apply the consumption reports parked on `terminal_id`'s entries, oldest
    /// prompt first, up to the first entry whose Enter is not acknowledged: a
    /// report waits until its prompt and every prompt ahead of it settled, as
    /// the agent receives them in that order. Returns true if any entry
    /// changed; the caller bumps the revision.
    fn apply_parked_reports(&mut self, terminal_id: &str, now_ms: u64) -> bool {
        let mut changed = false;
        for idx in 0..self.entries.len() {
            let entry = &self.entries[idx];
            if entry.terminal_id != terminal_id {
                continue;
            }
            if self.pending.contains(&entry.id) {
                break;
            }
            let Some(report) = self
                .consumed_reports
                .get_mut(&entry.id)
                .filter(|report| report.parked)
            else {
                continue;
            };
            report.parked = false;
            let reply = report.reply.take();
            changed |= self.take_into_run(terminal_id, idx, reply, now_ms);
        }
        changed
    }

    /// The prompt at `target` entered the running turn. If it is `queued`, the
    /// open entries ahead of it on `terminal_id`, all acknowledged
    /// ([`Self::apply_parked_reports`]), were answered: they become `replied`,
    /// the newest with `reply`, and the prompt becomes `working`. Returns true
    /// if it was `queued`.
    fn take_into_run(
        &mut self,
        terminal_id: &str,
        target: usize,
        reply: Option<String>,
        now_ms: u64,
    ) -> bool {
        if self.entries[target].state != PromptLogState::Queued {
            return false;
        }
        let mut newest_closed = None;
        for (idx, entry) in self.entries[..target].iter_mut().enumerate() {
            if entry.terminal_id == terminal_id && entry.state.is_open() {
                entry.state = PromptLogState::Replied;
                entry.replied_unix_ms = Some(now_ms);
                entry.reply = None;
                self.queued_behind_log.remove(&entry.id);
                newest_closed = Some(idx);
            }
        }
        if let Some(idx) = newest_closed {
            self.entries[idx].reply = reply;
        }
        let promoted = &mut self.entries[target];
        promoted.state = PromptLogState::Working;
        self.queued_behind_log.remove(&promoted.id);
        true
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
            || !self.consumed_reports.is_empty()
            || !self.new_terminal_entries.is_empty()
        {
            let ids: HashSet<&str> = self.entries.iter().map(|entry| entry.id.as_str()).collect();
            self.pending.retain(|id| ids.contains(id.as_str()));
            self.queued_behind_log
                .retain(|id| ids.contains(id.as_str()));
            self.consumed_reports
                .retain(|id, _| ids.contains(id.as_str()));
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

/// `text` with every whitespace run collapsed to one space and the ends
/// trimmed, so a prompt compares equal however the agent re-wrapped it.
fn collapse_whitespace(text: &str) -> String {
    let mut collapsed = String::with_capacity(text.len());
    for word in text.split_whitespace() {
        if !collapsed.is_empty() {
            collapsed.push(' ');
        }
        collapsed.push_str(word);
    }
    collapsed
}

/// Whether `reported` (a user message an integration saw enter the
/// conversation, whitespace-collapsed) is the prompt `entry` logged, compared
/// with the text Herdr submitted: a guest prompt reaches the agent behind the
/// guest's label (`crate::guest::store::guest_label`), which the log does
/// not show. A stored text truncated at [`MAX_TEXT_BYTES`] matches as a prefix.
fn prompt_text_matches(entry: &PromptLogEntry, reported: &str) -> bool {
    let Some(text) = entry.text.as_deref() else {
        return false;
    };
    if text.trim().is_empty() {
        return false;
    }
    let submitted = match (entry.author, entry.guest.as_ref()) {
        (PromptLogAuthor::Owner, _) => collapse_whitespace(text),
        #[cfg(unix)]
        (PromptLogAuthor::Guest, Some(guest)) => {
            let mut labelled = crate::guest::store::guest_label(&guest.name);
            labelled.push_str(text);
            collapse_whitespace(&labelled)
        }
        // Herdr serves guests only on unix; elsewhere no report names a guest prompt.
        #[cfg(not(unix))]
        (PromptLogAuthor::Guest, Some(_)) => return false,
        (PromptLogAuthor::Guest, None) => return false,
    };
    if entry.text_truncated {
        reported.starts_with(&submitted)
    } else {
        reported == submitted
    }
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
/// a cold start retires them ([`PromptLog::mark_open_entries_gone`]). The
/// consumption reports are not saved; a `working` entry loads as named by
/// one, as its run took it in, so the next report with the same text names
/// the next such prompt ([`PromptLog::advance_consumed`]).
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
    for entry in &log.entries {
        if entry.state == PromptLogState::Working {
            log.consumed_reports.insert(
                entry.id.clone(),
                ConsumedReport {
                    parked: false,
                    reply: None,
                },
            );
        }
    }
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

    fn reply_of(log: &PromptLog, id: &str) -> Option<(PromptLogState, Option<String>)> {
        log.entries()
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| (entry.state, entry.reply.clone()))
    }

    /// A consumption report under its own request id, as integrations send
    /// each one.
    fn report(
        log: &mut PromptLog,
        terminal_id: &str,
        text: Option<&str>,
        reply: Option<&str>,
        now_ms: u64,
    ) -> bool {
        let request_id = new_id(now_ms);
        log.advance_consumed(terminal_id, &request_id, text, reply, now_ms)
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

        // One idle after the agent answered both in one run (omp steering, agy
        // follow-ups): both are closed, the final reply on the newest.
        assert!(log.complete_turn("term-1", TurnOutcome::Completed, 3_000, Some("  done!  ")));
        assert_eq!(log.entries()[0].state, PromptLogState::Replied);
        assert_eq!(log.entries()[0].replied_unix_ms, Some(3_000));
        assert_eq!(log.entries()[0].reply, None);
        assert_eq!(log.entries()[1].state, PromptLogState::Replied);
        assert_eq!(log.entries()[1].replied_unix_ms, Some(3_000));
        assert_eq!(log.entries()[1].reply.as_deref(), Some("done!"));
        assert!(!log.has_working("term-1"));

        // An aborted run stops its prompt.
        let id3 = chat(
            &mut log,
            4_000,
            "term-1",
            PromptLogAuthor::Owner,
            "third prompt",
            false,
        );
        assert_eq!(state_of(&log, &id3), Some(PromptLogState::Working));
        assert!(log.complete_turn("term-1", TurnOutcome::Aborted, 5_000, None));
        assert_eq!(log.entries()[2].state, PromptLogState::Stopped);
        assert_eq!(log.entries()[2].replied_unix_ms, Some(5_000));
        assert_eq!(log.entries()[2].reply, None);
    }

    #[test]
    fn one_idle_closes_every_acknowledged_prompt_and_keeps_pending_ones() {
        let mut log = PromptLog::default();
        let a = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "a",
            false,
        );
        let b = chat(&mut log, 1_100, "term-1", PromptLogAuthor::Owner, "b", true);
        let c = chat(&mut log, 1_200, "term-1", PromptLogAuthor::Guest, "c", true);
        // Its Enter has not landed when the run ends: the run never saw it.
        let d = pending_chat(&mut log, 1_300, "term-1", PromptLogAuthor::Owner, "d", true);
        let other = chat(
            &mut log,
            1_400,
            "term-2",
            PromptLogAuthor::Owner,
            "x",
            false,
        );

        assert!(log.complete_turn("term-1", TurnOutcome::Completed, 2_000, Some("final")));
        for (id, reply) in [(&a, None), (&b, None), (&c, Some("final"))] {
            let entry = log.entries().iter().find(|entry| &entry.id == id).unwrap();
            assert_eq!(entry.state, PromptLogState::Replied, "{id}");
            assert_eq!(entry.replied_unix_ms, Some(2_000), "{id}");
            assert_eq!(entry.reply.as_deref(), reply, "{id}");
        }
        assert_eq!(state_of(&log, &d), Some(PromptLogState::Queued));
        assert_eq!(state_of(&log, &other), Some(PromptLogState::Working));
        // The pending prompt runs once its Enter lands, and its own idle
        // closes it.
        assert!(log.settle_chat_prompt(&d, true, 2_100));
        assert_eq!(state_of(&log, &d), Some(PromptLogState::Working));
        assert!(log.complete_turn("term-1", TurnOutcome::Aborted, 2_200, None));
        assert_eq!(state_of(&log, &d), Some(PromptLogState::Stopped));
        assert_eq!(state_of(&log, &other), Some(PromptLogState::Working));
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
    fn unlogged_run_answers_the_prompts_queued_behind_it() {
        let mut log = PromptLog::default();
        // The agent is busy with a turn the log never saw (e.g. typed in the
        // terminal): the chat prompt queues and is typed into that run.
        let queued = chat(&mut log, 1_000, "term-1", PromptLogAuthor::Owner, "q", true);
        assert_eq!(state_of(&log, &queued), Some(PromptLogState::Queued));

        // The run took it in, so its idle answers it.
        assert!(log.complete_turn("term-1", TurnOutcome::Completed, 2_000, Some("other")));
        let entry = &log.entries()[0];
        assert_eq!(entry.state, PromptLogState::Replied);
        assert_eq!(entry.reply.as_deref(), Some("other"));
        assert_eq!(entry.replied_unix_ms, Some(2_000));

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
        // The run took `second` in while it worked: one idle answers both.
        assert!(log.complete_turn("term-1", TurnOutcome::Completed, 2_300, Some("d done")));
        let reply_of = |id: &str| {
            log.entries()
                .iter()
                .find(|entry| entry.id == id)
                .map(|entry| (entry.state, entry.reply.clone()))
        };
        assert_eq!(reply_of(&first), Some((PromptLogState::Replied, None)));
        assert_eq!(
            reply_of(&second),
            Some((PromptLogState::Replied, Some("d done".into())))
        );
    }

    #[test]
    fn a_consumed_queued_prompt_answers_the_ones_ahead_and_takes_the_turn() {
        let mut log = PromptLog::default();
        let a = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "fix the bug",
            false,
        );
        let b = chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "and\nthe test",
            true,
        );
        let c = chat(
            &mut log,
            1_200,
            "term-1",
            PromptLogAuthor::Owner,
            "then ship",
            true,
        );
        let d = chat(
            &mut log,
            1_300,
            "term-1",
            PromptLogAuthor::Owner,
            "and log it",
            true,
        );
        let reply_of = |log: &PromptLog, id: &str| {
            log.entries()
                .iter()
                .find(|entry| entry.id == id)
                .map(|entry| (entry.state, entry.reply.clone(), entry.replied_unix_ms))
        };

        // `b` enters the run, re-wrapped: `a` was answered by then.
        let rev = log.revision();
        assert!(report(
            &mut log,
            "term-1",
            Some("  and the\n test "),
            Some(" fixed "),
            2_000
        ));
        assert!(log.revision() > rev);
        assert_eq!(
            reply_of(&log, &a),
            Some((PromptLogState::Replied, Some("fixed".into()), Some(2_000)))
        );
        assert_eq!(state_of(&log, &b), Some(PromptLogState::Working));
        assert_eq!(state_of(&log, &c), Some(PromptLogState::Queued));

        // `d` enters next (`c` was taken in with `b`): both are answered.
        assert!(report(
            &mut log,
            "term-1",
            Some("and log it"),
            Some("shipped"),
            3_000
        ));
        assert_eq!(
            reply_of(&log, &b),
            Some((PromptLogState::Replied, None, Some(3_000)))
        );
        assert_eq!(
            reply_of(&log, &c),
            Some((PromptLogState::Replied, Some("shipped".into()), Some(3_000)))
        );
        assert_eq!(state_of(&log, &d), Some(PromptLogState::Working));

        // The run's idle answers the prompt it ended on.
        assert!(log.complete_turn("term-1", TurnOutcome::Completed, 4_000, Some("logged")));
        assert_eq!(
            reply_of(&log, &d),
            Some((PromptLogState::Replied, Some("logged".into()), Some(4_000)))
        );
    }

    #[test]
    fn a_consumed_prompt_report_leaves_the_log_alone_unless_it_names_a_queued_prompt() {
        let mut log = PromptLog::default();
        let working = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "first",
            false,
        );
        let queued = chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "second",
            true,
        );
        let rev = log.revision();
        // The prompt the run started with, text typed in the terminal, and a
        // prompt on another terminal.
        assert!(!report(&mut log, "term-1", Some("first"), Some("r"), 2_000));
        assert!(!report(
            &mut log,
            "term-1",
            Some("typed by hand"),
            Some("r"),
            2_000
        ));
        assert!(!report(&mut log, "term-2", Some("second"), None, 2_000));
        assert_eq!(log.revision(), rev);
        assert_eq!(state_of(&log, &working), Some(PromptLogState::Working));
        assert_eq!(state_of(&log, &queued), Some(PromptLogState::Queued));

        // Without text, the oldest queued prompt is the one; then none is left.
        assert!(report(&mut log, "term-1", None, None, 2_200));
        assert_eq!(state_of(&log, &working), Some(PromptLogState::Replied));
        assert_eq!(state_of(&log, &queued), Some(PromptLogState::Working));
        assert!(!report(&mut log, "term-1", None, Some("r"), 2_300));
    }

    #[test]
    fn prompts_with_the_same_text_are_taken_in_order_and_a_retried_report_changes_nothing() {
        let mut log = PromptLog::default();
        let go = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "go",
            false,
        );
        let first = chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "repeat",
            true,
        );
        let second = chat(
            &mut log,
            1_200,
            "term-1",
            PromptLogAuthor::Owner,
            "repeat",
            true,
        );
        let third = chat(
            &mut log,
            1_300,
            "term-1",
            PromptLogAuthor::Owner,
            "repeat",
            true,
        );

        assert!(!log.advance_consumed("term-1", "r1", Some("go"), None, 2_000));
        assert!(log.advance_consumed("term-1", "r2", Some("repeat"), Some("gone"), 2_100));
        assert_eq!(
            reply_of(&log, &go),
            Some((PromptLogState::Replied, Some("gone".into())))
        );
        assert_eq!(state_of(&log, &first), Some(PromptLogState::Working));

        // The second `repeat` is a new report: `first` was already named.
        assert!(log.advance_consumed("term-1", "r3", Some("repeat"), Some("once"), 2_200));
        assert_eq!(
            reply_of(&log, &first),
            Some((PromptLogState::Replied, Some("once".into())))
        );
        assert_eq!(state_of(&log, &second), Some(PromptLogState::Working));

        // A transport retry repeats its request id and changes nothing.
        let rev = log.revision();
        assert!(!log.advance_consumed("term-1", "r3", Some("repeat"), Some("once"), 2_300));
        assert_eq!(log.revision(), rev);
        assert_eq!(state_of(&log, &second), Some(PromptLogState::Working));
        assert_eq!(state_of(&log, &third), Some(PromptLogState::Queued));

        assert!(log.advance_consumed("term-1", "r4", Some("repeat"), Some("twice"), 2_400));
        assert_eq!(
            reply_of(&log, &second),
            Some((PromptLogState::Replied, Some("twice".into())))
        );
        assert_eq!(state_of(&log, &third), Some(PromptLogState::Working));
        assert!(log.complete_turn("term-1", TurnOutcome::Completed, 3_000, Some("thrice")));
        assert_eq!(
            reply_of(&log, &third),
            Some((PromptLogState::Replied, Some("thrice".into())))
        );
    }

    #[test]
    fn a_consumed_prompt_report_applies_once_the_enters_up_to_its_prompt_are_acknowledged() {
        let mut log = PromptLog::default();
        let first = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "first",
            false,
        );
        let second = pending_chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "second",
            true,
        );
        let third = pending_chat(
            &mut log,
            1_200,
            "term-1",
            PromptLogAuthor::Owner,
            "third",
            true,
        );

        // The agent's reports arrive before Herdr hears the Enters landed.
        let rev = log.revision();
        assert!(!report(
            &mut log,
            "term-1",
            Some("second"),
            Some("first done"),
            2_000
        ));
        assert!(!report(
            &mut log,
            "term-1",
            Some("third"),
            Some("second done"),
            2_100
        ));
        assert_eq!(log.revision(), rev);
        assert_eq!(state_of(&log, &first), Some(PromptLogState::Working));

        // `third` settling first changes nothing while `second` is unsettled.
        assert!(log.settle_chat_prompt(&third, true, 2_200));
        assert_eq!(state_of(&log, &first), Some(PromptLogState::Working));
        assert_eq!(state_of(&log, &third), Some(PromptLogState::Queued));
        assert!(log.settle_chat_prompt(&second, true, 2_300));
        assert_eq!(
            reply_of(&log, &first),
            Some((PromptLogState::Replied, Some("first done".into())))
        );
        assert_eq!(
            reply_of(&log, &second),
            Some((PromptLogState::Replied, Some("second done".into())))
        );
        assert_eq!(state_of(&log, &third), Some(PromptLogState::Working));

        // A report for a prompt whose Enter fails is dropped with it.
        let failed = pending_chat(
            &mut log,
            3_000,
            "term-1",
            PromptLogAuthor::Owner,
            "again",
            true,
        );
        assert!(!report(
            &mut log,
            "term-1",
            Some("again"),
            Some("lost"),
            3_100
        ));
        assert!(!log.settle_chat_prompt(&failed, false, 3_200));
        assert_eq!(state_of(&log, &failed), None);
        assert_eq!(state_of(&log, &third), Some(PromptLogState::Working));
        let again = chat(
            &mut log,
            3_300,
            "term-1",
            PromptLogAuthor::Owner,
            "again",
            true,
        );
        assert!(report(
            &mut log,
            "term-1",
            Some("again"),
            Some("third done"),
            3_400
        ));
        assert_eq!(
            reply_of(&log, &third),
            Some((PromptLogState::Replied, Some("third done".into())))
        );
        assert_eq!(state_of(&log, &again), Some(PromptLogState::Working));

        // The run's first prompt, still pending, holds back a report for the
        // prompt queued behind it.
        let ahead = pending_chat(
            &mut log,
            4_000,
            "term-2",
            PromptLogAuthor::Owner,
            "x",
            false,
        );
        let behind = chat(
            &mut log,
            4_100,
            "term-2",
            PromptLogAuthor::Owner,
            "y",
            false,
        );
        assert!(!report(
            &mut log,
            "term-2",
            Some("y"),
            Some("x done"),
            4_200
        ));
        assert_eq!(state_of(&log, &behind), Some(PromptLogState::Queued));
        assert!(log.settle_chat_prompt(&ahead, true, 4_300));
        assert_eq!(
            reply_of(&log, &ahead),
            Some((PromptLogState::Replied, Some("x done".into())))
        );
        assert_eq!(state_of(&log, &behind), Some(PromptLogState::Working));
    }

    #[test]
    fn a_retried_report_changes_nothing_after_its_prompt_is_gone_or_when_it_named_none() {
        let mut log = PromptLog::default();
        let first = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "first",
            false,
        );
        // The first report named a prompt whose Enter then failed.
        let failed = pending_chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "again",
            true,
        );
        assert!(!log.advance_consumed("term-1", "r1", Some("again"), Some("stale"), 1_200));
        assert!(!log.settle_chat_prompt(&failed, false, 1_300));
        // The first report named no logged prompt (typed in the terminal).
        assert!(!log.advance_consumed("term-1", "r2", Some("later"), Some("stale"), 1_400));
        let again = chat(
            &mut log,
            1_500,
            "term-1",
            PromptLogAuthor::Owner,
            "again",
            true,
        );
        let later = chat(
            &mut log,
            1_600,
            "term-1",
            PromptLogAuthor::Owner,
            "later",
            true,
        );

        let rev = log.revision();
        assert!(!log.advance_consumed("term-1", "r1", Some("again"), Some("stale"), 1_700));
        assert!(!log.advance_consumed("term-1", "r2", Some("later"), Some("stale"), 1_800));
        assert_eq!(log.revision(), rev);
        assert_eq!(
            reply_of(&log, &first),
            Some((PromptLogState::Working, None))
        );
        assert_eq!(state_of(&log, &again), Some(PromptLogState::Queued));
        assert_eq!(state_of(&log, &later), Some(PromptLogState::Queued));
    }

    #[test]
    fn a_report_before_idle_answers_the_prompts_ahead_when_its_enter_settles_after() {
        let mut log = PromptLog::default();
        let first = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "first",
            false,
        );
        let second = pending_chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "second",
            true,
        );
        let third = pending_chat(
            &mut log,
            1_200,
            "term-1",
            PromptLogAuthor::Owner,
            "third",
            true,
        );

        // Report, then Idle, then the Enter acknowledgement.
        assert!(!report(
            &mut log,
            "term-1",
            Some("second"),
            Some("first done"),
            2_000
        ));
        assert!(log.complete_turn("term-1", TurnOutcome::Completed, 2_100, Some("second done")));
        assert_eq!(
            reply_of(&log, &first),
            Some((PromptLogState::Replied, Some("first done".into())))
        );
        assert!(log.settle_chat_prompt(&second, true, 2_200));
        assert_eq!(
            reply_of(&log, &second),
            Some((PromptLogState::Replied, Some("second done".into())))
        );
        // The unreported prompt behind it was not part of that run.
        assert_eq!(state_of(&log, &third), Some(PromptLogState::Queued));
        assert!(log.settle_chat_prompt(&third, true, 2_300));
        assert_eq!(state_of(&log, &third), Some(PromptLogState::Working));
    }

    #[test]
    fn same_text_reports_keep_their_order_across_a_live_handoff() {
        let dir = temp_dir("handoff-consumed");
        let mut log = PromptLog::default();
        let go = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "go",
            false,
        );
        let first = chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "repeat",
            true,
        );
        let second = chat(
            &mut log,
            1_200,
            "term-1",
            PromptLogAuthor::Owner,
            "repeat",
            true,
        );
        assert!(report(
            &mut log,
            "term-1",
            Some("repeat"),
            Some("gone"),
            2_000
        ));
        assert_eq!(state_of(&log, &go), Some(PromptLogState::Replied));
        assert_eq!(state_of(&log, &first), Some(PromptLogState::Working));
        save_snapshot_in(&dir, &log.dirty_snapshot().expect("dirty")).unwrap();

        let mut log = load_in(&dir, 2_100);
        assert!(report(
            &mut log,
            "term-1",
            Some("repeat"),
            Some("once"),
            2_200
        ));
        assert_eq!(
            reply_of(&log, &first),
            Some((PromptLogState::Replied, Some("once".into())))
        );
        assert_eq!(state_of(&log, &second), Some(PromptLogState::Working));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Guest labels come from the unix-only guest module.
    #[cfg(unix)]
    #[test]
    fn consumed_prompt_text_matches_truncated_and_guest_prompts() {
        let mut log = PromptLog::default();
        chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "go",
            false,
        );
        let long = format!("{} tail", "word ".repeat(MAX_TEXT_BYTES));
        let truncated = chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            &long,
            true,
        );
        assert!(log.entries()[1].text_truncated);
        assert!(report(&mut log, "term-1", Some(&long), None, 2_000));
        assert_eq!(state_of(&log, &truncated), Some(PromptLogState::Working));

        // A guest prompt reaches the agent behind the guest's label, so an
        // owner prompt ending in the guest's text is not the guest's.
        let guest = chat(
            &mut log,
            1_200,
            "term-1",
            PromptLogAuthor::Guest,
            "ship",
            true,
        );
        let owner = chat(
            &mut log,
            1_300,
            "term-1",
            PromptLogAuthor::Owner,
            "do not ship",
            true,
        );
        assert!(report(&mut log, "term-1", Some("do not ship"), None, 2_100));
        assert_eq!(state_of(&log, &guest), Some(PromptLogState::Replied));
        assert_eq!(state_of(&log, &owner), Some(PromptLogState::Working));

        // Only the text behind the guest's own label names a guest prompt.
        let label = crate::guest::store::guest_label("alice");
        let labelled = chat(
            &mut log,
            1_400,
            "term-1",
            PromptLogAuthor::Guest,
            "hi\nthere",
            true,
        );
        let other_label = crate::guest::store::guest_label("bob");
        assert!(!report(&mut log, "term-1", Some("hi there"), None, 2_200));
        assert!(!report(
            &mut log,
            "term-1",
            Some("[alice] hi there"),
            None,
            2_300
        ));
        assert!(!report(
            &mut log,
            "term-1",
            Some(&format!("{other_label}hi there")),
            None,
            2_400
        ));
        assert!(report(
            &mut log,
            "term-1",
            Some(&format!("{label}hi  there")),
            None,
            2_500
        ));
        assert_eq!(state_of(&log, &labelled), Some(PromptLogState::Working));

        let long_guest = chat(
            &mut log,
            1_500,
            "term-1",
            PromptLogAuthor::Guest,
            &long,
            true,
        );
        assert!(report(
            &mut log,
            "term-1",
            Some(&format!("{label}{long}")),
            None,
            2_600
        ));
        assert_eq!(state_of(&log, &long_guest), Some(PromptLogState::Working));
    }

    #[test]
    fn an_owner_prompt_marks_the_earlier_entries_of_its_agent_read() {
        let mut log = PromptLog::default();
        let unread = |log: &PromptLog| {
            log.list(true, None, None, LIST_PAGE_MAX_BYTES, &HashSet::new())
                .unwrap()
                .unread
        };
        let read_of = |log: &PromptLog, id: &str| {
            log.entries()
                .iter()
                .find(|entry| entry.id == id)
                .map(|entry| entry.read)
        };
        let finished = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "a",
            false,
        );
        log.complete_turn("term-1", TurnOutcome::Completed, 1_100, Some("done"));
        let elsewhere = chat(
            &mut log,
            1_200,
            "term-2",
            PromptLogAuthor::Owner,
            "b",
            false,
        );
        log.complete_turn("term-2", TurnOutcome::Completed, 1_300, None);
        // A guest prompt does not change the owner's read state.
        let open = chat(
            &mut log,
            1_400,
            "term-1",
            PromptLogAuthor::Guest,
            "c",
            false,
        );
        assert_eq!(read_of(&log, &finished), Some(false));
        assert_eq!(unread(&log), 2);

        // The owner writes to term-1 again: they read what came before there,
        // the open entry included, even though this Enter then fails.
        let rev = log.revision();
        let next = pending_chat(
            &mut log,
            1_500,
            "term-1",
            PromptLogAuthor::Owner,
            "d",
            false,
        );
        assert!(log.revision() > rev);
        assert_eq!(read_of(&log, &finished), Some(true));
        assert_eq!(read_of(&log, &open), Some(true));
        assert_eq!(read_of(&log, &elsewhere), Some(false));
        assert_eq!(unread(&log), 1);
        log.settle_chat_prompt(&next, false, 1_600);
        assert_eq!(read_of(&log, &finished), Some(true));
        // The open entry finishes already read.
        log.complete_turn("term-1", TurnOutcome::Completed, 1_700, Some("hi"));
        assert_eq!(state_of(&log, &open), Some(PromptLogState::Replied));
        assert_eq!(unread(&log), 1);

        // A prompt typed in the terminal is the owner's too.
        let rev = log.revision();
        assert!(log
            .record_terminal_prompt(1_800, "w1:p2".into(), "term-2".into(), None, None, None)
            .is_some());
        assert_eq!(read_of(&log, &elsewhere), Some(true));
        assert_eq!(unread(&log), 0);
        assert!(log.revision() > rev);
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
