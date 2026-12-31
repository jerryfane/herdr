//! Persistent prompt log store (`prompt-log.json` in the session data dir).
//!
//! Records owner and guest prompts sent to agents, tracks their reply state by
//! stable `terminal_id` and order (surviving restarts, restores, and live
//! handoffs), and persists off the main loop using a `.prompt-log.lock` sidecar
//! and atomic owner-only writes (mirroring [`crate::persist::gram`]).
//!
//! The store lives next to `session.json` ([`crate::session::data_dir`]), so a
//! named session keeps its own log.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::OpenOptions;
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
/// Request ids of consumption reports with no entry kept per terminal, so a
/// transport retry of one (seconds later) changes nothing.
const MAX_UNMATCHED_REPORTS: usize = 32;
/// Terminals whose unmatched request ids are kept: the ones that received
/// one most recently. A retry follows its report within seconds, so this
/// bounds the history however many terminals come and go.
const MAX_UNMATCHED_TERMINALS: usize = 64;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PromptLogFile {
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    entries: Vec<PromptLogEntry>,
    /// Consumption reports naming the saved entries, by entry id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    reports: BTreeMap<String, ConsumedReport>,
    /// Request ids of reports with no saved entry, by terminal id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    unmatched_reports: BTreeMap<String, Vec<UnmatchedReport>>,
    /// The current agent's turn completions still held, by terminal id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    held_completions: BTreeMap<String, Vec<HeldCompletion>>,
    /// Agents released while what they reported still waited on a submission
    /// result, by terminal id, oldest first.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    releases: BTreeMap<String, Vec<ReleasedAgent>>,
    /// Request ids a release retired, by terminal id ([`PromptLog::retired_reports`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    retired_reports: BTreeMap<String, Vec<UnmatchedReport>>,
}

/// Snapshot passed to the background writer thread so no file I/O runs on the
/// main loop or in render/view paths.
#[derive(Debug, Clone)]
pub(crate) struct PromptLogSnapshot {
    generation: u64,
    file: PromptLogFile,
}

impl PromptLogSnapshot {
    pub(crate) fn revision(&self) -> u64 {
        self.file.revision
    }

    /// The store generation this snapshot holds ([`PromptLog::mark_saved`]).
    pub(crate) fn generation(&self) -> u64 {
        self.generation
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
    /// Listed revision: bumped when the listed log changes, which publishes
    /// `prompt_log.changed`.
    revision: u64,
    /// Bumped on every change to the stored state: the listed entries and the
    /// bookkeeping saved with them (consumption reports, unmatched report ids,
    /// held turn completions), so a handoff save carries all of it.
    generation: u64,
    /// Latest generation known to be on disk.
    saved_generation: u64,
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
    /// text names the next such prompt, and a repeated request id is a retry.
    consumed_reports: HashMap<String, ConsumedReport>,
    /// Per terminal, the request ids of consumption reports that name no kept
    /// entry: they matched none, the Enter of the one they named failed, or
    /// retention dropped it ([`Self::normalize`]). A retry of one changes
    /// nothing. At most [`MAX_UNMATCHED_REPORTS`] each, the newest by arrival,
    /// oldest first.
    unmatched_reports: BTreeMap<String, Vec<UnmatchedReport>>,
    /// Per terminal, oldest first: the current agent's turn completions that
    /// wait on a submission result before they apply ([`Self::replay`]).
    held_completions: BTreeMap<String, Vec<HeldCompletion>>,
    /// Per terminal, oldest first: agents released while what they reported
    /// waited on a submission result ([`Self::mark_terminal_gone`]). A release
    /// is an ordering boundary: what it covers is the released agent's, so
    /// nothing received after it matches, promotes or replays that, and it
    /// applies to that alone once nothing waits ([`Self::replay`]).
    released: BTreeMap<String, Vec<ReleasedAgent>>,
    /// Per terminal, oldest first: the request ids of the reports released
    /// agents sent there that their release retired (reports on the entries
    /// it covered or closed, kept or not by then, and unmatched ids received
    /// by then). A delayed retry of one from the released integration changes
    /// nothing, even when the replacement agent logs the same text under the
    /// same hook source. Bounded like [`Self::unmatched_reports`].
    retired_reports: BTreeMap<String, Vec<UnmatchedReport>>,
    /// Arrival sequence of the newest consumption report received.
    last_arrival: u64,
    new_terminal_entries: Vec<NewTerminalEntry>,
    /// When the oldest entry passes [`MAX_AGE_MS`].
    next_expiry_unix_ms: Option<u64>,
}

/// An integration's report that a logged prompt entered the conversation.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConsumedReport {
    /// The report's request id; a transport retry repeats it.
    request_id: String,
    /// Not applied yet ([`PromptLog::replay`]).
    #[serde(default, skip_serializing_if = "is_false")]
    parked: bool,
    /// The reply the report carries for the prompts ahead, kept while parked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reply: Option<String>,
    /// Turn completions held on its terminal when it arrived: the agent
    /// finished those runs before it took this prompt, so it applies after
    /// them.
    #[serde(default, skip_serializing_if = "is_zero")]
    completions_ahead: usize,
    /// When it was received: the entries ahead were answered by then.
    #[serde(default)]
    reported_unix_ms: u64,
    /// Arrival sequence ([`PromptLog::last_arrival`]): retry history keeps the
    /// newest reports by it.
    #[serde(default)]
    arrival: u64,
}

/// The request id of a consumption report kept with no entry, with its
/// arrival sequence. A store from before the sequence holds bare ids, which
/// load as the oldest.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "UnmatchedReportRepr")]
struct UnmatchedReport {
    request_id: String,
    arrival: u64,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum UnmatchedReportRepr {
    Legacy(String),
    Current {
        request_id: String,
        #[serde(default)]
        arrival: u64,
    },
}

impl From<UnmatchedReportRepr> for UnmatchedReport {
    fn from(repr: UnmatchedReportRepr) -> Self {
        match repr {
            UnmatchedReportRepr::Legacy(request_id) => Self {
                request_id,
                arrival: 0,
            },
            UnmatchedReportRepr::Current {
                request_id,
                arrival,
            } => Self {
                request_id,
                arrival,
            },
        }
    }
}

/// A release waiting on a submission result ([`PromptLog::mark_terminal_gone`]):
/// what the released agent left on its terminal. Entries and events of the
/// agent that occupies the terminal after it never mix with these.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ReleasedAgent {
    /// The released agent's entries: open, or named by a report not applied
    /// yet, when the release was recorded.
    #[serde(default)]
    entries: Vec<String>,
    /// The newest report arrival then: unmatched ids up to it go.
    #[serde(default)]
    arrival: u64,
    /// The released agent's turn completions still held, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    held_completions: Vec<HeldCompletion>,
    /// Request ids of the released agent's reports whose entries left the
    /// log before it applied (a failed Enter, retention, or a pending Enter
    /// a handoff left out): it retires them with the rest
    /// ([`PromptLog::finish_release`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    retired: Vec<UnmatchedReport>,
}

/// The agent on a terminal an operation covers: one whose release still
/// waits, by its place in [`PromptLog::released`], or the current one
/// (`None`).
type Occupant = Option<usize>;

/// A run the agent finished while a consumption report it sent waited on a
/// submission result: which entries the run answered depends on that result,
/// so its outcome is held until it is known ([`PromptLog::replay`]).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct HeldCompletion {
    state: PromptLogState,
    completed_unix_ms: u64,
    /// The run's final message preview.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reply: Option<String>,
    /// The entries the run consumed: the acknowledged open entries when it
    /// finished, and those its held reports take into it.
    #[serde(default)]
    entries: Vec<String>,
}

impl PromptLog {
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn is_dirty(&self) -> bool {
        self.generation != self.saved_generation
    }

    /// The current store generation ([`Self::mark_saved`]).
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    #[cfg(test)]
    pub fn entries(&self) -> &[PromptLogEntry] {
        &self.entries
    }

    /// The stored state to write, if it changed since the last committed save.
    /// Pending entries are left out: a replacement server never sees them, so
    /// a report naming one is saved as unmatched, like a failed Enter's.
    pub(crate) fn dirty_snapshot(&self) -> Option<PromptLogSnapshot> {
        if !self.is_dirty() {
            return None;
        }
        let mut entries = Vec::with_capacity(self.entries.len());
        let mut reports = BTreeMap::new();
        let mut unmatched_reports = self.unmatched_reports.clone();
        let mut releases = self.released.clone();
        for entry in &self.entries {
            let report = self.consumed_reports.get(&entry.id);
            if self.pending.contains(&entry.id) {
                // As if its Enter failed ([`Self::detach_entry`]).
                if let Some(report) = report {
                    keep_detached_report(
                        &mut unmatched_reports,
                        &mut releases,
                        &entry.terminal_id,
                        self.occupant_of(entry),
                        report.request_id.clone(),
                        report.arrival,
                    );
                }
                continue;
            }
            if let Some(report) = report {
                reports.insert(entry.id.clone(), report.clone());
            }
            entries.push(entry.clone());
        }
        Some(PromptLogSnapshot {
            generation: self.generation,
            file: PromptLogFile {
                revision: self.revision,
                entries,
                reports,
                unmatched_reports,
                held_completions: self.held_completions.clone(),
                releases,
                retired_reports: self.retired_reports.clone(),
            },
        })
    }

    /// Record that store generation `generation` is committed to disk.
    pub(crate) fn mark_saved(&mut self, generation: u64) {
        self.saved_generation = self.saved_generation.max(generation).min(self.generation);
    }

    /// True if the current agent on `terminal_id` has a `working` entry
    /// (pending ones included).
    pub fn has_working(&self, terminal_id: &str) -> bool {
        self.has_working_in(terminal_id, None)
    }

    /// True if `occupant` on `terminal_id` has a `working` entry.
    fn has_working_in(&self, terminal_id: &str, occupant: Occupant) -> bool {
        self.entries.iter().any(|entry| {
            entry.state == PromptLogState::Working && self.belongs(entry, terminal_id, occupant)
        })
    }

    /// True if the current agent on `terminal_id` has an open (`queued` or
    /// `working`) chat entry.
    pub fn has_open_chat_entry(&self, terminal_id: &str) -> bool {
        self.entries.iter().any(|entry| {
            entry.via == PromptLogVia::Chat
                && entry.state.is_open()
                && self.belongs(entry, terminal_id, None)
        })
    }

    /// The agent on its terminal `entry` belongs to: one whose release still
    /// waits and covers it, or the current one.
    fn occupant_of(&self, entry: &PromptLogEntry) -> Occupant {
        occupant_in(&self.released, entry)
    }

    /// True if `entry` is on `terminal_id` and belongs to `occupant`.
    fn belongs(&self, entry: &PromptLogEntry, terminal_id: &str, occupant: Occupant) -> bool {
        entry.terminal_id == terminal_id && self.occupant_of(entry) == occupant
    }

    /// Every agent on `terminal_id` that can have something left to apply:
    /// those whose release waits, oldest first, then the current one.
    fn occupants(&self, terminal_id: &str) -> impl Iterator<Item = Occupant> {
        let released = self.released.get(terminal_id).map_or(0, Vec::len);
        (0..released).map(Some).chain([None])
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
        // Any open entry of the current agent is ahead of this one, including
        // a queued entry still waiting for its Enter after the turn ahead of
        // it finished; a released agent's entries are not.
        let state = if agent_was_working
            || self
                .entries
                .iter()
                .any(|entry| entry.state.is_open() && self.belongs(entry, &terminal_id, None))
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
    /// prompt becomes visible; a failed one is removed, and the request id of
    /// a consumption report naming it is kept as unmatched, so a retry of that
    /// report names no other entry. Either way, a queued entry with nothing
    /// left ahead of it takes the turn ([`Self::advance_ready`]), and the
    /// reports, turn completions and agent release this Enter held back apply
    /// ([`Self::replay`]). Returns true if the visible log changed.
    pub fn settle_chat_prompt(&mut self, entry_id: &str, delivered: bool, now_ms: u64) -> bool {
        if !self.pending.remove(entry_id) {
            return false;
        }
        let Some(idx) = self.entries.iter().position(|entry| entry.id == entry_id) else {
            return false;
        };
        if delivered {
            let terminal_id = self.entries[idx].terminal_id.clone();
            self.advance_ready(&terminal_id);
            self.replay(&terminal_id);
            self.bump(now_ms);
            return true;
        }
        let removed = self.entries.remove(idx);
        self.refresh_expiry();
        self.detach_entry(&removed);
        let promoted = self.advance_ready(&removed.terminal_id);
        let replayed = self.replay(&removed.terminal_id);
        if promoted || replayed {
            self.bump(now_ms);
            return true;
        }
        self.touch();
        false
    }

    /// For each agent on `terminal_id` ([`Self::advance_ready_in`]). Returns
    /// true if an entry was promoted.
    fn advance_ready(&mut self, terminal_id: &str) -> bool {
        let mut promoted = false;
        for occupant in self.occupants(terminal_id) {
            promoted |= self.advance_ready_in(terminal_id, occupant);
        }
        promoted
    }

    /// Promote the oldest `queued` entry of `occupant` on `terminal_id` to
    /// `working` when none of its entries is `working`, its Enter was
    /// acknowledged, and no unlogged turn is ahead of it (it is in
    /// `queued_behind_log`). A pending entry keeps its state until its
    /// submission result. The one promotion path for settlement and turn
    /// completion. Returns true if promoted.
    fn advance_ready_in(&mut self, terminal_id: &str, occupant: Occupant) -> bool {
        if self.has_working_in(terminal_id, occupant) {
            return false;
        }
        let Some(idx) = self.entries.iter().position(|entry| {
            entry.state == PromptLogState::Queued && self.belongs(entry, terminal_id, occupant)
        }) else {
            return false;
        };
        let id = &self.entries[idx].id;
        if self.pending.contains(id) || !self.queued_behind_log.remove(id) {
            return false;
        }
        self.entries[idx].state = PromptLogState::Working;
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
    /// consumed and keeps its place: with nothing `working` left, every
    /// remaining `queued` entry is recorded as behind the log only, and the
    /// oldest takes the next turn through [`Self::advance_ready`] once its
    /// Enter is acknowledged (or, if its Enter fails, the next entry's).
    ///
    /// A consumption report the run sent can still wait on an Enter that is
    /// not acknowledged ([`Self::advance_consumed`]). Then the entries the run
    /// answered depend on that submission result: the completion is held and
    /// applies after the report, once the result is known
    /// ([`Self::replay`]). Returns true if any entry changed.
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
        let completion = HeldCompletion {
            state,
            completed_unix_ms,
            reply: message
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .map(truncate_reply),
            entries: self
                .entries
                .iter()
                .filter(|entry| {
                    entry.state.is_open()
                        && !self.pending.contains(&entry.id)
                        && self.belongs(entry, terminal_id, None)
                })
                .map(|entry| entry.id.clone())
                .collect(),
        };
        match self.held_completions.get_mut(terminal_id) {
            Some(held) => held.push(completion),
            None => {
                self.held_completions
                    .insert(terminal_id.to_owned(), vec![completion]);
            }
        }
        let changed = self.replay(terminal_id);
        if changed {
            self.bump(completed_unix_ms);
        } else if self.held_completions.contains_key(terminal_id) {
            self.touch();
        }
        changed
    }

    /// The agent on `terminal_id` took a user prompt into the run it is
    /// working on (its integration reports each user message entering the
    /// conversation, e.g. omp steering and follow-up input). `request_id` is
    /// the report's request id, scoped to the reporting terminal: one that
    /// repeats a report received there (naming an entry, or kept as unmatched)
    /// is a transport retry and changes nothing.
    ///
    /// The prompt is the oldest open entry no earlier report named whose
    /// submitted text matches `text` ([`prompt_text_matches`]), or without
    /// `text` the oldest such `queued` entry, so prompts with the same text are
    /// taken in order; with none, the request id is kept as unmatched. The
    /// report can arrive before the prompt's submission settles, and after the
    /// completion of the run it belongs behind: it applies once the Enter of
    /// the prompt and of every prompt ahead of it was acknowledged, after the
    /// turn completions received before it ([`Self::replay`]); if the prompt's
    /// Enter fails, it is kept as unmatched ([`Self::settle_chat_prompt`]).
    /// Applied to a `queued` prompt, every open entry ahead of it was answered
    /// by the run so far: they become `replied`, the newest of them with
    /// `reply`, and the prompt becomes `working`. A prompt already `working`
    /// (the one the run started with) and text no entry has (typed in the
    /// terminal) change no listed entry; [`Self::complete_turn`] still closes
    /// what the run consumed. Returns true if any entry changed.
    pub fn advance_consumed(
        &mut self,
        terminal_id: &str,
        request_id: &str,
        text: Option<&str>,
        reply: Option<&str>,
        now_ms: u64,
    ) -> bool {
        if self.is_report_retry(terminal_id, request_id) {
            return false;
        }
        let reported = text
            .map(collapse_whitespace)
            .filter(|text| !text.is_empty());
        let Some(target) = self
            .entries
            .iter()
            .find(|entry| {
                entry.state.is_open()
                    && !self.consumed_reports.contains_key(&entry.id)
                    && self.belongs(entry, terminal_id, None)
                    && match reported.as_deref() {
                        Some(reported) => prompt_text_matches(entry, reported),
                        None => entry.state == PromptLogState::Queued,
                    }
            })
            .map(|entry| entry.id.clone())
        else {
            self.last_arrival += 1;
            remember_unmatched(
                &mut self.unmatched_reports,
                terminal_id,
                request_id.to_owned(),
                self.last_arrival,
            );
            self.touch();
            return false;
        };
        self.last_arrival += 1;
        self.consumed_reports.insert(
            target,
            ConsumedReport {
                request_id: request_id.to_owned(),
                parked: true,
                reply: reply
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .map(truncate_reply),
                completions_ahead: self.held_completions.get(terminal_id).map_or(0, Vec::len),
                reported_unix_ms: now_ms,
                arrival: self.last_arrival,
            },
        );
        if self.replay(terminal_id) {
            self.bump(now_ms);
            return true;
        }
        self.touch();
        false
    }

    /// True if `request_id` repeats a consumption report received on
    /// `terminal_id` that still counts there: one the current agent sent
    /// (naming its entry, or kept as unmatched after the newest release there
    /// still waiting), or one a release there retired once it applied
    /// ([`Self::retired_reports`]). Other terminals' ids, and those of
    /// released agents whose release still waits, never count.
    fn is_report_retry(&self, terminal_id: &str, request_id: &str) -> bool {
        let released_through = self
            .released
            .get(terminal_id)
            .and_then(|releases| releases.last())
            .map(|release| release.arrival);
        if self
            .retired_reports
            .get(terminal_id)
            .is_some_and(|ids| ids.iter().any(|id| id.request_id == request_id))
        {
            return true;
        }
        self.unmatched_reports.get(terminal_id).is_some_and(|ids| {
            ids.iter().any(|id| {
                id.request_id == request_id
                    && released_through.is_none_or(|arrival| id.arrival > arrival)
            })
        }) || self.entries.iter().any(|entry| {
            entry.terminal_id == terminal_id
                && self
                    .consumed_reports
                    .get(&entry.id)
                    .is_some_and(|report| report.request_id == request_id)
                && self.occupant_of(entry).is_none()
        })
    }

    /// Apply what the agents on `terminal_id` reported, each in the order it
    /// happened ([`Self::replay_occupant`]): first every agent whose release
    /// waits, oldest first, each followed by its release once nothing of it
    /// waits ([`Self::finish_release`]), then the current agent. The one path
    /// for reports, completions, submission results, releases and loading.
    /// Returns true if any entry changed; the caller bumps the revision.
    fn replay(&mut self, terminal_id: &str) -> bool {
        let mut changed = false;
        let mut at = 0;
        while self
            .released
            .get(terminal_id)
            .is_some_and(|releases| at < releases.len())
        {
            let (replayed, settled) = self.replay_occupant(terminal_id, Some(at));
            changed |= replayed;
            if settled {
                changed |= self.finish_release(terminal_id, at);
            } else {
                at += 1;
            }
        }
        changed | self.replay_occupant(terminal_id, None).0
    }

    /// Apply what `occupant` on `terminal_id` reported, in the order it
    /// happened: its parked consumption reports and its held turn
    /// completions. Nothing another agent on the terminal sent touches its
    /// entries, nor does it touch theirs.
    ///
    /// Reports apply oldest entry first, starting with those received before
    /// the oldest held completion. The stopping boundary is the first entry
    /// whose Enter is not acknowledged: the agent receives prompts in order, so
    /// a report naming that entry or one behind it waits for its submission
    /// result, and so does every completion and report received after it, and
    /// the agent's release. With no such report waiting, the oldest held
    /// completion applies ([`Self::finish_turn`]) and the reports received
    /// after it are next. Returns whether any entry changed, and whether
    /// nothing of the agent's waits any more.
    fn replay_occupant(&mut self, terminal_id: &str, occupant: Occupant) -> (bool, bool) {
        let mut changed = false;
        loop {
            let mut behind_pending = false;
            for idx in 0..self.entries.len() {
                let entry = &self.entries[idx];
                if !self.belongs(entry, terminal_id, occupant) {
                    continue;
                }
                behind_pending |= self.pending.contains(&entry.id);
                let Some(report) = self
                    .consumed_reports
                    .get_mut(&entry.id)
                    .filter(|report| report.parked && report.completions_ahead == 0)
                else {
                    continue;
                };
                if behind_pending {
                    return (changed, false);
                }
                report.parked = false;
                let reply = report.reply.take();
                let reported_unix_ms = report.reported_unix_ms;
                if let Some(completion) = held_in(
                    &mut self.released,
                    &mut self.held_completions,
                    terminal_id,
                    occupant,
                )
                .and_then(|held| held.first_mut())
                {
                    completion.entries.push(entry.id.clone());
                }
                changed |= self.take_into_run(terminal_id, occupant, idx, reply, reported_unix_ms);
            }
            let Some(completion) = self.take_held_completion(terminal_id, occupant) else {
                return (changed, true);
            };
            changed |= self.finish_turn(terminal_id, occupant, completion);
        }
    }

    /// Dequeue the oldest turn completion `occupant` on `terminal_id` holds.
    /// In the same step, each of its parked reports comes one completion
    /// closer to applying, so reports and completions keep the order they
    /// arrived in.
    fn take_held_completion(
        &mut self,
        terminal_id: &str,
        occupant: Occupant,
    ) -> Option<HeldCompletion> {
        let held = held_in(
            &mut self.released,
            &mut self.held_completions,
            terminal_id,
            occupant,
        )?;
        let completion = (!held.is_empty()).then(|| held.remove(0));
        if held.is_empty() && occupant.is_none() {
            self.held_completions.remove(terminal_id);
        }
        let completion = completion?;
        for entry in &self.entries {
            if !self.belongs(entry, terminal_id, occupant) {
                continue;
            }
            if let Some(report) = self
                .consumed_reports
                .get_mut(&entry.id)
                .filter(|report| report.parked)
            {
                report.completions_ahead = report.completions_ahead.saturating_sub(1);
            }
        }
        Some(completion)
    }

    /// Apply a run `occupant` finished: the entries it consumed that are still
    /// open take its outcome, the newest with its reply. With none of the
    /// agent's entries `working` left, each of its remaining `queued` entries
    /// is behind the log only and the oldest acknowledged one takes the next
    /// turn ([`Self::advance_ready_in`]). Returns true if any entry changed.
    fn finish_turn(
        &mut self,
        terminal_id: &str,
        occupant: Occupant,
        completion: HeldCompletion,
    ) -> bool {
        let mut newest_closed = None;
        for (idx, entry) in self.entries.iter_mut().enumerate() {
            if entry.terminal_id == terminal_id
                && entry.state.is_open()
                && completion.entries.contains(&entry.id)
            {
                entry.state = completion.state;
                entry.replied_unix_ms = Some(completion.completed_unix_ms);
                entry.reply = None;
                self.queued_behind_log.remove(&entry.id);
                newest_closed = Some(idx);
            }
        }
        let mut changed = false;
        if let Some(idx) = newest_closed {
            self.entries[idx].reply = completion.reply;
            changed = true;
        }
        if !self.has_working_in(terminal_id, occupant) {
            let released = &self.released;
            self.queued_behind_log.extend(
                self.entries
                    .iter()
                    .filter(|entry| {
                        entry.terminal_id == terminal_id
                            && entry.state == PromptLogState::Queued
                            && occupant_in(released, entry) == occupant
                    })
                    .map(|entry| entry.id.clone()),
            );
            changed |= self.advance_ready_in(terminal_id, occupant);
        }
        changed
    }

    /// The prompt at `target` entered the run `occupant` on `terminal_id` is
    /// working on. If it is `queued`, the agent's open entries ahead of it,
    /// all acknowledged ([`Self::replay_occupant`]), were answered by
    /// `replied_unix_ms`: they become `replied`, the newest with `reply`, and
    /// the prompt becomes `working`. Returns true if it was `queued`.
    fn take_into_run(
        &mut self,
        terminal_id: &str,
        occupant: Occupant,
        target: usize,
        reply: Option<String>,
        replied_unix_ms: u64,
    ) -> bool {
        if self.entries[target].state != PromptLogState::Queued {
            return false;
        }
        let mut last_closed = None;
        for idx in 0..target {
            let entry = &self.entries[idx];
            if !entry.state.is_open() || !self.belongs(entry, terminal_id, occupant) {
                continue;
            }
            let entry = &mut self.entries[idx];
            entry.state = PromptLogState::Replied;
            entry.replied_unix_ms = Some(replied_unix_ms);
            entry.reply = None;
            self.queued_behind_log.remove(&entry.id);
            last_closed = Some(idx);
        }
        if let Some(idx) = last_closed {
            self.entries[idx].reply = reply;
        }
        let promoted = &mut self.entries[target];
        promoted.state = PromptLogState::Working;
        self.queued_behind_log.remove(&promoted.id);
        true
    }

    /// The agent on `terminal_id` exited or its pane closed. Once what it
    /// reported has applied, its open (`working` / `queued`) entries become
    /// `gone` and its unmatched report ids are retired
    /// ([`Self::finish_release`]). The request ids of its applied reports on
    /// entries it closed are retired at once: a delayed retry of one from the
    /// released integration stays a no-op ([`Self::retired_reports`]).
    ///
    /// The release queues behind the reports and turn completions that wait
    /// on a pending Enter ([`Self::replay`]): exits and submission results
    /// come from different producers, so an exit says nothing about whether
    /// that Enter landed. Its result still arrives, and promptly: once the
    /// agent is gone, the submission's occupant guard withholds an Enter not
    /// yet written and reports failure. Delivered, the held run splits its
    /// replies between the entries as usual; failed, its final reply stays on
    /// the entry that survived; either way the release applies then. Until it
    /// does, the release is an ordering boundary: the entries and held turn
    /// completions it covers stay the released agent's, so prompts, reports
    /// and completions of the next agent on the terminal never match, promote
    /// or replay them, nor they those. A server that stops before the result
    /// saves the release, and its replacement applies it after treating that
    /// Enter as failed ([`load_in`]). Returns true if any entry changed.
    pub fn mark_terminal_gone(&mut self, terminal_id: &str, now_ms: u64) -> bool {
        let mut entries = Vec::new();
        let mut forgotten = false;
        for idx in 0..self.entries.len() {
            let entry = &self.entries[idx];
            if !self.belongs(entry, terminal_id, None) {
                continue;
            }
            let parked = self
                .consumed_reports
                .get(&entry.id)
                .is_some_and(|report| report.parked);
            if entry.state.is_open() || parked {
                entries.push(entry.id.clone());
            } else {
                if let Some(report) = self.consumed_reports.remove(&entry.id) {
                    forgotten = true;
                    remember_unmatched(
                        &mut self.retired_reports,
                        terminal_id,
                        report.request_id,
                        report.arrival,
                    );
                }
            }
        }
        let held_completions = self
            .held_completions
            .remove(terminal_id)
            .unwrap_or_default();
        // A release with nothing to retire changes nothing: skip it, so
        // closing a terminal that never logged a prompt leaves the store
        // clean.
        if entries.is_empty()
            && held_completions.is_empty()
            && !self.unmatched_reports.contains_key(terminal_id)
        {
            if forgotten {
                // Saved like any change: a server that loaded the ids back
                // would take a replacement agent's report reusing one for a
                // retry.
                self.touch();
            }
            return false;
        }
        let release = ReleasedAgent {
            entries,
            arrival: self.last_arrival,
            held_completions,
            retired: Vec::new(),
        };
        self.released
            .entry(terminal_id.to_owned())
            .or_default()
            .push(release);
        let changed = self.replay(terminal_id);
        if changed {
            self.bump(now_ms);
        } else if forgotten || self.released.contains_key(terminal_id) {
            self.touch();
        }
        changed
    }

    /// Apply the release at `at` in `terminal_id`'s queue now that nothing
    /// the released agent reported waits ([`Self::mark_terminal_gone`]): the
    /// entries it covers become `gone` if still open, and the request ids of
    /// the reports naming them (kept on the release when the entry left the
    /// log first) and the unmatched ids received by then move to
    /// [`Self::retired_reports`] by their arrival, so a delayed retry of one
    /// changes nothing. Returns true if any entry changed.
    fn finish_release(&mut self, terminal_id: &str, at: usize) -> bool {
        let Some(releases) = self.released.get_mut(terminal_id) else {
            return false;
        };
        let release = releases.remove(at);
        if releases.is_empty() {
            self.released.remove(terminal_id);
        }
        if let Some(ids) = self.unmatched_reports.get_mut(terminal_id) {
            for id in ids.extract_if(.., |id| id.arrival <= release.arrival) {
                remember_unmatched(
                    &mut self.retired_reports,
                    terminal_id,
                    id.request_id,
                    id.arrival,
                );
            }
            if ids.is_empty() {
                self.unmatched_reports.remove(terminal_id);
            }
        }
        for entry_id in &release.entries {
            if let Some(report) = self.consumed_reports.remove(entry_id) {
                remember_unmatched(
                    &mut self.retired_reports,
                    terminal_id,
                    report.request_id,
                    report.arrival,
                );
            }
        }
        for id in release.retired {
            remember_unmatched(
                &mut self.retired_reports,
                terminal_id,
                id.request_id,
                id.arrival,
            );
        }
        self.touch();
        let entries: HashSet<&str> = release.entries.iter().map(String::as_str).collect();
        self.mark_open_gone(|entry| entries.contains(entry.id.as_str()))
    }

    /// Mark every open (`working` / `queued`) entry as `gone` after a cold
    /// start: the agents run as new processes, so the turns and queued input
    /// those entries waited on did not survive, nor did their reports in
    /// flight, and no retry of a report they sent can come, so the request
    /// ids kept for one go. A live handoff keeps them, as its agents keep
    /// running. Returns true if any entry changed.
    pub fn mark_open_entries_gone(&mut self, now_ms: u64) -> bool {
        if !self.unmatched_reports.is_empty()
            || !self.consumed_reports.is_empty()
            || !self.retired_reports.is_empty()
        {
            self.unmatched_reports.clear();
            self.consumed_reports.clear();
            self.retired_reports.clear();
            self.touch();
        }
        let changed = self.mark_open_gone(|_| true);
        if changed {
            self.bump(now_ms);
        }
        changed
    }

    /// Mark the matching open entries `gone`. Returns true if any changed; the
    /// caller bumps the revision.
    fn mark_open_gone(&mut self, matches: impl Fn(&PromptLogEntry) -> bool) -> bool {
        let mut changed = false;
        for entry in &mut self.entries {
            if entry.state.is_open() && matches(entry) {
                entry.state = PromptLogState::Gone;
                self.queued_behind_log.remove(&entry.id);
                changed = true;
            }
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
        self.touch();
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
    /// `input_pending`. Production callers use [`Self::list_filtered`].
    #[cfg(test)]
    pub(crate) fn list(
        &self,
        include_guests: bool,
        limit: Option<u32>,
        before_id: Option<&str>,
        max_bytes: usize,
        needs_you_terminals: &HashSet<&str>,
    ) -> Result<PromptLogListView, &'static str> {
        self.list_filtered(
            include_guests,
            limit,
            before_id,
            max_bytes,
            needs_you_terminals,
            None,
        )
    }

    /// A `prompt_log.list` page, optionally restricted to entries belonging to one
    /// `terminal_id` (used for guest-scoped and target-filtered queries so
    /// counts, cursors, and entries never leak other panes).
    pub(crate) fn list_filtered(
        &self,
        include_guests: bool,
        limit: Option<u32>,
        before_id: Option<&str>,
        max_bytes: usize,
        needs_you_terminals: &HashSet<&str>,
        terminal_id: Option<&str>,
    ) -> Result<PromptLogListView, &'static str> {
        // Identify the oldest open entry per terminal_id (among listed
        // entries) of the agent occupying it now: the live needs-you state
        // is that agent's, never a released one's whose rows still retire.
        let mut oldest_open_by_terminal: HashMap<&str, &str> = HashMap::new();
        let mut open: u32 = 0;
        let mut unread: u32 = 0;

        for entry in &self.entries {
            if !self.is_listed(entry, include_guests) {
                continue;
            }
            if terminal_id.is_some_and(|tid| entry.terminal_id != tid) {
                continue;
            }
            if entry.state.is_open() {
                open = open.saturating_add(1);
                if self.occupant_of(entry).is_none() {
                    oldest_open_by_terminal
                        .entry(entry.terminal_id.as_str())
                        .or_insert(entry.id.as_str());
                }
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
            if terminal_id.is_some_and(|tid| entry.terminal_id != tid) {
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
                    && self.occupant_of(entry).is_none()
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
        self.touch();
    }

    /// Record a change to the stored state that leaves the listed log alone
    /// (bookkeeping only): it is saved without publishing a new revision.
    fn touch(&mut self) {
        self.generation = self.generation.saturating_add(1);
    }

    /// Apply retention (age, then count) and drop bookkeeping for removed
    /// entries. The request id of a consumption report naming a removed entry
    /// joins its terminal's unmatched ids, so a retry of it names no later
    /// prompt. A removed pending entry resolves as a failed Enter would: what
    /// waited on it on its terminal applies ([`Self::replay`]), and its own
    /// submission result changes nothing.
    fn normalize(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(MAX_AGE_MS);
        let mut removed: Vec<PromptLogEntry> = self
            .entries
            .extract_if(.., |entry| entry.created_unix_ms < cutoff)
            .collect();
        if self.entries.len() > MAX_ENTRIES {
            let excess = self.entries.len() - MAX_ENTRIES;
            removed.extend(self.entries.drain(..excess));
        }
        let mut unblocked: Vec<String> = Vec::new();
        for entry in removed {
            if self.detach_entry(&entry) && !unblocked.contains(&entry.terminal_id) {
                unblocked.push(entry.terminal_id);
            }
        }
        self.refresh_expiry();
        for terminal_id in &unblocked {
            self.advance_ready(terminal_id);
            self.replay(terminal_id);
        }
    }

    /// Drop the bookkeeping of an entry removed from the log (failed Enter or
    /// retention): its queue membership and its place in a waiting release
    /// go, and the request id of a consumption report naming it is kept
    /// ([`keep_detached_report`]), so a retry of it names no later prompt.
    /// The caller replays the terminal. Returns true if the entry's Enter
    /// was still pending.
    fn detach_entry(&mut self, entry: &PromptLogEntry) -> bool {
        self.queued_behind_log.remove(&entry.id);
        self.new_terminal_entries
            .retain(|new| new.entry_id != entry.id);
        let occupant = self.occupant_of(entry);
        if let Some(at) = occupant {
            if let Some(release) = self
                .released
                .get_mut(&entry.terminal_id)
                .and_then(|releases| releases.get_mut(at))
            {
                release.entries.retain(|id| id != &entry.id);
            }
        }
        if let Some(report) = self.consumed_reports.remove(&entry.id) {
            keep_detached_report(
                &mut self.unmatched_reports,
                &mut self.released,
                &entry.terminal_id,
                occupant,
                report.request_id,
                report.arrival,
            );
        }
        self.pending.remove(&entry.id)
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
/// guest's label (`crate::guest::store::guest_label`, or
/// `crate::guest::mcp::mcp_label` from an AI app, by `guest.via`), which the
/// log does not show. A stored text truncated at [`MAX_TEXT_BYTES`] matches as a prefix.
fn prompt_text_matches(entry: &PromptLogEntry, reported: &str) -> bool {
    let Some(text) = entry.text.as_deref() else {
        return false;
    };
    if text.trim().is_empty() {
        return false;
    }
    let matches = |submitted: &str| {
        if entry.text_truncated {
            reported.starts_with(submitted)
        } else {
            reported == submitted
        }
    };
    match (entry.author, entry.guest.as_ref()) {
        (PromptLogAuthor::Owner, _) => matches(&collapse_whitespace(text)),
        #[cfg(unix)]
        (PromptLogAuthor::Guest, Some(guest)) => {
            let label = match guest.via {
                None => crate::guest::store::guest_label(&guest.name),
                Some(crate::api::schema::TranscriptAuthorVia::Mcp) => {
                    crate::guest::mcp::mcp_label(&guest.name)
                }
            };
            matches(&collapse_whitespace(&(label + text)))
        }
        // Herdr serves guests only on unix; elsewhere no report names a guest prompt.
        #[cfg(not(unix))]
        (PromptLogAuthor::Guest, Some(_)) => false,
        (PromptLogAuthor::Guest, None) => false,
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

/// Keep the request id of a consumption report whose entry on `terminal_id`
/// left the log, so a retry of it names no later prompt: the current agent's
/// (`occupant` `None`) joins the terminal's unmatched ids by its arrival; a
/// released agent's stays with its release, which retires it once it applies
/// ([`PromptLog::finish_release`]) whether or not the entry survived.
fn keep_detached_report(
    unmatched: &mut BTreeMap<String, Vec<UnmatchedReport>>,
    released: &mut BTreeMap<String, Vec<ReleasedAgent>>,
    terminal_id: &str,
    occupant: Occupant,
    request_id: String,
    arrival: u64,
) {
    let Some(at) = occupant else {
        remember_unmatched(unmatched, terminal_id, request_id, arrival);
        return;
    };
    if let Some(release) = released
        .get_mut(terminal_id)
        .and_then(|releases| releases.get_mut(at))
    {
        release.retired.push(UnmatchedReport {
            request_id,
            arrival,
        });
    }
}

/// Keep an unmatched consumption report's request id under `terminal_id` in
/// arrival order, at most [`MAX_UNMATCHED_REPORTS`]: the newest by arrival
/// stay, so an id added late (an evicted entry's) never displaces one
/// received after it. At most [`MAX_UNMATCHED_TERMINALS`] terminals keep
/// ids: past that, the terminal whose newest id is oldest loses them, so the
/// retry history stays bounded however many terminals come and go.
fn remember_unmatched(
    unmatched: &mut BTreeMap<String, Vec<UnmatchedReport>>,
    terminal_id: &str,
    request_id: String,
    arrival: u64,
) {
    let ids = unmatched.entry(terminal_id.to_owned()).or_default();
    let at = ids.partition_point(|id| id.arrival <= arrival);
    ids.insert(
        at,
        UnmatchedReport {
            request_id,
            arrival,
        },
    );
    if ids.len() > MAX_UNMATCHED_REPORTS {
        ids.remove(0);
    }
    trim_unmatched_terminals(unmatched);
}

/// Keep the unmatched ids of at most [`MAX_UNMATCHED_TERMINALS`] terminals:
/// those whose newest id arrived last. Returns true if any terminal lost
/// them.
fn trim_unmatched_terminals(unmatched: &mut BTreeMap<String, Vec<UnmatchedReport>>) -> bool {
    fn newest(ids: &[UnmatchedReport]) -> u64 {
        ids.last().map_or(0, |id| id.arrival)
    }
    match unmatched.len().saturating_sub(MAX_UNMATCHED_TERMINALS) {
        0 => false,
        // One terminal over, as each new one makes it: drop the oldest.
        1 => {
            if let Some(oldest) = unmatched
                .iter()
                .min_by_key(|(_, ids)| newest(ids))
                .map(|(terminal_id, _)| terminal_id.clone())
            {
                unmatched.remove(&oldest);
            }
            true
        }
        // Only a store from before the cap holds more.
        excess => {
            let mut by_newest: Vec<(u64, String)> = unmatched
                .iter()
                .map(|(terminal_id, ids)| (newest(ids), terminal_id.clone()))
                .collect();
            by_newest.sort_unstable();
            for (_, terminal_id) in by_newest.into_iter().take(excess) {
                unmatched.remove(&terminal_id);
            }
            true
        }
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// The agent on its terminal `entry` belongs to ([`PromptLog::occupant_of`]),
/// read from the releases alone so the caller can change the rest meanwhile.
fn occupant_in(
    released: &BTreeMap<String, Vec<ReleasedAgent>>,
    entry: &PromptLogEntry,
) -> Occupant {
    released
        .get(&entry.terminal_id)?
        .iter()
        .position(|release| release.entries.contains(&entry.id))
}

/// The turn completions `occupant` on `terminal_id` still holds, borrowed from
/// the two queues alone so the caller can read the entries meanwhile.
fn held_in<'a>(
    released: &'a mut BTreeMap<String, Vec<ReleasedAgent>>,
    held_completions: &'a mut BTreeMap<String, Vec<HeldCompletion>>,
    terminal_id: &str,
    occupant: Occupant,
) -> Option<&'a mut Vec<HeldCompletion>> {
    match occupant {
        Some(at) => released
            .get_mut(terminal_id)?
            .get_mut(at)
            .map(|release| &mut release.held_completions),
        None => held_completions.get_mut(terminal_id),
    }
}

/// Load the prompt log from `dir` leniently. Entries past retention are
/// dropped and the store comes back dirty, so the next save persists the drop.
/// Open entries load as saved, with the consumption reports and turn
/// completions saved with them, for a live handoff whose agents keep running;
/// a cold start retires them ([`PromptLog::mark_open_entries_gone`]). No entry
/// is pending after a load, so what a pending entry held back applies now, as
/// if its Enter had failed ([`PromptLog::replay`]), and so do the agent
/// releases saved behind it ([`PromptLog::mark_terminal_gone`]).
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
    let released = parsed.releases;
    let last_arrival = parsed
        .reports
        .values()
        .map(|report| report.arrival)
        .chain(
            parsed
                .unmatched_reports
                .values()
                .flatten()
                .map(|id| id.arrival),
        )
        .chain(
            parsed
                .retired_reports
                .values()
                .flatten()
                .map(|id| id.arrival),
        )
        .chain(released.values().flatten().map(|release| release.arrival))
        .max()
        .unwrap_or(0);
    let mut log = PromptLog {
        entries: parsed.entries,
        revision: parsed.revision,
        consumed_reports: parsed.reports.into_iter().collect(),
        unmatched_reports: parsed.unmatched_reports,
        retired_reports: parsed.retired_reports,
        held_completions: parsed.held_completions,
        released,
        last_arrival,
        ..PromptLog::default()
    };
    log.normalize(now_ms);
    let mut changed = log.entries.len() != stored;
    // A store from before the terminal cap can hold more retry history.
    let trimmed = trim_unmatched_terminals(&mut log.unmatched_reports)
        | trim_unmatched_terminals(&mut log.retired_reports);
    let mut waiting: Vec<String> = log.held_completions.keys().cloned().collect();
    waiting.extend(log.released.keys().cloned());
    waiting.extend(
        log.entries
            .iter()
            .filter(|entry| {
                log.consumed_reports
                    .get(&entry.id)
                    .is_some_and(|report| report.parked)
            })
            .map(|entry| entry.terminal_id.clone()),
    );
    waiting.sort_unstable();
    waiting.dedup();
    for terminal_id in &waiting {
        changed |= log.replay(terminal_id);
    }
    if changed {
        log.revision = log.revision.saturating_add(1);
    }
    if changed || trimmed || !waiting.is_empty() {
        log.touch();
    }
    log
}

/// Persist a snapshot to `dir` under the lock sidecar with an atomic
/// owner-only write.
pub(crate) fn save_snapshot_in(dir: &Path, snapshot: &PromptLogSnapshot) -> std::io::Result<()> {
    with_lock_in(dir, || {
        let path = store_path_in(dir);
        let json = serde_json::to_vec_pretty(&snapshot.file)?;
        super::write_private(&path, &json)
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
            via: None,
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
        assert_eq!(snapshot.file.entries.len(), 1);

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

        // An AI app's prompt arrives behind the grant's own label, which is not
        // that of a HerdrUp guest with the same name and words waiting before it.
        let from_guest = chat(
            &mut log,
            1_440,
            "term-1",
            PromptLogAuthor::Guest,
            "check it",
            true,
        );
        let from_app = log.record_chat_prompt(
            1_450,
            "w1:p1".into(),
            "term-1".into(),
            Some("omp".into()),
            Some("jarvis".into()),
            PromptLogAuthor::Guest,
            Some(PromptLogGuest {
                id: "mcp-1".into(),
                name: "alice".into(),
                via: Some(crate::api::schema::TranscriptAuthorVia::Mcp),
            }),
            "check it",
            true,
        );
        assert!(log.settle_chat_prompt(&from_app, true, 1_450));
        assert!(!report(
            &mut log,
            "term-1",
            Some("bob (via MCP): check it"),
            None,
            2_510
        ));
        assert!(report(
            &mut log,
            "term-1",
            Some("alice (via MCP): check it"),
            None,
            2_520
        ));
        assert_eq!(state_of(&log, &from_app), Some(PromptLogState::Working));
        assert_eq!(state_of(&log, &from_guest), Some(PromptLogState::Replied));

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
        log.mark_saved(log.generation());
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
        loaded.mark_saved(snapshot.generation());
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
        log.mark_saved(snap.generation());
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

    // Report attribution: delivery, completion, retries and handoff.

    /// Save the log as a live handoff does and load it in the replacement.
    fn hand_off(log: &PromptLog, now_ms: u64) -> PromptLog {
        let dir = temp_dir("handoff");
        save_snapshot_in(&dir, &log.dirty_snapshot().expect("dirty")).unwrap();
        let loaded = load_in(&dir, now_ms);
        let _ = std::fs::remove_dir_all(&dir);
        loaded
    }

    fn replied(reply: &str) -> Option<(PromptLogState, Option<String>)> {
        Some((PromptLogState::Replied, Some(reply.into())))
    }

    #[test]
    fn review_independent_panes_reuse_request_id() {
        let mut log = PromptLog::default();
        let mut panes = Vec::new();
        for terminal in ["term-1", "term-2"] {
            let first = chat(
                &mut log,
                1_000,
                terminal,
                PromptLogAuthor::Owner,
                "first",
                false,
            );
            let second = chat(
                &mut log,
                1_100,
                terminal,
                PromptLogAuthor::Owner,
                "second",
                true,
            );
            panes.push((terminal, first, second));
        }
        // Request ids are unique per client only: the same id from another
        // pane is another report, whether that one matched an entry or not.
        assert!(!log.advance_consumed("term-3", "7", Some("typed"), None, 1_900));
        for (terminal, first, second) in &panes {
            assert!(log.advance_consumed(terminal, "7", Some("second"), Some("first done"), 2_000));
            assert_eq!(reply_of(&log, first), replied("first done"));
            assert_eq!(state_of(&log, second), Some(PromptLogState::Working));
        }
    }

    #[test]
    fn review_other_pane_traffic_does_not_forget_a_recent_matching_report() {
        let mut log = PromptLog::default();
        chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "go",
            false,
        );
        let matched = chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "again",
            true,
        );
        assert!(log.advance_consumed("term-1", "matched", Some("again"), Some("go done"), 2_000));
        assert!(!log.advance_consumed("term-1", "unmatched", Some("typed"), None, 2_100));
        // Another pane reports many prompts typed in its terminal.
        for n in 0..64 {
            let request_id = format!("other-{n}");
            assert!(!log.advance_consumed("term-2", &request_id, Some("there"), None, 2_200));
        }
        // Both texts are queued again; the retries name neither prompt.
        let next = chat(
            &mut log,
            2_300,
            "term-1",
            PromptLogAuthor::Owner,
            "again",
            true,
        );
        let typed = chat(
            &mut log,
            2_400,
            "term-1",
            PromptLogAuthor::Owner,
            "typed",
            true,
        );
        let revision = log.revision();
        assert!(!log.advance_consumed("term-1", "matched", Some("again"), Some("go done"), 2_500));
        assert!(!log.advance_consumed("term-1", "unmatched", Some("typed"), None, 2_600));
        assert_eq!(log.revision(), revision);
        assert_eq!(state_of(&log, &matched), Some(PromptLogState::Working));
        assert_eq!(state_of(&log, &next), Some(PromptLogState::Queued));
        assert_eq!(state_of(&log, &typed), Some(PromptLogState::Queued));
    }

    #[test]
    fn a_retried_report_that_matched_nothing_names_no_prompt_queued_since() {
        let mut log = PromptLog::default();
        let first = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "first",
            false,
        );
        // Typed in the terminal: no entry has the text.
        assert!(!log.advance_consumed("term-1", "r1", Some("x"), Some("stale"), 2_000));
        let queued = chat(&mut log, 2_100, "term-1", PromptLogAuthor::Owner, "x", true);
        // The transport retries the report once that prompt is queued.
        assert!(!log.advance_consumed("term-1", "r1", Some("x"), Some("stale"), 2_200));
        assert_eq!(
            reply_of(&log, &first),
            Some((PromptLogState::Working, None))
        );
        assert_eq!(state_of(&log, &queued), Some(PromptLogState::Queued));
    }

    #[test]
    fn a_retried_report_whose_prompts_enter_failed_names_no_prompt_queued_since() {
        let mut log = PromptLog::default();
        let first = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "first",
            false,
        );
        let failed = pending_chat(&mut log, 1_100, "term-1", PromptLogAuthor::Owner, "x", true);
        // The report names `failed`, whose Enter then fails: the agent took
        // the same text typed in the terminal.
        assert!(!log.advance_consumed("term-1", "r1", Some("x"), Some("stale"), 2_000));
        assert!(!log.settle_chat_prompt(&failed, false, 2_100));
        let queued = chat(&mut log, 2_200, "term-1", PromptLogAuthor::Owner, "x", true);
        assert!(!log.advance_consumed("term-1", "r1", Some("x"), Some("stale"), 2_300));
        assert_eq!(
            reply_of(&log, &first),
            Some((PromptLogState::Working, None))
        );
        assert_eq!(state_of(&log, &queued), Some(PromptLogState::Queued));
    }

    #[test]
    fn review_handoff_before_first_consumption_report() {
        let mut log = PromptLog::default();
        let first = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "same",
            false,
        );
        let second = chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "same",
            true,
        );
        let mut log = hand_off(&log, 1_500);
        // The run's first prompt is reported after the handoff: it names
        // `first`, which is already working.
        assert!(!log.advance_consumed("term-1", "r1", Some("same"), None, 2_000));
        assert_eq!(state_of(&log, &first), Some(PromptLogState::Working));
        assert_eq!(state_of(&log, &second), Some(PromptLogState::Queued));
        assert!(log.advance_consumed("term-1", "r2", Some("same"), Some("first done"), 2_100));
        assert_eq!(reply_of(&log, &first), replied("first done"));
        assert_eq!(state_of(&log, &second), Some(PromptLogState::Working));
    }

    #[test]
    fn review_handoff_between_report_and_network_retry() {
        let mut log = PromptLog::default();
        let first = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "same",
            false,
        );
        let second = chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "same",
            true,
        );
        assert!(!log.advance_consumed("term-1", "r1", Some("same"), None, 1_200));
        let mut log = hand_off(&log, 1_500);
        // The transport retries `r1` against the replacement server.
        assert!(!log.advance_consumed("term-1", "r1", Some("same"), None, 2_000));
        assert_eq!(state_of(&log, &first), Some(PromptLogState::Working));
        assert_eq!(state_of(&log, &second), Some(PromptLogState::Queued));
        assert!(log.advance_consumed("term-1", "r2", Some("same"), Some("first done"), 2_100));
        assert_eq!(reply_of(&log, &first), replied("first done"));
        assert_eq!(state_of(&log, &second), Some(PromptLogState::Working));
    }

    #[test]
    fn a_handoff_saves_a_report_that_changed_no_listed_entry() {
        let mut log = PromptLog::default();
        let first = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "same",
            false,
        );
        let second = chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "same",
            true,
        );
        let mut log = hand_off(&log, 1_200);
        assert!(!log.is_dirty());
        // Naming the working entry changes nothing listed, so no revision is
        // published, but the report is state the next handoff must carry.
        let revision = log.revision();
        assert!(!log.advance_consumed("term-1", "r1", Some("same"), None, 1_300));
        assert_eq!(log.revision(), revision);
        assert!(log.is_dirty());
        let mut log = hand_off(&log, 1_500);
        assert!(log.advance_consumed("term-1", "r2", Some("same"), Some("first done"), 2_000));
        assert_eq!(reply_of(&log, &first), replied("first done"));
        assert_eq!(state_of(&log, &second), Some(PromptLogState::Working));
    }

    #[test]
    fn a_report_retried_after_a_handoff_names_no_prompt_once_its_own_finished() {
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
            "same",
            true,
        );
        assert!(log.advance_consumed("term-1", "r1", Some("same"), Some("go done"), 1_200));
        assert!(log.complete_turn("term-1", TurnOutcome::Completed, 1_300, Some("same done")));
        let busy = chat(
            &mut log,
            1_400,
            "term-1",
            PromptLogAuthor::Owner,
            "busy",
            false,
        );
        let again = chat(
            &mut log,
            1_500,
            "term-1",
            PromptLogAuthor::Owner,
            "same",
            true,
        );
        let mut log = hand_off(&log, 1_600);
        // The transport retries `r1` against the replacement server.
        assert!(!log.advance_consumed("term-1", "r1", Some("same"), Some("go done"), 2_000));
        assert_eq!(reply_of(&log, &go), replied("go done"));
        assert_eq!(reply_of(&log, &first), replied("same done"));
        assert_eq!(reply_of(&log, &busy), Some((PromptLogState::Working, None)));
        assert_eq!(state_of(&log, &again), Some(PromptLogState::Queued));
    }

    #[test]
    fn review_report_then_idle_then_successful_enter_splits_the_replies() {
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
        // The agent reports `second` entering the run, then finishes the run,
        // before Herdr hears that `second`'s Enter landed.
        assert!(!log.advance_consumed("term-1", "r1", Some("second"), Some("first done"), 2_000));
        assert!(!log.complete_turn("term-1", TurnOutcome::Completed, 2_100, Some("second done")));
        assert_eq!(state_of(&log, &first), Some(PromptLogState::Working));
        assert!(log.settle_chat_prompt(&second, true, 2_200));
        assert_eq!(reply_of(&log, &first), replied("first done"));
        assert_eq!(reply_of(&log, &second), replied("second done"));
    }

    #[test]
    fn review_matching_unlogged_input_does_not_lose_the_final_reply_when_logged_enter_fails() {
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
        // The report and the run's end come from the same text typed in the
        // terminal; the logged Enter then fails.
        assert!(!log.advance_consumed("term-1", "r1", Some("second"), Some("first done"), 2_000));
        assert!(!log.complete_turn("term-1", TurnOutcome::Completed, 2_100, Some("second done")));
        assert!(log.settle_chat_prompt(&second, false, 2_200));
        assert_eq!(state_of(&log, &second), None);
        assert_eq!(reply_of(&log, &first), replied("second done"));
    }

    #[test]
    fn a_pending_first_prompt_gets_its_reply_when_a_report_and_the_turn_end_overtake_its_enter() {
        let mut log = PromptLog::default();
        let first = pending_chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "x",
            false,
        );
        let second = chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "y",
            false,
        );
        assert_eq!(state_of(&log, &second), Some(PromptLogState::Queued));
        assert!(!log.advance_consumed("term-1", "r1", Some("y"), Some("x done"), 2_000));
        assert!(!log.complete_turn("term-1", TurnOutcome::Completed, 2_100, Some("y done")));
        assert!(log.settle_chat_prompt(&first, true, 2_200));
        assert_eq!(reply_of(&log, &first), replied("x done"));
        assert_eq!(reply_of(&log, &second), replied("y done"));
    }

    #[test]
    fn a_report_received_after_a_held_turn_end_applies_after_it() {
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
        assert!(!log.advance_consumed("term-1", "r1", Some("second"), Some("first done"), 2_000));
        assert!(!log.complete_turn("term-1", TurnOutcome::Completed, 2_100, Some("second done")));
        // The next run starts with a prompt sent once the agent was idle.
        let third = chat(
            &mut log,
            2_200,
            "term-1",
            PromptLogAuthor::Owner,
            "third",
            false,
        );
        assert!(!log.advance_consumed("term-1", "r2", Some("third"), None, 2_300));
        assert!(log.settle_chat_prompt(&second, true, 2_400));
        assert_eq!(reply_of(&log, &first), replied("first done"));
        assert_eq!(reply_of(&log, &second), replied("second done"));
        assert_eq!(state_of(&log, &third), Some(PromptLogState::Working));
    }

    #[test]
    fn a_handoff_applies_held_turn_ends_as_if_the_pending_enter_failed() {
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
        assert!(!log.advance_consumed("term-1", "r1", Some("second"), Some("first done"), 2_000));
        assert!(!log.complete_turn("term-1", TurnOutcome::Completed, 2_100, Some("second done")));
        // The replacement never hears `second`'s submission result.
        let mut log = hand_off(&log, 2_200);
        assert_eq!(state_of(&log, &second), None);
        assert_eq!(reply_of(&log, &first), replied("second done"));
        // A retry of the report names no prompt queued since.
        let busy = chat(
            &mut log,
            2_300,
            "term-1",
            PromptLogAuthor::Owner,
            "busy",
            false,
        );
        let queued = chat(
            &mut log,
            2_400,
            "term-1",
            PromptLogAuthor::Owner,
            "second",
            true,
        );
        assert!(!log.advance_consumed("term-1", "r1", Some("second"), Some("first done"), 2_500));
        assert_eq!(reply_of(&log, &busy), Some((PromptLogState::Working, None)));
        assert_eq!(state_of(&log, &queued), Some(PromptLogState::Queued));
    }

    /// `first` is working and `second`'s Enter is still pending when the agent
    /// reports taking `second` into the run, then finishes the run.
    fn hold_a_run_on_a_pending_enter(log: &mut PromptLog) -> (String, String) {
        let first = chat(log, 1_000, "term-1", PromptLogAuthor::Owner, "first", false);
        let second = pending_chat(log, 1_100, "term-1", PromptLogAuthor::Owner, "second", true);
        assert!(!log.advance_consumed("term-1", "r1", Some("second"), Some("first done"), 2_000));
        assert!(!log.complete_turn("term-1", TurnOutcome::Completed, 2_100, Some("second done")));
        (first, second)
    }

    #[test]
    fn review_exit_before_a_successful_enter_acknowledgement_splits_the_replies() {
        let mut log = PromptLog::default();
        let (first, second) = hold_a_run_on_a_pending_enter(&mut log);
        // Herdr handles the agent's exit before `second`'s submission result.
        log.mark_terminal_gone("term-1", 2_200);
        log.settle_chat_prompt(&second, true, 2_300);
        assert_eq!(reply_of(&log, &first), replied("first done"));
        assert_eq!(reply_of(&log, &second), replied("second done"));
    }

    #[test]
    fn an_agent_that_exits_while_a_turn_end_is_held_keeps_the_reply_it_gave_if_the_enter_fails() {
        let mut log = PromptLog::default();
        let (first, second) = hold_a_run_on_a_pending_enter(&mut log);
        assert!(!log.mark_terminal_gone("term-1", 2_200));
        assert_eq!(
            reply_of(&log, &first),
            Some((PromptLogState::Working, None))
        );
        assert!(log.settle_chat_prompt(&second, false, 2_300));
        assert_eq!(reply_of(&log, &first), replied("second done"));
        assert_eq!(state_of(&log, &second), None);
        assert!(!log.unmatched_reports.contains_key("term-1"));
    }

    #[test]
    fn an_exit_whose_pending_enter_never_settles_applies_after_a_handoff() {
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
        assert!(!log.advance_consumed("term-1", "r1", Some("second"), Some("first done"), 2_000));
        assert!(!log.mark_terminal_gone("term-1", 2_100));
        assert_eq!(state_of(&log, &first), Some(PromptLogState::Working));
        // The server stops before `second`'s submission result; the
        // replacement treats that Enter as failed, then applies the exit.
        let log = hand_off(&log, 2_200);
        assert_eq!(state_of(&log, &first), Some(PromptLogState::Gone));
        assert_eq!(state_of(&log, &second), None);
    }

    #[test]
    fn an_exit_with_nothing_waiting_on_a_pending_enter_retires_the_entries_at_once() {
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
        assert!(log.mark_terminal_gone("term-1", 2_000));
        assert_eq!(state_of(&log, &first), Some(PromptLogState::Gone));
        assert!(log.settle_chat_prompt(&second, true, 2_100));
        assert_eq!(state_of(&log, &second), Some(PromptLogState::Gone));
    }

    #[test]
    fn review_pending_blocker_evicted_before_its_acknowledgement_lets_the_held_run_settle() {
        let mut log = PromptLog::default();
        chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "a",
            false,
        );
        let blocker = pending_chat(&mut log, 1_100, "term-1", PromptLogAuthor::Owner, "b", true);
        let third = chat(&mut log, 1_200, "term-1", PromptLogAuthor::Owner, "c", true);
        assert!(!log.advance_consumed("term-1", "r1", Some("c"), Some("b done"), 2_000));
        assert!(!log.complete_turn("term-1", TurnOutcome::Completed, 2_100, Some("c done")));
        assert_eq!(state_of(&log, &third), Some(PromptLogState::Queued));
        // Another agent's prompts push the first two entries past the cap.
        for i in 0..MAX_ENTRIES - 1 {
            chat(
                &mut log,
                3_000 + i as u64,
                "term-2",
                PromptLogAuthor::Owner,
                "other",
                false,
            );
        }
        assert_eq!(state_of(&log, &blocker), None);
        assert_eq!(reply_of(&log, &third), replied("c done"));
        // The evicted entry's late acknowledgement changes nothing.
        assert!(!log.settle_chat_prompt(&blocker, true, 4_000));
        assert_eq!(reply_of(&log, &third), replied("c done"));
    }

    #[test]
    fn review_retry_after_its_matched_entry_was_evicted_is_ignored() {
        let mut log = PromptLog::default();
        let first = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "first",
            false,
        );
        let same = chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "same",
            true,
        );
        assert!(log.advance_consumed("term-1", "r1", Some("same"), Some("first done"), 2_000));
        assert_eq!(reply_of(&log, &first), replied("first done"));
        // Retention drops both entries before the report's transport retry.
        for i in 0..MAX_ENTRIES {
            chat(
                &mut log,
                3_000 + i as u64,
                "term-2",
                PromptLogAuthor::Owner,
                "other",
                false,
            );
        }
        assert_eq!(state_of(&log, &same), None);
        let busy = chat(
            &mut log,
            4_000,
            "term-1",
            PromptLogAuthor::Owner,
            "busy",
            false,
        );
        let again = chat(
            &mut log,
            4_100,
            "term-1",
            PromptLogAuthor::Owner,
            "same",
            true,
        );
        assert!(!log.advance_consumed("term-1", "r1", Some("same"), Some("stale"), 4_200));
        assert_eq!(reply_of(&log, &busy), Some((PromptLogState::Working, None)));
        assert_eq!(state_of(&log, &again), Some(PromptLogState::Queued));
    }

    #[test]
    fn a_snapshot_without_report_bookkeeping_loads_clean() {
        let mut log = PromptLog::default();
        let id = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "go",
            false,
        );
        let dir = temp_dir("bookkeeping-free");
        let old = serde_json::json!({ "revision": 7, "entries": log.entries() });
        std::fs::write(store_path_in(&dir), old.to_string()).unwrap();
        let mut loaded = load_in(&dir, 2_000);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(loaded.revision(), 7);
        assert!(!loaded.is_dirty());
        assert!(loaded.complete_turn("term-1", TurnOutcome::Completed, 2_100, Some("done")));
        assert_eq!(reply_of(&loaded, &id), replied("done"));
    }

    #[test]
    fn review_same_terminal_restart_keeps_the_replacement_agents_prompt() {
        let mut log = PromptLog::default();
        let (first, second) = hold_a_run_on_a_pending_enter(&mut log);
        // The old agent exits; an in-place restart keeps the terminal id and
        // the replacement agent takes a new prompt before the old Enter's
        // result arrives on its own event path.
        assert!(!log.mark_terminal_gone("term-1", 2_200));
        let new = chat(
            &mut log,
            2_300,
            "term-1",
            PromptLogAuthor::Owner,
            "new",
            false,
        );
        log.settle_chat_prompt(&second, true, 2_400);
        assert_eq!(reply_of(&log, &first), replied("first done"));
        assert_eq!(reply_of(&log, &second), replied("second done"));
        assert_eq!(state_of(&log, &new), Some(PromptLogState::Working));
        assert!(log.complete_turn(
            "term-1",
            TurnOutcome::Completed,
            2_500,
            Some("new agent reply")
        ));
        assert_eq!(reply_of(&log, &new), replied("new agent reply"));
    }

    #[test]
    fn review_delayed_retry_of_a_retired_report_id_is_ignored() {
        let mut log = PromptLog::default();
        chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "busy",
            false,
        );
        let old = chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "same",
            true,
        );
        assert!(log.advance_consumed("term-1", "r1", Some("same"), None, 1_200));
        assert_eq!(state_of(&log, &old), Some(PromptLogState::Working));
        assert!(log.complete_turn("term-1", TurnOutcome::Completed, 1_300, Some("old done")));
        assert_eq!(reply_of(&log, &old), replied("old done"));
        log.mark_terminal_gone("term-1", 1_400);
        // The replacement agent: same terminal, hook source and label, and a
        // queued prompt with the same text.
        chat(
            &mut log,
            2_000,
            "term-1",
            PromptLogAuthor::Owner,
            "busy",
            false,
        );
        let new = chat(
            &mut log,
            2_100,
            "term-1",
            PromptLogAuthor::Owner,
            "same",
            true,
        );
        // A delayed retry of the old report is a no-op, across a handoff too.
        assert!(!log.advance_consumed("term-1", "r1", Some("same"), None, 2_200));
        let mut log = hand_off(&log, 2_250);
        assert!(!log.advance_consumed("term-1", "r1", Some("same"), None, 2_300));
        assert_eq!(state_of(&log, &new), Some(PromptLogState::Queued));
        assert_eq!(reply_of(&log, &old), replied("old done"));
        // A fresh id still applies to the replacement's prompt.
        assert!(log.advance_consumed("term-1", "r2", Some("same"), None, 2_400));
        assert_eq!(state_of(&log, &new), Some(PromptLogState::Working));
    }

    #[test]
    fn review_recent_unmatched_retry_survives_old_row_evictions() {
        let mut log = PromptLog::default();
        // 32 matched rows on term-1, oldest in the log.
        for i in 0..MAX_UNMATCHED_REPORTS as u64 {
            let text = format!("old {i}");
            chat(
                &mut log,
                1_000 + i,
                "term-1",
                PromptLogAuthor::Owner,
                &text,
                false,
            );
            log.advance_consumed("term-1", &format!("old-{i}"), Some(&text), None, 1_000 + i);
            log.complete_turn("term-1", TurnOutcome::Completed, 1_000 + i, Some("done"));
        }
        // Fill the log.
        for i in 0..(MAX_ENTRIES - MAX_UNMATCHED_REPORTS) as u64 {
            chat(
                &mut log,
                2_000 + i,
                "term-2",
                PromptLogAuthor::Owner,
                "other",
                false,
            );
        }
        assert_eq!(log.entries().len(), MAX_ENTRIES);
        // A recent report on term-1 matches nothing.
        assert!(!log.advance_consumed("term-1", "recent", Some("nothing"), None, 3_000));
        // Activity on another terminal evicts the 32 old term-1 rows.
        for i in 0..MAX_UNMATCHED_REPORTS as u64 {
            chat(
                &mut log,
                3_100 + i,
                "term-2",
                PromptLogAuthor::Owner,
                "other",
                false,
            );
        }
        assert!(log
            .entries()
            .iter()
            .all(|entry| entry.terminal_id == "term-2"));
        let busy = chat(
            &mut log,
            4_000,
            "term-1",
            PromptLogAuthor::Owner,
            "busy",
            false,
        );
        let queued = chat(
            &mut log,
            4_100,
            "term-1",
            PromptLogAuthor::Owner,
            "same",
            true,
        );
        // The transport retry of the recent report changes nothing.
        assert!(!log.advance_consumed("term-1", "recent", Some("same"), Some("stale"), 4_200));
        assert_eq!(reply_of(&log, &busy), Some((PromptLogState::Working, None)));
        assert_eq!(state_of(&log, &queued), Some(PromptLogState::Queued));
    }

    #[test]
    fn a_store_with_bare_unmatched_ids_loads() {
        let mut log = PromptLog::default();
        let kept = chat(
            &mut log,
            1_100,
            "term-2",
            PromptLogAuthor::Owner,
            "same",
            true,
        );
        let dir = temp_dir("bare-bookkeeping");
        let old = serde_json::json!({
            "revision": 3,
            "entries": log.entries(),
            "unmatched_reports": { "term-2": ["r2"] },
        });
        std::fs::write(store_path_in(&dir), old.to_string()).unwrap();
        let mut loaded = load_in(&dir, 2_000);
        let _ = std::fs::remove_dir_all(&dir);
        // A retry of the bare unmatched id still names no prompt.
        assert!(!loaded.advance_consumed("term-2", "r2", Some("same"), None, 2_100));
        assert_eq!(state_of(&loaded, &kept), Some(PromptLogState::Queued));
        assert!(!loaded.consumed_reports.contains_key(&kept));
    }

    /// The old agent reported taking `steered` into its run and exited before
    /// `steered`'s Enter was acknowledged, so its release waits on that
    /// result. Returns `(first, steered)`.
    fn release_behind_a_pending_enter(log: &mut PromptLog) -> (String, String) {
        let first = chat(log, 1_000, "term-1", PromptLogAuthor::Owner, "first", false);
        let steered = pending_chat(
            log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "old steered",
            true,
        );
        assert!(!log.advance_consumed(
            "term-1",
            "r1",
            Some("old steered"),
            Some("first done"),
            2_000
        ));
        assert!(!log.mark_terminal_gone("term-1", 2_100));
        (first, steered)
    }

    /// After the release of [`release_behind_a_pending_enter`] applied: the
    /// replacement agent works on a prompt with a queued one carrying the
    /// old steered prompt's text. A retry of the old report (`r1`) changes
    /// nothing, across a handoff too, while a fresh id applies.
    fn assert_old_retry_ignored_by_the_replacement(mut log: PromptLog) {
        assert!(!log.released.contains_key("term-1"));
        let busy = chat(
            &mut log,
            3_000,
            "term-1",
            PromptLogAuthor::Owner,
            "busy",
            false,
        );
        let queued = chat(
            &mut log,
            3_100,
            "term-1",
            PromptLogAuthor::Owner,
            "old steered",
            true,
        );
        for handed_off in [false, true] {
            if handed_off {
                log = hand_off(&log, 3_250);
            }
            assert!(!log.advance_consumed(
                "term-1",
                "r1",
                Some("old steered"),
                Some("wrong reply from old agent"),
                3_300
            ));
            assert_eq!(reply_of(&log, &busy), Some((PromptLogState::Working, None)));
            assert_eq!(state_of(&log, &queued), Some(PromptLogState::Queued));
        }
        assert!(log.advance_consumed(
            "term-1",
            "r2",
            Some("old steered"),
            Some("busy done"),
            3_400
        ));
        assert_eq!(reply_of(&log, &busy), replied("busy done"));
        assert_eq!(state_of(&log, &queued), Some(PromptLogState::Working));
    }

    #[test]
    fn review_release_retires_the_report_of_a_prompt_whose_enter_failed() {
        let mut log = PromptLog::default();
        let (first, steered) = release_behind_a_pending_enter(&mut log);
        // The failed Enter removes the steered prompt, and its report with
        // it, before the release applies.
        assert!(log.settle_chat_prompt(&steered, false, 2_200));
        assert_eq!(state_of(&log, &first), Some(PromptLogState::Gone));
        assert_old_retry_ignored_by_the_replacement(log);
    }

    #[test]
    fn review_release_retires_the_report_of_a_prompt_a_handoff_left_out() {
        let mut log = PromptLog::default();
        let (first, _steered) = release_behind_a_pending_enter(&mut log);
        // The handoff saves neither the pending prompt nor its report; the
        // replacement server applies the release on load.
        let log = hand_off(&log, 2_200);
        assert_eq!(state_of(&log, &first), Some(PromptLogState::Gone));
        assert_old_retry_ignored_by_the_replacement(log);
    }

    #[test]
    fn review_retired_retry_history_keeps_the_newest_ids_at_capacity() {
        let mut log = PromptLog::default();
        // 32 reports on term-1 naming prompts their runs answered.
        for i in 0..MAX_UNMATCHED_REPORTS as u64 {
            let text = format!("old {i}");
            chat(
                &mut log,
                1_000 + i,
                "term-1",
                PromptLogAuthor::Owner,
                &text,
                false,
            );
            log.advance_consumed("term-1", &format!("old-{i}"), Some(&text), None, 1_000 + i);
            log.complete_turn("term-1", TurnOutcome::Completed, 1_000 + i, Some("done"));
        }
        // A newer report on term-1 matches nothing, then one arrives on
        // another terminal.
        assert!(!log.advance_consumed("term-1", "recent", Some("nothing"), None, 2_000));
        assert!(!log.advance_consumed("term-2", "elsewhere", Some("nothing"), None, 2_100));
        log.mark_terminal_gone("term-1", 2_200);
        assert!(!log.released.contains_key("term-1"));
        assert_eq!(log.retired_reports["term-1"].len(), MAX_UNMATCHED_REPORTS);
        let busy = chat(
            &mut log,
            3_000,
            "term-1",
            PromptLogAuthor::Owner,
            "busy",
            false,
        );
        let queued = chat(
            &mut log,
            3_100,
            "term-1",
            PromptLogAuthor::Owner,
            "same",
            true,
        );
        // The newest retired id stays: its retry changes nothing.
        assert!(!log.advance_consumed("term-1", "recent", Some("same"), Some("stale"), 3_200));
        assert_eq!(reply_of(&log, &busy), Some((PromptLogState::Working, None)));
        assert_eq!(state_of(&log, &queued), Some(PromptLogState::Queued));
    }

    #[test]
    fn review_replacement_typed_prompt_keeps_its_reply_off_the_old_agents_prompt() {
        for delivered in [true, false] {
            let mut log = PromptLog::default();
            let (first, steered) = release_behind_a_pending_enter(&mut log);
            // The replacement agent on the same terminal runs a prompt typed
            // in the terminal before the old Enter's result arrives.
            let typed = log
                .record_terminal_prompt(
                    2_200,
                    "w1:p1".into(),
                    "term-1".into(),
                    Some("omp".into()),
                    None,
                    None,
                )
                .expect("the replacement's typed prompt is logged");
            assert!(log.complete_turn(
                "term-1",
                TurnOutcome::Completed,
                2_300,
                Some("replacement reply")
            ));
            assert_eq!(reply_of(&log, &typed), replied("replacement reply"));
            assert!(log.settle_chat_prompt(&steered, delivered, 2_400));
            assert_eq!(reply_of(&log, &typed), replied("replacement reply"));
            if delivered {
                assert_eq!(reply_of(&log, &first), replied("first done"));
                assert_eq!(reply_of(&log, &steered), Some((PromptLogState::Gone, None)));
            } else {
                assert_eq!(reply_of(&log, &first), Some((PromptLogState::Gone, None)));
                assert_eq!(state_of(&log, &steered), None);
            }
        }
    }

    #[test]
    fn review_replacement_report_names_its_own_prompt_not_the_old_agents() {
        let mut log = PromptLog::default();
        chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "busy",
            false,
        );
        let old_same = chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "same",
            true,
        );
        let blocker = pending_chat(&mut log, 1_200, "term-1", PromptLogAuthor::Owner, "b", true);
        assert!(!log.advance_consumed("term-1", "r1", Some("b"), Some("old"), 2_000));
        assert!(!log.mark_terminal_gone("term-1", 2_100));
        // The replacement agent was idle: its first prompt takes the turn.
        let go = chat(
            &mut log,
            2_200,
            "term-1",
            PromptLogAuthor::Owner,
            "go",
            false,
        );
        assert_eq!(state_of(&log, &go), Some(PromptLogState::Working));
        let new_same = chat(
            &mut log,
            2_300,
            "term-1",
            PromptLogAuthor::Owner,
            "same",
            true,
        );
        // The replacement reuses a request id the old agent sent.
        assert!(log.advance_consumed("term-1", "r1", Some("same"), Some("go done"), 2_400));
        assert_eq!(reply_of(&log, &go), replied("go done"));
        assert_eq!(state_of(&log, &new_same), Some(PromptLogState::Working));
        assert_eq!(state_of(&log, &old_same), Some(PromptLogState::Queued));
        // The old agent's report applies to its own prompts only.
        assert!(log.settle_chat_prompt(&blocker, true, 2_500));
        assert_eq!(reply_of(&log, &old_same), replied("old"));
        assert_eq!(state_of(&log, &blocker), Some(PromptLogState::Gone));
        assert_eq!(reply_of(&log, &go), replied("go done"));
        assert_eq!(state_of(&log, &new_same), Some(PromptLogState::Working));
    }

    #[test]
    fn a_replacement_released_while_the_old_release_waits_retires_only_its_own_prompts() {
        let mut log = PromptLog::default();
        let (first, steered) = release_behind_a_pending_enter(&mut log);
        let new = chat(
            &mut log,
            2_200,
            "term-1",
            PromptLogAuthor::Owner,
            "new",
            false,
        );
        assert!(log.mark_terminal_gone("term-1", 2_300));
        assert_eq!(state_of(&log, &new), Some(PromptLogState::Gone));
        assert_eq!(state_of(&log, &first), Some(PromptLogState::Working));
        assert!(log.settle_chat_prompt(&steered, true, 2_400));
        assert_eq!(reply_of(&log, &first), replied("first done"));
        assert_eq!(state_of(&log, &steered), Some(PromptLogState::Gone));
        assert!(log.released.is_empty());
        // A third agent on the terminal starts clean.
        let third = chat(
            &mut log,
            2_500,
            "term-1",
            PromptLogAuthor::Owner,
            "third",
            false,
        );
        assert_eq!(state_of(&log, &third), Some(PromptLogState::Working));
    }

    #[test]
    fn review_closed_terminals_keep_no_retry_history_once_their_entries_expire() {
        let mut log = PromptLog::default();
        let mut now = 1_000;
        for batch in 0..4 {
            for i in 0..250 {
                let terminal = format!("term-{batch}-{i}");
                let text = format!("prompt {i}");
                chat(
                    &mut log,
                    now,
                    &terminal,
                    PromptLogAuthor::Owner,
                    &text,
                    false,
                );
                log.advance_consumed(&terminal, &format!("r-{i}"), Some(&text), None, now);
                assert!(log.complete_turn(&terminal, TurnOutcome::Completed, now, Some("done")));
                log.mark_terminal_gone(&terminal, now);
            }
            now += MAX_AGE_MS + 1;
            assert!(log.expire_due(now));
            log = hand_off(&log, now);
        }
        assert!(log.entries().is_empty());
        assert!(log.unmatched_reports.is_empty());
    }

    #[test]
    fn retry_history_is_kept_for_a_bounded_number_of_terminals() {
        let mut log = PromptLog::default();
        let terminals = MAX_UNMATCHED_TERMINALS + 10;
        for i in 0..terminals {
            let terminal = format!("term-{i}");
            assert!(!log.advance_consumed(&terminal, "r", Some("none"), None, 1_000 + i as u64));
        }
        assert_eq!(log.unmatched_reports.len(), MAX_UNMATCHED_TERMINALS);
        assert!(!log.unmatched_reports.contains_key("term-0"));
        // The newest terminals still recognize a retry.
        let newest = format!("term-{}", terminals - 1);
        let busy = chat(
            &mut log,
            5_000,
            &newest,
            PromptLogAuthor::Owner,
            "busy",
            false,
        );
        let same = chat(
            &mut log,
            5_100,
            &newest,
            PromptLogAuthor::Owner,
            "same",
            true,
        );
        assert!(!log.advance_consumed(&newest, "r", Some("same"), Some("stale"), 5_200));
        assert_eq!(reply_of(&log, &busy), Some((PromptLogState::Working, None)));
        assert_eq!(state_of(&log, &same), Some(PromptLogState::Queued));
    }

    #[test]
    fn review_a_deferred_release_is_saved_once_in_its_scoped_form() {
        let mut log = PromptLog::default();
        release_behind_a_pending_enter(&mut log);
        let snapshot = log.dirty_snapshot().expect("dirty");
        let file = serde_json::to_value(&snapshot.file).unwrap();
        assert!(file.get("released").is_none());
        assert!(file.get("released_agents").is_none());
        assert_eq!(file["releases"]["term-1"].as_array().map(Vec::len), Some(1));
        // It loads back as the one release it is.
        let loaded = hand_off(&log, 2_200);
        assert!(loaded.released.is_empty());
        assert!(loaded
            .entries()
            .iter()
            .all(|entry| entry.state == PromptLogState::Gone));
    }

    #[test]
    fn a_store_with_the_unreleased_release_fields_loads_as_without_them() {
        // Only unpublished dev builds wrote `released` and `released_agents`;
        // a store carrying them loads as if they were absent.
        let mut log = PromptLog::default();
        let first = chat(
            &mut log,
            1_000,
            "term-1",
            PromptLogAuthor::Owner,
            "first",
            false,
        );
        let later = chat(
            &mut log,
            1_100,
            "term-1",
            PromptLogAuthor::Owner,
            "later",
            true,
        );
        let base = serde_json::json!({
            "revision": 4,
            "entries": log.entries(),
            "held_completions": { "term-1": [{
                "state": "replied",
                "completed_unix_ms": 1_500,
                "reply": "first done",
                "entries": [first],
            }] },
        });
        let mut legacy = base.clone();
        legacy["released"] = serde_json::json!(["term-1"]);
        legacy["released_agents"] =
            serde_json::json!({ "term-1": { "entries": [first, later], "arrival": 2 } });
        let load = |store: &serde_json::Value, tag: &str| {
            let dir = temp_dir(tag);
            std::fs::write(store_path_in(&dir), store.to_string()).unwrap();
            let mut loaded = load_in(&dir, 2_000);
            let _ = std::fs::remove_dir_all(&dir);
            assert!(loaded.released.is_empty());
            loaded.advance_consumed("term-1", "r1", Some("later"), Some("later done"), 2_100);
            let file = serde_json::to_value(&loaded.dirty_snapshot().expect("dirty").file).unwrap();
            assert!(file.get("released").is_none());
            assert!(file.get("released_agents").is_none());
            assert!(file.get("releases").is_none());
            file
        };
        assert_eq!(
            load(&legacy, "unreleased-release-fields"),
            load(&base, "no-release-fields")
        );
    }

    #[test]
    fn review_legacy_retry_history_is_trimmed_to_the_terminal_cap() {
        let unmatched: serde_json::Map<String, serde_json::Value> = (1..=80u64)
            .map(|n| {
                (
                    format!("old-{n:02}"),
                    serde_json::json!([{ "request_id": format!("r{n}"), "arrival": n }]),
                )
            })
            .collect();
        let dir = temp_dir("legacy-retry-cap");
        let old = serde_json::json!({ "revision": 1, "unmatched_reports": unmatched });
        std::fs::write(store_path_in(&dir), old.to_string()).unwrap();
        let mut loaded = load_in(&dir, 2_000);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(loaded.is_dirty());
        assert_eq!(loaded.unmatched_reports.len(), MAX_UNMATCHED_TERMINALS);
        assert!(!loaded.unmatched_reports.contains_key("old-16"));
        assert!(loaded.unmatched_reports.contains_key("old-17"));
        for n in 0..20 {
            loaded.advance_consumed(&format!("new-{n}"), "r", Some("none"), None, 3_000);
        }
        let file = loaded.dirty_snapshot().expect("dirty").file;
        assert!(file.unmatched_reports.len() <= MAX_UNMATCHED_TERMINALS);
    }

    #[test]
    fn review_needs_you_marks_the_current_agents_prompt_not_a_released_ones() {
        let mut log = PromptLog::default();
        let (first, _steered) = release_behind_a_pending_enter(&mut log);
        let typed = log
            .record_terminal_prompt(
                2_200,
                "w1:p1".into(),
                "term-1".into(),
                Some("omp".into()),
                None,
                None,
            )
            .expect("the replacement's typed prompt is logged");
        let needs_you: HashSet<&str> = ["term-1"].into_iter().collect();
        let view = log
            .list(true, None, None, LIST_PAGE_MAX_BYTES, &needs_you)
            .unwrap();
        let flag = |id: &str| {
            view.entries
                .iter()
                .find(|listed| listed.entry.id == id)
                .map(|listed| listed.needs_you)
        };
        assert_eq!(flag(&first), Some(false));
        assert_eq!(flag(&typed), Some(true));
        assert_eq!(log.needs_you_projection(&needs_you), ["term-1"]);

        // With only the released agent's rows open, the current agent has
        // no prompt to flag.
        let mut log = PromptLog::default();
        release_behind_a_pending_enter(&mut log);
        assert!(log.needs_you_projection(&needs_you).is_empty());
    }

    #[test]
    fn review_releasing_a_terminal_with_nothing_logged_leaves_the_store_clean() {
        let mut log = PromptLog::default();
        assert!(!log.mark_terminal_gone("term-9", 1_000));
        assert!(!log.is_dirty());
        assert!(log.released.is_empty());
    }
}
