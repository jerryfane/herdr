//! Who sent the user turns herdr brokered.
//!
//! herdr remembers a digest of every prompt it brokers through `agent.prompt`:
//! the owner's (`input_source: "app"`: a HerdrUp client or an owner browser)
//! and everyone else's (scripts, the CLI, gitmoot, other agents, guests). A
//! transcript user turn whose text equals one of those, matched oldest first
//! and in order, is marked with that prompt's origin, `mine` or `other`.
//! Nothing is guessed from the text itself: a turn no remembered prompt claims
//! stays unmarked, which means unknown.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::terminal::TurnOrigin;

/// Delivered prompts a pane remembers per origin; the oldest of an origin is
/// forgotten first, so the owner's prompts never push out the others' marks.
pub(crate) const BROKERED_PROMPT_LIMIT: usize = 200;

/// How much earlier than herdr's submit stamp omp may stamp the user line.
/// Both clocks are the host's; this only absorbs rounding and write order.
const CLOCK_SLACK_MS: u64 = 5_000;

/// How long after herdr queued a prompt its user line may still appear.
/// `agent.prompt` refuses blocked panes, so omp takes the prompt at once when
/// idle, or queues it behind the running turn. Ten minutes covers a follow-up
/// queued behind an ordinary turn; past it a remembered prompt that never
/// produced an entry cannot claim a later message with the same text. A turn
/// queued longer stays unmarked (unknown).
const MAX_DELIVERY_MS: u64 = 10 * 60 * 1_000;

/// One remembered brokered prompt: a digest of its text, never the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BrokeredPrompt {
    /// Hex SHA-256 of the prompt text with line endings unified and the
    /// surrounding whitespace trimmed.
    pub(crate) sha256: String,
    /// When herdr queued the prompt, in milliseconds since the Unix epoch.
    pub(crate) submitted_unix_ms: u64,
    /// Who sent it.
    pub(crate) origin: TurnOrigin,
}

impl BrokeredPrompt {
    pub(crate) fn new(text: &str, submitted_unix_ms: u64, origin: TurnOrigin) -> Self {
        Self {
            sha256: text_digest(text),
            submitted_unix_ms,
            origin,
        }
    }
}

/// Prompts of one origin whose submission has not reported yet. Each reports
/// within its submit delay or deadline, so this bound is reached only when a
/// pane is not taking input; `agent.prompt` then refuses new non-owner prompts
/// (`too_many_pending_prompts`) rather than send one it cannot track, and
/// sends the owner's untracked (their turns stay unmarked).
pub(crate) const PENDING_PROMPT_LIMIT: usize = 64;

/// What one admitted prompt's submission reported: `true` once its Enter was
/// written, `false` when it failed. Set once, by the submission alone.
type Outcome = Arc<OnceLock<bool>>;

/// The submission's handle on its record. [`Self::delivered`] reports the
/// prompt written; dropping it without that reports failure, so every path
/// that does not deliver (a refused or failed write, a closed actor, an error
/// before the write) resolves the record.
#[derive(Debug)]
pub(crate) struct PromptOutcome(Outcome);

impl PromptOutcome {
    pub(crate) fn delivered(self) {
        let _ = self.0.set(true);
    }
}

impl Drop for PromptOutcome {
    fn drop(&mut self) {
        let _ = self.0.set(false);
    }
}

/// [`PENDING_PROMPT_LIMIT`] prompts of this origin are still submitting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TooManyPendingPrompts;

#[derive(Debug, Clone)]
struct PromptRecord {
    prompt: BrokeredPrompt,
    outcome: Outcome,
    /// The outcome as the settlement that resolved it read it (see
    /// [`BrokeredPromptLog::prune`]). Everything but that one read goes by
    /// this, so a submission completing meanwhile never splits a decision.
    settled: Option<bool>,
    /// Its turn could be one a forgotten prompt produced (see
    /// [`ForgottenText`]): never matched, dropped once resolved. Its own span
    /// is forgotten only once it settles delivered, so a failed write leaves
    /// no trace.
    forgotten: bool,
}

/// Prompts with one text that retention forgot, as the span of transcript
/// time their turns could carry. A remembered prompt with the same text whose
/// own span meets it can no longer tell its turn from theirs (matching is in
/// order, so each forgotten prompt shifts the later ones), so it is forgotten
/// too and, once delivered, widens the span: those turns stay unmarked rather
/// than be claimed by the wrong prompt. Saved with the pane until no new
/// prompt can meet it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ForgottenText {
    sha256: String,
    from_unix_ms: u64,
    until_unix_ms: u64,
}

impl ForgottenText {
    /// The span a prompt's turn can carry, forgotten.
    pub(crate) fn of(prompt: &BrokeredPrompt) -> Self {
        let (from_unix_ms, until_unix_ms) = turn_span(prompt);
        Self {
            sha256: prompt.sha256.clone(),
            from_unix_ms,
            until_unix_ms,
        }
    }

    fn meets(&self, prompt: &BrokeredPrompt) -> bool {
        let (from, until) = turn_span(prompt);
        prompt.sha256 == self.sha256 && from <= self.until_unix_ms && until >= self.from_unix_ms
    }
}

/// The transcript time a prompt's turn can carry (see [`matched_turns`]).
fn turn_span(prompt: &BrokeredPrompt) -> (u64, u64) {
    let submitted = prompt.submitted_unix_ms;
    (
        submitted.saturating_sub(CLOCK_SLACK_MS),
        submitted.saturating_add(MAX_DELIVERY_MS),
    )
}

/// Forget a delivered prompt: the span of its text that it meets widens to
/// cover its turn's, or it starts one. Returns whether the spans changed.
fn forget(forgotten: &mut Vec<ForgottenText>, prompt: &BrokeredPrompt) -> bool {
    match forgotten.iter_mut().find(|text| text.meets(prompt)) {
        Some(text) => {
            let (from, until) = turn_span(prompt);
            let widened = from < text.from_unix_ms || until > text.until_unix_ms;
            text.from_unix_ms = text.from_unix_ms.min(from);
            text.until_unix_ms = text.until_unix_ms.max(until);
            widened
        }
        None => {
            forgotten.push(ForgottenText::of(prompt));
            true
        }
    }
}

/// Mark forgotten every record of one text a forgotten span meets, until none
/// is left. A settled delivered one leaves what a save keeps and widens its
/// text's span, which can meet more; a pending one widens it only once it
/// settles delivered, a failed one never. Only a text's own spans can meet its
/// records, so a new span needs only its text checked. Returns whether what a
/// save keeps changed.
fn forget_ambiguous(
    records: &mut [PromptRecord],
    forgotten: &mut Vec<ForgottenText>,
    sha256: &str,
) -> bool {
    let mut changed = false;
    loop {
        let mut widened = false;
        for record in records
            .iter_mut()
            .filter(|record| !record.forgotten && record.prompt.sha256 == sha256)
        {
            if forgotten.iter().any(|text| text.meets(&record.prompt)) {
                record.forgotten = true;
                if record.settled == Some(true) {
                    changed = true;
                    widened |= forget(forgotten, &record.prompt);
                }
            }
        }
        if !widened {
            return changed;
        }
    }
}

/// A pane's brokered prompts, in admission order: one record each, created
/// when `agent.prompt` admits the prompt (before anything is written) and
/// resolved only by that submission's own outcome. Failed records are
/// dropped; at most [`BROKERED_PROMPT_LIMIT`] delivered ones of each origin
/// are kept, and retention never leaves a turn to the wrong prompt (see
/// [`ForgottenText`]). Only a settlement changes what a save keeps.
#[derive(Debug, Clone, Default)]
pub(crate) struct BrokeredPromptLog {
    records: Vec<PromptRecord>,
    forgotten: Vec<ForgottenText>,
    /// The latest queue time admitted or restored: a prompt queued before it
    /// means the clock went back.
    latest_unix_ms: u64,
    /// The latest queue time of a delivered prompt: a forgotten span that
    /// ended more than [`CLOCK_SLACK_MS`] before it meets no new prompt, and
    /// one queued before it is admitted forgotten ([`Self::latest_unix_ms`]
    /// never falls below it). Only a confirmed delivery moves it, so a failed
    /// write never expires a span, and a restore gets it back (see
    /// [`Self::restored`]).
    delivered_unix_ms: u64,
}

impl BrokeredPromptLog {
    /// Delivered prompts saved with the pane, in admission order, and the
    /// texts retention had forgotten.
    pub(crate) fn restored(
        prompts: impl IntoIterator<Item = BrokeredPrompt>,
        forgotten: Vec<ForgottenText>,
    ) -> Self {
        let records: Vec<_> = prompts
            .into_iter()
            .map(|prompt| PromptRecord {
                prompt,
                outcome: Arc::new(OnceLock::from(true)),
                settled: Some(true),
                forgotten: false,
            })
            .collect();
        // The newest delivery is a saved prompt, or retention forgot it into
        // a span ending `MAX_DELIVERY_MS` after it, which outlives every
        // expiry it caused: no rolled-back prompt can meet a span that
        // expired before the save.
        let delivered_unix_ms = records
            .iter()
            .map(|record| record.prompt.submitted_unix_ms)
            .chain(
                forgotten
                    .iter()
                    .map(|text| text.until_unix_ms.saturating_sub(MAX_DELIVERY_MS)),
            )
            .max()
            .unwrap_or(0);
        let mut log = Self {
            records,
            forgotten,
            latest_unix_ms: delivered_unix_ms,
            delivered_unix_ms,
        };
        let texts: Vec<String> = log
            .forgotten
            .iter()
            .map(|text| text.sha256.clone())
            .collect();
        for sha256 in &texts {
            forget_ambiguous(&mut log.records, &mut log.forgotten, sha256);
        }
        log.prune();
        log
    }

    /// Admit a prompt about to be submitted, or refuse it while
    /// [`PENDING_PROMPT_LIMIT`] of its origin are unresolved. A prompt a
    /// forgotten span meets, or one queued before the latest admission (the
    /// clock went back, so a span that expired against the later time could
    /// meet it), is admitted forgotten: sent, its turn unmarked. Nothing a
    /// save keeps changes until its delivery settles ([`Self::prune`]).
    pub(crate) fn admit(
        &mut self,
        text: &str,
        submitted_unix_ms: u64,
        origin: TurnOrigin,
    ) -> Result<PromptOutcome, TooManyPendingPrompts> {
        let pending = self
            .records
            .iter()
            .filter(|record| record.prompt.origin == origin && record.outcome.get().is_none())
            .count();
        if pending >= PENDING_PROMPT_LIMIT {
            return Err(TooManyPendingPrompts);
        }
        let prompt = BrokeredPrompt::new(text, submitted_unix_ms, origin);
        let rolled_back = submitted_unix_ms < self.latest_unix_ms;
        self.latest_unix_ms = self.latest_unix_ms.max(submitted_unix_ms);
        let forgotten = rolled_back || self.forgotten.iter().any(|text| text.meets(&prompt));
        let outcome = Outcome::default();
        self.records.push(PromptRecord {
            prompt,
            outcome: Arc::clone(&outcome),
            settled: None,
            forgotten,
        });
        Ok(PromptOutcome(outcome))
    }

    /// Settle every outcome reported since the last settlement, reading each
    /// record's once (everything after goes by what that read recorded):
    /// count the newly delivered; forget the span of each newly delivered
    /// forgotten prompt and of the oldest delivered ones past the limit, with
    /// every record that leaves ambiguous; drop the resolved records that
    /// never count; and expire the spans no new prompt can meet. Returns
    /// whether what a save keeps changed, spans included, so the caller saves
    /// the session.
    pub(crate) fn prune(&mut self) -> bool {
        let Self {
            records,
            forgotten,
            latest_unix_ms: _,
            delivered_unix_ms,
        } = self;
        let mut changed = false;
        let mut widened = Vec::new();
        for record in records.iter_mut().filter(|record| record.settled.is_none()) {
            record.settled = record.outcome.get().copied();
            if record.settled != Some(true) {
                continue;
            }
            *delivered_unix_ms = (*delivered_unix_ms).max(record.prompt.submitted_unix_ms);
            if record.forgotten {
                changed |= forget(forgotten, &record.prompt);
                widened.push(record.prompt.sha256.clone());
            } else {
                changed = true;
            }
        }
        for sha256 in &widened {
            changed |= forget_ambiguous(records, forgotten, sha256);
        }
        let evicted = evict_excess(records, forgotten);
        changed |= !evicted.is_empty();
        for sha256 in &evicted {
            changed |= forget_ambiguous(records, forgotten, sha256);
        }
        records.retain(|record| match record.settled {
            Some(true) => !record.forgotten,
            Some(false) => false,
            None => true,
        });
        let spans = forgotten.len();
        forgotten
            .retain(|text| text.until_unix_ms.saturating_add(CLOCK_SLACK_MS) >= *delivered_unix_ms);
        changed || forgotten.len() != spans
    }

    /// A brokered prompt was admitted and its submission has not resolved yet.
    pub(crate) fn has_pending(&self) -> bool {
        self.records
            .iter()
            .any(|record| record.outcome.get().is_none())
    }

    /// The delivered prompts, in admission order, at most
    /// [`BROKERED_PROMPT_LIMIT`] of each origin, none a forgotten span meets.
    pub(crate) fn delivered(&self) -> Vec<BrokeredPrompt> {
        self.settled().delivered_now()
    }

    /// What a save keeps: [`Self::delivered`] and the forgotten texts.
    pub(crate) fn saved(&self) -> (Vec<BrokeredPrompt>, Vec<ForgottenText>) {
        let log = self.settled();
        (log.delivered_now(), log.forgotten.clone())
    }

    /// This log as [`Self::prune`] would leave it, so the prompts it keeps
    /// and the spans it forgets agree whatever completes meanwhile: that
    /// settlement reads each outcome once. Copied only when an outcome
    /// arrived since the last settlement.
    fn settled(&self) -> Cow<'_, Self> {
        let arrived = self
            .records
            .iter()
            .any(|record| record.settled.is_none() && record.outcome.get().is_some());
        #[cfg(test)]
        tests::after_outcomes_read();
        let mut log = Cow::Borrowed(self);
        if arrived {
            log.to_mut().prune();
        }
        log
    }

    fn delivered_now(&self) -> Vec<BrokeredPrompt> {
        self.records
            .iter()
            .filter(|record| record.settled == Some(true) && !record.forgotten)
            .map(|record| record.prompt.clone())
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.records.len()
    }
}

fn origin_slot(origin: TurnOrigin) -> usize {
    match origin {
        TurnOrigin::Mine => 0,
        TurnOrigin::Other => 1,
    }
}

/// Forget the oldest settled delivered records of each origin past
/// [`BROKERED_PROMPT_LIMIT`]: each one's span is forgotten and the record
/// dropped. Returns their texts.
fn evict_excess(
    records: &mut Vec<PromptRecord>,
    forgotten: &mut Vec<ForgottenText>,
) -> Vec<String> {
    let kept = |record: &PromptRecord| record.settled == Some(true) && !record.forgotten;
    let mut excess = [0usize; 2];
    for record in records.iter().filter(|record| kept(record)) {
        excess[origin_slot(record.prompt.origin)] += 1;
    }
    for count in &mut excess {
        *count = count.saturating_sub(BROKERED_PROMPT_LIMIT);
    }
    let mut evicted = Vec::new();
    if excess == [0, 0] {
        return evicted;
    }
    records.retain(|record| {
        if !kept(record) {
            return true;
        }
        let left = &mut excess[origin_slot(record.prompt.origin)];
        if *left == 0 {
            return true;
        }
        *left -= 1;
        forget(forgotten, &record.prompt);
        evicted.push(record.prompt.sha256.clone());
        false
    });
    evicted
}

/// Identifies a list of delivered prompts, so a transcript cursor can tell
/// whether the prompts it was served with have changed since. A list of
/// non-owner prompts alone keeps the fingerprint it had before owner prompts
/// were remembered.
pub(super) fn fingerprint<'a>(prompts: impl IntoIterator<Item = &'a BrokeredPrompt>) -> u64 {
    let mut hasher = Sha256::new();
    for prompt in prompts {
        hasher.update(prompt.sha256.as_bytes());
        hasher.update(prompt.submitted_unix_ms.to_le_bytes());
        if prompt.origin == TurnOrigin::Mine {
            hasher.update(b"mine");
        }
    }
    let digest = hasher.finalize();
    u64::from_le_bytes(digest[..8].try_into().expect("sha256 is 32 bytes"))
}

/// Exact text identity, tolerant only of `\r\n` and surrounding whitespace,
/// which the terminal and omp may change on the way into the session file.
pub(super) fn text_digest(text: &str) -> String {
    let normalized = text.replace("\r\n", "\n");
    format!("{:x}", Sha256::digest(normalized.trim().as_bytes()))
}

/// A user turn on the branch, in file order.
pub(super) struct UserTurn {
    pub(super) id: String,
    pub(super) ts_ms: u64,
    pub(super) sha256: String,
}

/// The ids of the user turns the prompts produced, each with its prompt's
/// origin. Each prompt, oldest first, takes one user turn with its text after
/// the previous match with that text (texts never compete, so a match for one
/// cannot skip the turns of another): the first one written at or after the
/// prompt was queued and within [`MAX_DELIVERY_MS`], else (clocks and write
/// order are not exact) the latest one inside the [`CLOCK_SLACK_MS`] before
/// it. A post-submission entry always wins, so an identical message just
/// before the prompt is never taken.
pub(super) fn matched_turns(
    prompts: &[BrokeredPrompt],
    turns: &[UserTurn],
) -> HashMap<String, TurnOrigin> {
    let mut matched = HashMap::new();
    if prompts.is_empty() || turns.is_empty() {
        return matched;
    }
    // Turn positions grouped by text, in file order within a text, so each
    // prompt scans only the turns with its own text.
    let mut by_text: Vec<usize> = (0..turns.len()).collect();
    by_text.sort_unstable_by(|&a, &b| turns[a].sha256.cmp(&turns[b].sha256).then(a.cmp(&b)));
    // Per text, where its next prompt resumes in `by_text`.
    let mut cursors: HashMap<&str, usize> = HashMap::new();
    for prompt in prompts {
        let sha = prompt.sha256.as_str();
        let cursor = cursors
            .entry(sha)
            .or_insert_with(|| by_text.partition_point(|&turn| turns[turn].sha256.as_str() < sha));
        let rest = &by_text[*cursor..];
        let same_text = &rest[..rest.partition_point(|&turn| turns[turn].sha256 == sha)];
        let submitted = prompt.submitted_unix_ms;
        let candidates = || same_text.iter().map(|&turn| &turns[turn]).enumerate();
        let after = candidates().find(|(_, turn)| {
            turn.ts_ms >= submitted && turn.ts_ms <= submitted.saturating_add(MAX_DELIVERY_MS)
        });
        let found = after.or_else(|| {
            candidates().rfind(|(_, turn)| {
                turn.ts_ms < submitted && turn.ts_ms.saturating_add(CLOCK_SLACK_MS) >= submitted
            })
        });
        if let Some((offset, turn)) = found {
            matched.insert(turn.id.clone(), prompt.origin);
            *cursor += offset + 1;
        }
    }
    matched
}

/// The earliest moment a matching user turn can carry.
pub(super) fn earliest_turn_ms(prompts: &[BrokeredPrompt]) -> Option<u64> {
    prompts.iter().map(|prompt| turn_span(prompt).0).min()
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        static AFTER_OUTCOMES_READ: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Runs, once, the hook a test set for the moment right after
    /// [`BrokeredPromptLog::settled`] read the outcomes.
    pub(super) fn after_outcomes_read() {
        let hook = AFTER_OUTCOMES_READ.with(|hook| hook.borrow_mut().take());
        if let Some(hook) = hook {
            hook();
        }
    }

    /// A log whose script prompt "continue" at 1 000 was pushed out by newer
    /// prompts, so its forgotten span runs to `1_000 + MAX_DELIVERY_MS`.
    fn log_with_a_forgotten_continue() -> BrokeredPromptLog {
        let mut log = BrokeredPromptLog::default();
        log.admit("continue", 1_000, TurnOrigin::Other)
            .unwrap()
            .delivered();
        for n in 0..BROKERED_PROMPT_LIMIT as u64 {
            log.admit(&format!("job-{n}"), 2_000 + n, TurnOrigin::Other)
                .unwrap()
                .delivered();
        }
        assert!(log.prune());
        assert_eq!(log.saved().1.len(), 1);
        log
    }

    fn turn(id: &str, ts_ms: u64, text: &str) -> UserTurn {
        UserTurn {
            id: id.into(),
            ts_ms,
            sha256: text_digest(text),
        }
    }

    fn other(text: &str, submitted_unix_ms: u64) -> BrokeredPrompt {
        BrokeredPrompt::new(text, submitted_unix_ms, TurnOrigin::Other)
    }

    fn mine(text: &str, submitted_unix_ms: u64) -> BrokeredPrompt {
        BrokeredPrompt::new(text, submitted_unix_ms, TurnOrigin::Mine)
    }

    fn marks(matched: HashMap<String, TurnOrigin>) -> Vec<(String, TurnOrigin)> {
        let mut marks: Vec<_> = matched.into_iter().collect();
        marks.sort_by(|a, b| a.0.cmp(&b.0));
        marks
    }

    fn ids(matched: HashMap<String, TurnOrigin>) -> Vec<String> {
        marks(matched).into_iter().map(|(id, _)| id).collect()
    }

    #[test]
    fn a_record_counts_once_its_own_submission_reports_delivered() {
        let mut log = BrokeredPromptLog::default();
        let outcome = log.admit("continue", 1, TurnOrigin::Other).unwrap();
        assert!(log.delivered().is_empty(), "pending until reported");
        outcome.delivered();
        assert_eq!(log.delivered(), [other("continue", 1)]);
        assert!(log.prune(), "now saved");
        assert_eq!(log.len(), 1, "one record per prompt");
    }

    #[test]
    fn a_failed_submission_removes_its_record() {
        let mut log = BrokeredPromptLog::default();
        drop(log.admit("continue", 1, TurnOrigin::Other).unwrap());
        assert!(log.delivered().is_empty());
        assert!(!log.prune());
        assert_eq!(log.len(), 0);
    }

    #[test]
    fn overlapping_prompts_are_all_kept_and_excess_ones_refused() {
        let mut log = BrokeredPromptLog::default();
        let outcomes: Vec<_> = (0..PENDING_PROMPT_LIMIT as u64)
            .map(|n| {
                log.admit(&format!("prompt-{n}"), n, TurnOrigin::Other)
                    .unwrap()
            })
            .collect();
        assert_eq!(
            log.admit("one more", 99, TurnOrigin::Other).unwrap_err(),
            TooManyPendingPrompts
        );
        let owner = log
            .admit("owner", 99, TurnOrigin::Mine)
            .expect("the owner's prompts are limited on their own");
        for outcome in outcomes {
            outcome.delivered();
        }
        owner.delivered();
        assert_eq!(log.delivered().len(), PENDING_PROMPT_LIMIT + 1);
        assert!(log.admit("now room", 100, TurnOrigin::Other).is_ok());
    }

    #[test]
    fn only_the_newest_delivered_prompts_are_kept() {
        let mut log = BrokeredPromptLog::restored(
            (0..BROKERED_PROMPT_LIMIT as u64).map(|n| other(&format!("old-{n}"), n)),
            Vec::new(),
        );
        let pending = log.admit("pending", 500, TurnOrigin::Other).unwrap();
        log.admit("newest", 600, TurnOrigin::Other)
            .unwrap()
            .delivered();
        assert!(log.prune());
        let delivered = log.delivered();
        assert_eq!(delivered.len(), BROKERED_PROMPT_LIMIT);
        assert_eq!(delivered[0], other("old-1", 1));
        assert_eq!(delivered.last(), Some(&other("newest", 600)));
        pending.delivered();
        assert_eq!(log.delivered().len(), BROKERED_PROMPT_LIMIT);
    }

    #[test]
    fn owner_prompts_never_push_out_the_other_marks() {
        let mut log = BrokeredPromptLog::restored([other("cli", 1)], Vec::new());
        for n in 0..=BROKERED_PROMPT_LIMIT as u64 {
            log.admit(&format!("owner-{n}"), 10 + n, TurnOrigin::Mine)
                .unwrap()
                .delivered();
        }
        assert!(log.prune());
        let delivered = log.delivered();
        assert_eq!(delivered.len(), BROKERED_PROMPT_LIMIT + 1);
        assert_eq!(
            delivered[0],
            other("cli", 1),
            "kept: its origin is under the limit"
        );
        assert_eq!(
            delivered[1],
            mine("owner-1", 11),
            "the oldest owner prompt went"
        );
    }

    #[test]
    fn each_matched_turn_takes_its_prompts_origin() {
        let turns = [
            turn("app", 10_100, "fix the build"),
            turn("cli", 20_100, "fix the build"),
            turn("typed", 30_100, "fix the build"),
        ];
        let prompts = [
            mine("fix the build", 10_000),
            other("fix the build", 20_000),
        ];
        assert_eq!(
            marks(matched_turns(&prompts, &turns)),
            [
                ("app".to_owned(), TurnOrigin::Mine),
                ("cli".to_owned(), TurnOrigin::Other),
            ],
            "a turn no prompt claims stays unmarked"
        );
    }

    #[test]
    fn a_post_submission_entry_wins_over_an_owner_entry_inside_the_slack() {
        // The owner typed "continue" at 9.0 s; automation queued the same
        // text at 10.0 s and omp wrote it at 10.1 s.
        let turns = [
            turn("owner-before", 9_000, "continue"),
            turn("script-actual", 10_100, "continue"),
        ];
        let prompts = [other("continue", 10_000)];
        assert_eq!(ids(matched_turns(&prompts, &turns)), ["script-actual"]);
    }

    #[test]
    fn the_backwards_slack_applies_only_without_a_later_entry() {
        let turns = [
            turn("early", 4_000, "continue"),
            turn("stamped-early", 9_500, "continue"),
        ];
        let prompts = [other("continue", 10_000)];
        assert_eq!(ids(matched_turns(&prompts, &turns)), ["stamped-early"]);
    }

    #[test]
    fn a_stale_prompt_cannot_claim_a_much_later_entry() {
        let turns = [turn("later", 10_000 + MAX_DELIVERY_MS + 1, "continue")];
        for prompt in [other("continue", 10_000), mine("continue", 10_000)] {
            assert!(
                matched_turns(&[prompt], &turns).is_empty(),
                "an expired correlation leaves the turn unmarked"
            );
        }
    }

    #[test]
    fn a_match_for_one_text_never_skips_the_turns_of_another() {
        // The owner's first send reached the pane but left no entry; a script
        // prompt with another text ran; the owner retried.
        let turns = [
            turn("script", 2_100, "run the tests"),
            turn("retry", 3_100, "fix the build"),
        ];
        let prompts = [
            mine("fix the build", 1_000),
            other("run the tests", 2_000),
            mine("fix the build", 3_000),
        ];
        assert_eq!(
            marks(matched_turns(&prompts, &turns)),
            [
                ("retry".to_owned(), TurnOrigin::Mine),
                ("script".to_owned(), TurnOrigin::Other),
            ]
        );
    }

    #[test]
    fn a_forgotten_prompt_leaves_same_text_turns_unmarked_never_swapped() {
        // A script and the owner both queued "continue" before either turn
        // was written.
        let mut log = BrokeredPromptLog::default();
        log.admit("continue", 1_000, TurnOrigin::Other)
            .unwrap()
            .delivered();
        log.admit("continue", 1_001, TurnOrigin::Mine)
            .unwrap()
            .delivered();
        let turns = [
            turn("script", 1_100, "continue"),
            turn("owner", 1_200, "continue"),
        ];
        assert_eq!(
            marks(matched_turns(&log.delivered(), &turns)),
            [
                ("owner".to_owned(), TurnOrigin::Mine),
                ("script".to_owned(), TurnOrigin::Other),
            ]
        );
        // The script's digest ages out of its own limit.
        for n in 0..BROKERED_PROMPT_LIMIT as u64 {
            log.admit(&format!("job-{n}"), 2_000 + n, TurnOrigin::Other)
                .unwrap()
                .delivered();
        }
        for pruned in [false, true] {
            if pruned {
                assert!(log.prune());
            }
            let matched = matched_turns(&log.delivered(), &turns);
            assert_eq!(matched.get("script"), None, "pruned={pruned}: unknown");
            assert_ne!(
                matched.get("owner"),
                Some(&TurnOrigin::Other),
                "pruned={pruned}: mine or unknown, never swapped"
            );
        }
        // Past the forgotten span the owner's "continue" is marked again.
        let later = 1_001 + MAX_DELIVERY_MS + CLOCK_SLACK_MS + 1;
        log.admit("continue", later, TurnOrigin::Mine)
            .unwrap()
            .delivered();
        let turns = [turn("later", later + 100, "continue")];
        assert_eq!(
            marks(matched_turns(&log.delivered(), &turns)),
            [("later".to_owned(), TurnOrigin::Mine)]
        );
    }

    #[test]
    fn a_prompt_inside_a_forgotten_span_is_sent_unmarked_across_a_restore() {
        let mut log = BrokeredPromptLog::default();
        log.admit("continue", 1_000, TurnOrigin::Other)
            .unwrap()
            .delivered();
        for n in 0..=BROKERED_PROMPT_LIMIT as u64 {
            log.admit(&format!("job-{n}"), 2_000 + n, TurnOrigin::Other)
                .unwrap()
                .delivered();
        }
        let pending = log.admit("continue", 3_000, TurnOrigin::Mine).unwrap();
        assert!(log.has_pending(), "still awaited like any prompt");
        pending.delivered();
        log.prune();
        assert_eq!(log.len(), BROKERED_PROMPT_LIMIT, "dropped once resolved");
        let (prompts, forgotten) = log.saved();
        assert!(prompts
            .iter()
            .all(|prompt| prompt.sha256 != text_digest("continue")));
        assert_eq!(forgotten.len(), 2, "the script's and job-0's texts");
        assert!(forgotten
            .iter()
            .any(|text| text.sha256 == text_digest("continue")));
        let mut restored = BrokeredPromptLog::restored(prompts, forgotten);
        restored
            .admit("continue", 4_000, TurnOrigin::Mine)
            .unwrap()
            .delivered();
        let turns = [
            turn("script", 1_100, "continue"),
            turn("owner", 3_100, "continue"),
            turn("owner-again", 4_100, "continue"),
        ];
        assert!(matched_turns(&restored.delivered(), &turns).is_empty());
    }

    #[test]
    fn a_forgotten_span_leaves_older_and_distant_turns_marked() {
        let mut log = BrokeredPromptLog::restored(
            [
                mine("continue", 1_000),
                other("continue", 10 * MAX_DELIVERY_MS),
            ],
            Vec::new(),
        );
        for n in 0..BROKERED_PROMPT_LIMIT as u64 {
            log.admit(
                &format!("job-{n}"),
                20 * MAX_DELIVERY_MS + n,
                TurnOrigin::Other,
            )
            .unwrap()
            .delivered();
        }
        assert!(log.prune());
        assert_eq!(
            log.delivered()[0],
            mine("continue", 1_000),
            "its span never met the forgotten one"
        );
    }

    #[test]
    fn a_failed_write_inside_a_forgotten_span_leaves_later_marks_alone() {
        let mut log = log_with_a_forgotten_continue();
        let edge = 1_000 + MAX_DELIVERY_MS;
        drop(log.admit("continue", edge, TurnOrigin::Mine).unwrap());
        assert!(!log.prune(), "a failed write changes nothing a save keeps");
        let later = edge + 2 * CLOCK_SLACK_MS;
        log.admit("continue", later, TurnOrigin::Mine)
            .unwrap()
            .delivered();
        let turns = [turn("owner", later + 100, "continue")];
        assert_eq!(
            marks(matched_turns(&log.delivered(), &turns)),
            [("owner".to_owned(), TurnOrigin::Mine)]
        );
    }

    #[test]
    fn a_delivered_prompt_that_widens_a_span_is_saved_and_survives_a_restore() {
        let mut log = log_with_a_forgotten_continue();
        let edge = 1_000 + MAX_DELIVERY_MS;
        let owner = log.admit("continue", edge, TurnOrigin::Mine).unwrap();
        assert!(!log.prune(), "nothing settles before the write reports");
        owner.delivered();
        assert!(log.prune(), "the widened span is saved");
        let (prompts, forgotten) = log.saved();
        let mut restored = BrokeredPromptLog::restored(prompts, forgotten);
        // A script sends the same text after the old span ended, inside the
        // owner's delivery window.
        let script_at = edge + CLOCK_SLACK_MS + 1_000;
        restored
            .admit("continue", script_at, TurnOrigin::Other)
            .unwrap()
            .delivered();
        let turns = [turn(
            "owner-late",
            edge + MAX_DELIVERY_MS - 1_000,
            "continue",
        )];
        assert!(
            matched_turns(&restored.delivered(), &turns).is_empty(),
            "the script never claims the owner's turn"
        );
    }

    #[test]
    fn a_prompt_queued_after_the_clock_went_back_is_never_matched() {
        let mut log = log_with_a_forgotten_continue();
        // An unrelated prompt just past the span's end expires it.
        let expiry = 1_000 + MAX_DELIVERY_MS + CLOCK_SLACK_MS + 1;
        log.admit("unrelated", expiry, TurnOrigin::Mine)
            .unwrap()
            .delivered();
        assert!(log.prune());
        assert!(log.saved().1.is_empty(), "the span expired");
        // The clock steps back six seconds and the owner sends the same text.
        log.admit("continue", expiry - 6_000, TurnOrigin::Mine)
            .unwrap()
            .delivered();
        // The script's turn, written late in its window.
        let turns = [turn("script", 1_000 + MAX_DELIVERY_MS - 1_000, "continue")];
        assert!(matched_turns(&log.delivered(), &turns).is_empty());
    }

    #[test]
    fn a_failed_write_never_expires_a_span_a_restore_after_a_clock_rollback_needs() {
        let mut log = log_with_a_forgotten_continue();
        // A prompt past the span's end whose write fails.
        let expiry = 1_000 + MAX_DELIVERY_MS + CLOCK_SLACK_MS + 1;
        drop(log.admit("unrelated", expiry, TurnOrigin::Mine).unwrap());
        log.prune();
        let (prompts, forgotten) = log.saved();
        assert_eq!(forgotten.len(), 1, "only a delivery expires a span");
        // Restored after the clock stepped back six seconds; the owner sends
        // the script's text.
        let mut log = BrokeredPromptLog::restored(prompts, forgotten);
        log.admit("continue", expiry - 6_000, TurnOrigin::Mine)
            .unwrap()
            .delivered();
        let turns = [turn("script", 1_000 + MAX_DELIVERY_MS - 1_000, "continue")];
        assert!(matched_turns(&log.delivered(), &turns).is_empty());
    }

    #[test]
    fn a_submission_completing_during_a_read_never_overfills_an_origin() {
        let prompts: Vec<_> = (0..BROKERED_PROMPT_LIMIT as u64)
            .map(|n| other(&format!("old-{n}"), n))
            .collect();
        let mut log = BrokeredPromptLog::restored(prompts, Vec::new());
        let pending = log.admit("late", 500, TurnOrigin::Other).unwrap();
        AFTER_OUTCOMES_READ.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || pending.delivered()));
        });
        let (prompts, forgotten) = log.saved();
        assert_eq!(prompts.len(), BROKERED_PROMPT_LIMIT, "settled on one read");
        assert!(forgotten.is_empty(), "nothing evicted on that read");
        let (prompts, forgotten) = log.saved();
        assert_eq!(prompts.len(), BROKERED_PROMPT_LIMIT);
        assert_eq!(forgotten.len(), 1, "old-0 makes room for the late one");
    }
}
