//! Who sent the user turns herdr brokered.
//!
//! herdr remembers a digest of every prompt it brokers through `agent.prompt`:
//! the owner's (`input_source: "app"`: a HerdrUp client or an owner browser)
//! and everyone else's (scripts, the CLI, gitmoot, other agents, guests). A
//! transcript user turn whose text equals one of those, matched oldest first
//! and in order, is marked with that prompt's origin, `mine` or `other`.
//! Nothing is guessed from the text itself: a turn no remembered prompt claims
//! stays unmarked, which means unknown.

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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BrokeredPrompt {
    /// Hex SHA-256 of the prompt text with line endings unified and the
    /// surrounding whitespace trimmed.
    pub(crate) sha256: String,
    /// When herdr queued the prompt, in milliseconds since the Unix epoch.
    pub(crate) submitted_unix_ms: u64,
    /// Who sent it. Saved only for the owner's, so a saved non-owner prompt
    /// keeps the shape older herdr reads.
    #[serde(default = "other_origin", skip_serializing_if = "is_other")]
    pub(crate) origin: TurnOrigin,
}

fn other_origin() -> TurnOrigin {
    TurnOrigin::Other
}

fn is_other(origin: &TurnOrigin) -> bool {
    *origin == TurnOrigin::Other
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
    /// Seen delivered by [`BrokeredPromptLog::prune`], so a save keeps it.
    counted: bool,
}

/// A pane's brokered prompts, in admission order: one record each, created
/// when `agent.prompt` admits the prompt (before anything is written) and
/// resolved only by that submission's own outcome. Failed records are
/// dropped; at most [`BROKERED_PROMPT_LIMIT`] delivered ones of each origin
/// are kept.
#[derive(Debug, Clone, Default)]
pub(crate) struct BrokeredPromptLog {
    records: Vec<PromptRecord>,
}

impl BrokeredPromptLog {
    /// Delivered prompts saved with the pane, oldest first.
    pub(crate) fn restored(prompts: impl IntoIterator<Item = BrokeredPrompt>) -> Self {
        let records = prompts
            .into_iter()
            .map(|prompt| PromptRecord {
                prompt,
                outcome: Arc::new(OnceLock::from(true)),
                counted: true,
            })
            .collect();
        Self { records }
    }

    /// Admit a prompt about to be submitted, or refuse it while
    /// [`PENDING_PROMPT_LIMIT`] of its origin are unresolved.
    pub(crate) fn admit(
        &mut self,
        text: &str,
        submitted_unix_ms: u64,
        origin: TurnOrigin,
    ) -> Result<PromptOutcome, TooManyPendingPrompts> {
        self.prune();
        let pending = self
            .records
            .iter()
            .filter(|record| record.prompt.origin == origin && record.outcome.get().is_none())
            .count();
        if pending >= PENDING_PROMPT_LIMIT {
            return Err(TooManyPendingPrompts);
        }
        let outcome = Outcome::default();
        self.records.push(PromptRecord {
            prompt: BrokeredPrompt::new(text, submitted_unix_ms, origin),
            outcome: Arc::clone(&outcome),
            counted: false,
        });
        Ok(PromptOutcome(outcome))
    }

    /// Drop failed records and the oldest delivered ones past the limit.
    /// Returns whether the delivered set (what a save keeps) changed.
    pub(crate) fn prune(&mut self) -> bool {
        let mut changed = false;
        self.records
            .retain_mut(|record| match record.outcome.get() {
                Some(false) => false,
                Some(true) => {
                    changed |= !record.counted;
                    record.counted = true;
                    true
                }
                None => true,
            });
        changed
            | drop_oldest_excess(&mut self.records, |record| {
                record.counted.then_some(record.prompt.origin)
            })
    }

    /// A brokered prompt was admitted and its submission has not resolved yet.
    pub(crate) fn has_pending(&self) -> bool {
        self.records
            .iter()
            .any(|record| record.outcome.get().is_none())
    }

    /// The delivered prompts, oldest first, at most [`BROKERED_PROMPT_LIMIT`]
    /// of each origin: one pass, each record read once.
    pub(crate) fn delivered(&self) -> Vec<BrokeredPrompt> {
        let mut delivered: Vec<_> = self
            .records
            .iter()
            .filter(|record| record.outcome.get() == Some(&true))
            .map(|record| record.prompt.clone())
            .collect();
        drop_oldest_excess(&mut delivered, |prompt| Some(prompt.origin));
        delivered
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.records.len()
    }
}

/// Drops the oldest of `items` (oldest first) that count for an origin
/// (`origin_of` is `Some`) past [`BROKERED_PROMPT_LIMIT`] of that origin.
/// Returns whether any was dropped.
fn drop_oldest_excess<T>(items: &mut Vec<T>, origin_of: impl Fn(&T) -> Option<TurnOrigin>) -> bool {
    let slot = |origin: TurnOrigin| match origin {
        TurnOrigin::Mine => 0,
        TurnOrigin::Other => 1,
    };
    let mut excess = [0usize; 2];
    for origin in items.iter().filter_map(&origin_of) {
        excess[slot(origin)] += 1;
    }
    for count in &mut excess {
        *count = count.saturating_sub(BROKERED_PROMPT_LIMIT);
    }
    if excess == [0, 0] {
        return false;
    }
    items.retain(|item| {
        let Some(origin) = origin_of(item) else {
            return true;
        };
        let left = &mut excess[slot(origin)];
        let drop = *left > 0;
        *left -= usize::from(drop);
        !drop
    });
    true
}

/// Identifies a list of delivered prompts, so a transcript cursor can tell
/// whether the prompts it was served with have changed since. A list of
/// non-owner prompts alone keeps the fingerprint it had before owner prompts
/// were remembered.
pub(super) fn fingerprint(prompts: &[BrokeredPrompt]) -> u64 {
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
/// origin. Each prompt, oldest first, takes one unclaimed user turn after the
/// previous match with the same text: the first one written at or after the
/// prompt was queued and within [`MAX_DELIVERY_MS`], else (clocks and write
/// order are not exact) the latest one inside the [`CLOCK_SLACK_MS`] before
/// it. A post-submission entry always wins, so an identical message just
/// before the prompt is never taken.
pub(super) fn matched_turns(
    prompts: &[BrokeredPrompt],
    turns: &[UserTurn],
) -> HashMap<String, TurnOrigin> {
    let mut matched = HashMap::new();
    let mut cursor = 0;
    for prompt in prompts {
        let submitted = prompt.submitted_unix_ms;
        let same_text = |turn: &&UserTurn| turn.sha256 == prompt.sha256;
        let candidates = || turns[cursor..].iter().enumerate();
        let after = candidates().find(|(_, turn)| {
            same_text(turn)
                && turn.ts_ms >= submitted
                && turn.ts_ms <= submitted.saturating_add(MAX_DELIVERY_MS)
        });
        let found = after.or_else(|| {
            candidates().rfind(|(_, turn)| {
                same_text(turn)
                    && turn.ts_ms < submitted
                    && turn.ts_ms.saturating_add(CLOCK_SLACK_MS) >= submitted
            })
        });
        if let Some((offset, turn)) = found {
            matched.insert(turn.id.clone(), prompt.origin);
            cursor += offset + 1;
        }
    }
    matched
}

/// The earliest moment a matching user turn can carry.
pub(super) fn earliest_turn_ms(prompts: &[BrokeredPrompt]) -> Option<u64> {
    prompts
        .iter()
        .map(|prompt| prompt.submitted_unix_ms.saturating_sub(CLOCK_SLACK_MS))
        .min()
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut log = BrokeredPromptLog::restored([other("cli", 1)]);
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
    fn a_saved_prompt_carries_its_origin_only_when_it_is_the_owners() {
        let saved = serde_json::to_value([other("cli", 1), mine("app", 2)]).unwrap();
        assert!(
            saved[0].get("origin").is_none(),
            "the shape older herdr reads"
        );
        assert_eq!(saved[1]["origin"], "mine");
        let restored: Vec<BrokeredPrompt> = serde_json::from_value(saved).unwrap();
        assert_eq!(restored, [other("cli", 1), mine("app", 2)]);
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
}
