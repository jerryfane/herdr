//! The origin replay an `after` poll owes (see `View::page`): which held user
//! entries go again with their marks now, in what order, and how many fit one
//! reply. Both readers share this policy; each renders its own entries and
//! keeps the state in its own cursor, in its own record numbers (ascending
//! along the branch).

use std::ops::Range;

use super::{
    json_len, Page, TranscriptError, ORIGIN_REPLAY_BYTE_BUDGET, ORIGIN_REPLAY_REPLY_BUDGET,
};
use crate::api::schema::TranscriptEntry;

/// An origin replay under way: the held records `resume..end` go first (the
/// active leg), then, with `revisit`, `floor..revisit` (the next leg).
///
/// The cursor only knows the prompts changed, not which marks did, so a change
/// owes every held entry another pass. One that comes before the replay is
/// done neither starts it over from the floor nor moves its end: the active
/// leg keeps the end it started with, and what the change adds (the entries
/// the leg already passed, and those held since it started) waits in the next
/// leg, which reaches the newest held record. The next leg starts once the
/// active one is done, and then keeps its own end in turn: later changes only
/// grow the leg after it. So traffic never keeps a leg from finishing.
///
/// The bound this gives: an entry owed at a poll whose client holds `U` user
/// records (`floor..held_end`, counting older history it loads before the
/// entry goes) goes again within the next `2·U` held user records the replay
/// walks (sends, or passes over as too large for any reply): the rest of the
/// active leg, which lies within those `U`, then the next leg from the floor
/// up to that entry, again within them. Nothing else drops a mark owed: one
/// that only the rest of a poll's page keeps out waits in the cursor, however
/// the prompts change meanwhile. A poll walks at least one record whenever
/// the rest of its reply leaves room for the record the replay stands at (see
/// [`Budget::admit`]). So when every poll leaves room for the largest held
/// record a reply can carry, every owed mark lands within `2·U` polls of
/// being owed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Replay {
    pub(super) resume: u32,
    /// Exclusive: where this leg of the replay stops, not the live tail.
    pub(super) end: u32,
    pub(super) revisit: Option<u32>,
}

impl Replay {
    /// What a poll owes: the replay its cursor carried, with what changed
    /// since. `changed`: the prompts are not the ones the cursor was served
    /// with. `floor < issued_floor`: the client now also holds
    /// `floor..issued_floor`, history it may have loaded under other prompts.
    /// The client holds every record before `held_end`.
    pub(super) fn owed(
        carried: Option<Self>,
        changed: bool,
        floor: u32,
        issued_floor: u32,
        held_end: u32,
    ) -> Option<Self> {
        let carried = carried.and_then(|replay| replay.pending(floor, held_end));
        // What this poll owes on top: everything held after a change, else
        // the newly held history.
        let end = if changed {
            held_end
        } else if floor < issued_floor {
            issued_floor.min(held_end)
        } else {
            return carried;
        };
        Some(match carried {
            None => Self {
                resume: floor,
                end,
                revisit: None,
            },
            Some(replay) => replay.then(floor, end),
        })
    }

    /// This replay, then `floor..end` once more: in the next leg, unless the
    /// active one still walks all of it.
    fn then(self, floor: u32, end: u32) -> Self {
        if self.resume <= floor && end <= self.end {
            return self;
        }
        Self {
            revisit: Some(self.revisit.map_or(end, |revisit| revisit.max(end))),
            ..self
        }
    }

    /// This replay within the held range `floor..held_end`, with its first
    /// leg not empty; `None` once nothing is left.
    fn pending(self, floor: u32, held_end: u32) -> Option<Self> {
        let revisit = self
            .revisit
            .map(|revisit| revisit.min(held_end))
            .filter(|&revisit| floor < revisit);
        let replay = Self {
            resume: self.resume.max(floor),
            end: self.end.min(held_end),
            revisit,
        };
        if replay.resume < replay.end {
            return Some(replay);
        }
        revisit.map(|end| Self {
            resume: floor,
            end,
            revisit: None,
        })
    }

    /// Walks what this replay owes within `budget`: the entries it re-sends,
    /// in page order, and the replay the next poll continues, if any is left.
    /// `size`: the bytes a held record's entries add to the reply.
    fn walk(
        self,
        floor: u32,
        budget: &mut Budget,
        held: &mut impl Held,
        size: impl Fn(&[TranscriptEntry]) -> usize,
    ) -> Result<(Vec<TranscriptEntry>, Option<Self>), TranscriptError> {
        let mut entries = Vec::new();
        if let Some(resume) = lap(held, budget, &size, self.resume..self.end, &mut entries)? {
            return Ok((entries, Some(Self { resume, ..self })));
        }
        let Some(revisit) = self.revisit else {
            return Ok((entries, None));
        };
        // The next leg starts on this poll. What the active leg walked just
        // now already has this poll's marks; the rest of `floor..revisit`
        // goes around it, in page order.
        let mut behind = Vec::new();
        let stop = match lap(
            held,
            budget,
            &size,
            floor..self.resume.min(revisit),
            &mut behind,
        )? {
            Some(resume) => Some(resume),
            None => lap(held, budget, &size, self.end..revisit, &mut entries)?,
        };
        behind.append(&mut entries);
        let next = stop.map(|resume| Self {
            resume,
            end: revisit,
            revisit: None,
        });
        Ok((behind, next))
    }
}

/// A reader's records, by branch position, as [`resend`] walks them.
pub(super) trait Held {
    /// Position of the first record numbered `number` or later.
    fn position(&self, number: u32) -> usize;
    /// Number of the record at `position`.
    fn number(&self, position: usize) -> u32;
    /// The entries the record at `position` renders, with their marks now,
    /// when it is a user record (only those carry marks); `None` otherwise.
    fn user_entries(
        &mut self,
        position: usize,
    ) -> Result<Option<Vec<TranscriptEntry>>, TranscriptError>;
}

/// Re-sends what `replay` owes within the room the rest of `page` leaves,
/// first in its entries (in page order) and in its `resent`. `least_after`:
/// the page's cursor without the parts a later poll's cursor can go without
/// (see [`least_reply`]). Returns the replay the next poll continues, if any
/// is left.
pub(super) fn resend(
    page: &mut Page,
    least_after: &str,
    replay: Replay,
    floor: u32,
    held: &mut impl Held,
) -> Result<Option<Replay>, TranscriptError> {
    let mut budget = Budget::new(json_len(page), least_reply(page, least_after));
    let (resent, next) = replay.walk(floor, &mut budget, held, record_len)?;
    if let Some(ids) = page.resent.as_mut() {
        ids.splice(0..0, resent.iter().map(|entry| entry.id().to_owned()));
    }
    page.entries.splice(0..0, resent);
    Ok(next)
}

/// JSON bytes of the least reply any poll of this session can make: its
/// cursor and nothing else. A held record too large to go beside it can never
/// cross the federation proxy; any other one goes on some poll.
///
/// Every part of a page that can change from one poll to the next is left
/// out, so what this page carries never decides whether a record can ever
/// go, only whether it goes now:
/// - `entries`: new records, and steps re-sent as they changed in place (an
///   Antigravity planner step that settled, a reply whose `final` flipped);
/// - `resent`: their ids (`[]` stays: every `after` page carries it);
/// - `before`, which an `after` page leaves out anyway;
/// - `pending_ask`: an ask goes once it is answered or cancelled;
/// - `working`, `model`, `plan`, `recap` and `subagents`: live state that
///   comes and goes with the agent's work;
/// - the cursor's own parts that come and go (the steps an Antigravity
///   cursor tracks as running): the caller leaves them out of `least_after`.
///
/// Kept: the session id, and `relay_entries`, the request's own option, the
/// same on every poll of that client. The literal names every field of
/// [`Page`], so a field added to it is sorted here.
fn least_reply(page: &Page, least_after: &str) -> usize {
    json_len(&Page {
        session_id: page.session_id.clone(),
        entries: Vec::new(),
        before: None,
        after: least_after.to_owned(),
        pending_ask: None,
        working: None,
        model: None,
        plan: None,
        recap: None,
        subagents: None,
        resent: Some(Vec::new()),
        relay_entries: page.relay_entries,
    })
}

/// JSON bytes a held record's entries add to a reply: each entry and its id
/// in `resent`, with their commas.
fn record_len(entries: &[TranscriptEntry]) -> usize {
    entries
        .iter()
        .map(|entry| json_len(entry) + json_len(&entry.id()) + 2)
        .sum()
}

/// Walks the user records of `range` within `budget`, their entries sized by
/// `size`; returns the number of the one it stopped at, `None` when it
/// reached the end.
fn lap(
    held: &mut impl Held,
    budget: &mut Budget,
    size: &impl Fn(&[TranscriptEntry]) -> usize,
    range: Range<u32>,
    entries: &mut Vec<TranscriptEntry>,
) -> Result<Option<u32>, TranscriptError> {
    for position in held.position(range.start)..held.position(range.end) {
        let Some(mut rendered) = held.user_entries(position)? else {
            continue;
        };
        match budget.admit(size(&rendered)) {
            Admit::Send => entries.append(&mut rendered),
            Admit::Pass => {}
            Admit::Stop => return Ok(Some(held.number(position))),
        }
    }
    Ok(None)
}

/// The room one reply leaves its replay.
#[derive(Debug)]
struct Budget {
    /// What the replay may fill: [`ORIGIN_REPLAY_BYTE_BUDGET`], or less when
    /// the rest of the reply leaves less under [`ORIGIN_REPLAY_REPLY_BUDGET`].
    room: usize,
    /// What the rest of the reply leaves.
    left: usize,
    /// What the least reply leaves (see [`least_reply`]): the most any poll
    /// can.
    most: usize,
    used: usize,
}

#[derive(Debug, PartialEq, Eq)]
enum Admit {
    Send,
    /// Never fits: passed over, so the replay moves on.
    Pass,
    /// Waits for the next poll, which resumes here.
    Stop,
}

impl Budget {
    /// `rest`: the reply's JSON bytes without the replay; `least`: those of
    /// the least reply any poll makes (see [`least_reply`]).
    fn new(rest: usize, least: usize) -> Self {
        let left = ORIGIN_REPLAY_REPLY_BUDGET.saturating_sub(rest);
        Self {
            room: left.min(ORIGIN_REPLAY_BYTE_BUDGET),
            left,
            most: ORIGIN_REPLAY_REPLY_BUDGET.saturating_sub(least),
            used: 0,
        }
    }

    /// Whether a held record of `size` bytes goes in this reply. Two separate
    /// questions, each on its own measure:
    /// - Does it fit now? Measured on this reply as it is (`room`, `left`):
    ///   records go while they fit `room`, and one larger than all of it goes
    ///   alone when the rest of the reply leaves it room.
    /// - Can it ever fit? Measured on the least reply alone (`most`), never
    ///   on what this page holds: only a record that would not fit even
    ///   beside it is passed over (it could never cross the federation proxy,
    ///   as its own page could not), and the client keeps the mark it holds.
    ///
    /// Any other record that does not fit now waits, still owed, for a poll
    /// that leaves it room. So a poll moves the replay on unless the rest of
    /// its page keeps out the record it stands at, and a poll with nothing
    /// but its cursor walks at least one record.
    fn admit(&mut self, size: usize) -> Admit {
        if size > self.most {
            return Admit::Pass;
        }
        if self.used + size <= self.room || (self.used == 0 && size <= self.left) {
            self.used += size;
            return Admit::Send;
        }
        Admit::Stop
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Held records `0..len`, every one a user entry of `sizes[n]` bytes.
    struct Users {
        sizes: Vec<usize>,
    }

    impl Held for Users {
        fn position(&self, number: u32) -> usize {
            (number as usize).min(self.sizes.len())
        }

        fn number(&self, position: usize) -> u32 {
            position as u32
        }

        fn user_entries(
            &mut self,
            position: usize,
        ) -> Result<Option<Vec<TranscriptEntry>>, TranscriptError> {
            // A user entry whose JSON, with its id in `resent`, comes to
            // about `sizes[position]` bytes.
            let text = "x".repeat(self.sizes[position].saturating_sub(120));
            Ok(Some(vec![super::super::user_entry(
                format!("u{position}"),
                0,
                &text,
            )]))
        }
    }

    fn after_page() -> Page {
        Page {
            session_id: "s".into(),
            entries: Vec::new(),
            before: None,
            after: "cursor".into(),
            pending_ask: None,
            working: None,
            model: None,
            plan: None,
            recap: None,
            subagents: None,
            resent: Some(Vec::new()),
            relay_entries: false,
        }
    }

    fn ids(page: &Page) -> Vec<String> {
        page.entries
            .iter()
            .map(|entry| entry.id().to_owned())
            .collect()
    }

    /// One record larger than the replay budget goes alone when the reply
    /// has room; beside a reply nearly full of new entries it waits, and one
    /// that no reply could carry is passed over, so the replay always ends.
    #[test]
    fn an_oversized_record_goes_alone_waits_or_is_passed_over() {
        let mut held = Users {
            sizes: vec![320 * 1024, 1024, 1100 * 1024, 1024],
        };
        let replay = Replay::owed(None, true, 0, 0, 4).unwrap();
        let fresh = 700 * 1024;
        let mut busy = after_page();
        busy.entries = vec![super::super::user_entry(
            "new".into(),
            0,
            &"y".repeat(fresh),
        )];
        let next = resend(&mut busy, "cursor", replay, 0, &mut held).unwrap();
        assert_eq!(ids(&busy), ["new"], "it waits beside the new entries");
        assert_eq!(next, Some(replay));

        let mut quiet = after_page();
        let next = resend(&mut quiet, "cursor", replay, 0, &mut held)
            .unwrap()
            .unwrap();
        assert_eq!(ids(&quiet), ["u0"], "it goes alone");
        assert!(json_len(&quiet.entries) > ORIGIN_REPLAY_BYTE_BUDGET);

        let mut last = after_page();
        let done = resend(&mut last, "cursor", next, 0, &mut held).unwrap();
        assert_eq!(ids(&last), ["u1", "u3"], "the one too big is passed over");
        assert_eq!(done, None);
    }

    /// #650 review (P1): an Antigravity planner step that settles in place
    /// re-sends its 655 KiB reply without a new record. That reply goes once,
    /// so the held 320 KiB prompt beside it waits, still owed, and goes on
    /// the next poll instead of being passed over for good.
    #[test]
    fn an_entry_changed_in_place_leaves_the_replay_owed() {
        let mut held = Users {
            sizes: vec![320 * 1024],
        };
        let replay = Replay::owed(None, true, 0, 0, 1).unwrap();
        let mut settled = after_page();
        settled.entries = vec![TranscriptEntry::Reply {
            id: "p1:reply".into(),
            ts_ms: 0,
            text: "y".repeat(655 * 1024),
            is_final: true,
        }];
        let next = resend(&mut settled, "cursor", replay, 0, &mut held).unwrap();
        assert_eq!(ids(&settled), ["p1:reply"], "it waits beside the reply");
        assert_eq!(next, Some(replay), "and stays owed");

        let mut quiet = after_page();
        let done = resend(&mut quiet, "cursor", replay, 0, &mut held).unwrap();
        assert_eq!(ids(&quiet), ["u0"]);
        assert_eq!(done, None);
    }

    /// #651: a change during a replay keeps the active leg's end and queues
    /// what it adds (the entries already passed, those held since) in the
    /// next leg, which then runs with an end of its own.
    #[test]
    fn a_change_queues_what_it_adds_after_the_active_leg() {
        let active = Replay {
            resume: 4,
            end: 6,
            revisit: None,
        };
        let owed = Replay::owed(Some(active), true, 0, 0, 9).unwrap();
        let queued = |revisit| Replay {
            revisit: Some(revisit),
            ..active
        };
        assert_eq!(owed, queued(9));
        // Three more records held and another change: only the next leg grows.
        assert_eq!(Replay::owed(Some(owed), true, 0, 0, 12), Some(queued(12)));
        // Nothing walked yet and nothing new held: the active leg covers it.
        let fresh = Replay {
            resume: 0,
            ..active
        };
        assert_eq!(Replay::owed(Some(fresh), true, 0, 0, 6), Some(fresh));
        // Once the active leg is done the next one starts, and keeps its end.
        let done = Replay {
            resume: 6,
            ..queued(12)
        };
        assert_eq!(
            Replay::owed(Some(done), true, 0, 0, 15),
            Some(Replay {
                resume: 0,
                end: 12,
                revisit: Some(15),
            })
        );
    }

    /// A next leg that starts on the poll its active leg ends goes around
    /// what that leg just walked: every held entry once, in page order.
    #[test]
    fn a_next_leg_on_the_same_poll_skips_what_the_active_leg_just_walked() {
        let mut held = Users {
            sizes: vec![1024; 6],
        };
        let replay = Replay {
            resume: 2,
            end: 4,
            revisit: Some(6),
        };
        let mut quiet = after_page();
        let done = resend(&mut quiet, "cursor", replay, 0, &mut held).unwrap();
        assert_eq!(ids(&quiet), ["u0", "u1", "u2", "u3", "u4", "u5"]);
        assert_eq!(quiet.resent, Some(ids(&quiet)));
        assert_eq!(done, None);
    }

    /// A pending ask of one question.
    fn pending_ask(question: String) -> crate::api::schema::PendingAsk {
        crate::api::schema::PendingAsk {
            id: "g2:c1".into(),
            questions: vec![crate::api::schema::AskQuestion {
                question,
                options: vec!["this one".into()],
                multi: false,
                recommended: None,
            }],
            answerable: false,
            form: None,
            form_answerable: false,
            dismissable: true,
        }
    }

    /// The parts of an `after` page that can change from one poll to the
    /// next (see [`least_reply`]).
    #[derive(Debug, Clone, Copy)]
    enum Part {
        Entries,
        Resent,
        Before,
        PendingAsk,
        Working,
        Model,
        Plan,
        Recap,
        Subagents,
        /// The steps an Antigravity cursor tracks as running.
        Cursor,
    }

    const PARTS: [Part; 10] = [
        Part::Entries,
        Part::Resent,
        Part::Before,
        Part::PendingAsk,
        Part::Working,
        Part::Model,
        Part::Plan,
        Part::Recap,
        Part::Subagents,
        Part::Cursor,
    ];

    /// `page` with a small `part` of its kind.
    fn with_part(mut page: Page, part: Part) -> Page {
        use crate::api::schema::{
            TranscriptModel, TranscriptPlanItem, TranscriptRecap, TranscriptSubagent,
            TranscriptSubagentStatus, TranscriptTaskStatus, TranscriptWorking,
        };
        match part {
            Part::Entries => {
                page.entries
                    .push(super::super::user_entry("new".into(), 0, "a new prompt"))
            }
            Part::Resent => page.resent = Some(vec!["p1:reply".into()]),
            Part::Before => page.before = Some("older".into()),
            Part::PendingAsk => page.pending_ask = Some(pending_ask("Which log?".into())),
            Part::Working => {
                page.working = Some(TranscriptWorking {
                    intent: "Reading the log".into(),
                    tool: "read".into(),
                    since_ms: 1,
                });
            }
            Part::Model => {
                page.model = Some(TranscriptModel {
                    provider: "provider".into(),
                    id: "model".into(),
                    harness: Some("omp".into()),
                    thinking_level: None,
                    thinking_auto: false,
                });
            }
            Part::Plan => {
                page.plan = Some(vec![TranscriptPlanItem {
                    text: "Read the log".into(),
                    done: false,
                    status: TranscriptTaskStatus::InProgress,
                    phase: None,
                    blocker: None,
                }]);
            }
            Part::Recap => {
                page.recap = Some(TranscriptRecap {
                    turn_id: "t1".into(),
                    text: "Read the log.".into(),
                });
            }
            Part::Subagents => {
                page.subagents = Some(vec![TranscriptSubagent {
                    id: "a1".into(),
                    agent: "task".into(),
                    label: None,
                    task: None,
                    status: TranscriptSubagentStatus::Running,
                    started_ms: 1,
                    finished_ms: None,
                    duration_ms: None,
                    last_intent: None,
                    last_ms: None,
                    has_transcript: false,
                }]);
            }
            Part::Cursor => page.after.push_str("-running-g2"),
        }
        page
    }

    /// Whether [`least_reply`] counts `part`, which a later poll can go
    /// without, as part of the least reply.
    fn counted(part: Part) -> bool {
        least_reply(&with_part(after_page(), part), "cursor")
            != least_reply(&after_page(), "cursor")
    }

    /// #652 review (P1): what decides that a record is passed over for good
    /// is the least reply, which holds none of the parts a page can go
    /// without on its next poll, whatever this page carries.
    #[test]
    fn the_least_reply_holds_no_part_a_later_poll_goes_without() {
        let least = least_reply(&after_page(), "cursor");
        assert_eq!(least, json_len(&after_page()));
        let full = PARTS.into_iter().fold(after_page(), with_part);
        assert!(json_len(&full) > least);
        assert_eq!(least_reply(&full, "cursor"), least);
        for part in PARTS {
            assert!(!counted(part), "{part:?} counts in the least reply");
        }
    }

    /// #652 review (P1): a held 920 KiB log is owed its mark on a poll whose
    /// 48 KiB pending ask leaves it no room. The ask goes on the next poll,
    /// so the log waits in the cursor and goes then instead of being passed
    /// over for good.
    #[test]
    fn a_pending_ask_leaves_the_replay_owed() {
        let mut held = Users {
            sizes: vec![920 * KIB],
        };
        let replay = Replay::owed(None, true, 0, 0, 1).unwrap();
        let mut asking = after_page();
        asking.pending_ask = Some(pending_ask("y".repeat(48 * KIB)));
        let next = resend(&mut asking, "cursor", replay, 0, &mut held).unwrap();
        assert!(ids(&asking).is_empty(), "it waits beside the ask");
        assert_eq!(next, Some(replay), "and stays owed");

        let mut quiet = after_page();
        let done = resend(&mut quiet, "cursor", replay, 0, &mut held).unwrap();
        assert_eq!(ids(&quiet), ["u0"]);
        assert_eq!(done, None);
    }

    const KIB: usize = 1024;
    /// JSON bytes of a model reply besides its entries.
    const FIXED: usize = 4 * KIB;
    /// The largest record a model reply can carry.
    const CARRY: usize = ORIGIN_REPLAY_REPLY_BUDGET - FIXED;

    /// SplitMix64: a deterministic PRNG, so a failing case replays from its
    /// seed.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: usize) -> usize {
            if n == 0 {
                return 0;
            }
            (self.next() % n as u64) as usize
        }

        fn range(&mut self, low: usize, high: usize) -> usize {
            low + self.below(high - low + 1)
        }

        fn chance(&mut self, percent: usize) -> bool {
            self.below(100) < percent
        }
    }

    /// The model transcript: records by number, a user record with the bytes
    /// its entries add to a reply and the version of its mark, `None` for a
    /// record that renders no user entry.
    struct Model {
        records: Vec<Option<(usize, u32)>>,
        /// The user records the replay rendered on this poll, in walk order.
        walked: Vec<usize>,
    }

    impl Model {
        /// Changes the mark of record `n`, if it is a user record: 1, the
        /// change the prompts' fingerprint records, else 0.
        fn bump(&mut self, n: usize) -> u64 {
            match self.records.get_mut(n).and_then(Option::as_mut) {
                Some((_, version)) => {
                    *version += 1;
                    1
                }
                None => 0,
            }
        }
    }

    impl Held for Model {
        fn position(&self, number: u32) -> usize {
            (number as usize).min(self.records.len())
        }

        fn number(&self, position: usize) -> u32 {
            position as u32
        }

        fn user_entries(
            &mut self,
            position: usize,
        ) -> Result<Option<Vec<TranscriptEntry>>, TranscriptError> {
            let Some((size, version)) = self.records[position] else {
                return Ok(None);
            };
            self.walked.push(position);
            Ok(Some(vec![super::super::user_entry(
                format!("u{position}"),
                0,
                &format!("{size} {version}"),
            )]))
        }
    }

    /// `(size, version)` a model entry carries in its text.
    fn model_fields(entry: &TranscriptEntry) -> (usize, u32) {
        let TranscriptEntry::User { text, .. } = entry else {
            return (0, 0);
        };
        let (size, version) = text.split_once(' ').unwrap_or_default();
        (size.parse().unwrap_or(0), version.parse().unwrap_or(0))
    }

    fn model_len(entries: &[TranscriptEntry]) -> usize {
        entries.iter().map(|entry| model_fields(entry).0).sum()
    }

    /// Rerolls the parts a page carries besides its entries and their ids:
    /// each keeps its bytes, goes, or comes with new ones.
    fn reroll(rng: &mut Rng, parts: &mut [usize; PARTS.len()]) {
        for part in PARTS {
            let (gone, low, high) = match part {
                // Sized by the poll; `before` stays out of an `after` page.
                Part::Entries | Part::Resent | Part::Before => continue,
                Part::PendingAsk => (50, 300, 160 * KIB),
                Part::Working => (40, 80, 600),
                Part::Model => (20, 80, 400),
                Part::Plan => (50, 200, 48 * KIB),
                Part::Recap => (60, 100, 16 * KIB),
                Part::Subagents => (60, 300, 40 * KIB),
                Part::Cursor => (50, 30, 4 * KIB),
            };
            if rng.chance(40) {
                continue;
            }
            parts[part as usize] = if rng.chance(gone) {
                0
            } else {
                rng.range(low, high)
            };
        }
    }

    /// One random poll sequence through the shared policy (`Replay::owed`,
    /// `Budget`, `Replay::walk`) with model sizes: new records of every size
    /// up to what a reply can carry (held ones beyond it too), entries that
    /// change in place, every other part of a page that can change from one
    /// poll to the next ([`PARTS`]: each comes, stays or goes, with its own
    /// sizes), mark changes (new holds, resolved prompts, retention
    /// forgetting the oldest), prompt changes that move no mark, newly held
    /// history and quiet polls, then polls with nothing but their cursor
    /// until the replay ends. The least reply counts what [`least_reply`]
    /// counts of those parts (`counted`, by [`PARTS`] index).
    ///
    /// Checks that the replay never takes a reply over
    /// [`ORIGIN_REPLAY_REPLY_BUDGET`],
    /// that a poll with nothing but its cursor owing a replay moves it, that
    /// re-sent entries are held ones, once each and in page order, that
    /// every stale mark the client holds for a record a reply can carry is
    /// fixed, and the bound [`Replay`] states: the replay walks (sends, or
    /// passes over) fewer than `2·U` held user records before it fixes the
    /// mark, `U` the held user records when it became owed. The record a
    /// poll stops at waits for the next and is not counted.
    fn replay_case(seed: u64, counted: &[bool; PARTS.len()]) -> Result<(), String> {
        let mut rng = Rng(seed);
        // 0: anything goes; 1: one long new record and a prompt change every
        // poll (#651); 2: long entries settling in place beside changes (#650
        // P1); 3: held records near the most a reply carries, owed beside a
        // pending ask that comes and goes (#652 P1).
        let profile = rng.below(4);
        let record = |rng: &mut Rng, held: bool| -> Option<(usize, u32)> {
            if profile == 0 && rng.chance(20) {
                return None;
            }
            let size = match (profile, rng.below(if held { 6 } else { 5 })) {
                (1, _) => rng.range(130 * KIB, 330 * KIB),
                (3, 0..=2) => rng.range(700 * KIB, CARRY),
                (_, 0) => rng.range(200, 2 * KIB),
                (_, 1) => rng.range(2 * KIB, 64 * KIB),
                (_, 2) => rng.range(130 * KIB, 256 * KIB),
                (_, 3) => rng.range(256 * KIB, 400 * KIB),
                (_, 4) => rng.range(700 * KIB, CARRY),
                _ => rng.range(CARRY + 1, 1200 * KIB),
            };
            Some((size, 0))
        };
        let initial = rng.below(14);
        let mut model = Model {
            records: (0..initial).map(|_| record(&mut rng, true)).collect(),
            walked: Vec::new(),
        };
        let mut held_end = initial;
        let mut floor = rng.below(initial + 1);
        let mut issued_floor = floor;
        // The version of each held record's mark the client shows.
        let mut shown = vec![0; initial];
        let (mut prompts, mut served) = (0u64, 0u64);
        let mut carried = None;
        // Bytes of each part of the page besides its cursor.
        let mut parts = [0usize; PARTS.len()];
        // Stale marks the client holds: record → (its bound, the held user
        // records walked since it became owed).
        let mut owed = std::collections::BTreeMap::<usize, (usize, usize)>::new();
        let polls = 40 + rng.below(30);
        let mut poll = 0;
        loop {
            let busy = poll < polls;
            if !busy && owed.is_empty() && carried.is_none() {
                return Ok(());
            }
            if poll > polls + 3 * model.records.len() + 4 {
                return Err(match owed.keys().next() {
                    Some(n) => format!("u{n}'s stale mark is never fixed (replay {carried:?})"),
                    None => format!("the replay {carried:?} never ends"),
                });
            }
            let mut in_place = 0;
            if busy {
                reroll(&mut rng, &mut parts);
                let held = held_end.max(1);
                match profile {
                    1 => {
                        model.records.push(record(&mut rng, false));
                        prompts += 1;
                        if rng.chance(30) {
                            prompts += model.bump(rng.below(held));
                        }
                        if rng.chance(10) {
                            in_place = rng.range(KIB, 64 * KIB);
                        }
                    }
                    2 => {
                        if rng.chance(50) {
                            in_place = rng.range(500 * KIB, 800 * KIB);
                            if rng.chance(70) {
                                prompts += model.bump(rng.below(held));
                            }
                        }
                        if rng.chance(25) {
                            model.records.push(record(&mut rng, false));
                            prompts += 1;
                        }
                    }
                    3 => {
                        parts[Part::PendingAsk as usize] = if rng.chance(60) {
                            rng.range(40 * KIB, 160 * KIB)
                        } else {
                            0
                        };
                        if rng.chance(50) {
                            prompts += model.bump(rng.below(held));
                        }
                        if rng.chance(15) {
                            model.records.push(record(&mut rng, false));
                            prompts += 1;
                        }
                    }
                    _ => {
                        if rng.chance(40) {
                            for _ in 0..rng.range(1, 3) {
                                model.records.push(record(&mut rng, false));
                            }
                            if rng.chance(50) {
                                prompts += 1;
                            }
                        }
                        if rng.chance(30) {
                            for _ in 0..rng.range(1, 3) {
                                prompts += model.bump(rng.below(model.records.len()));
                            }
                        }
                        if rng.chance(10) {
                            // Retention forgets the oldest prompt.
                            let oldest = model.records.iter().position(Option::is_some);
                            if let Some(n) = oldest {
                                prompts += model.bump(n);
                            }
                        }
                        if rng.chance(8) {
                            prompts += 1;
                        }
                        if rng.chance(15) {
                            in_place = rng.range(KIB, 800 * KIB);
                        }
                        if floor > 0 && rng.chance(8) {
                            // An older page: held with the marks of now, and
                            // walked again before what was held already.
                            let older = rng.below(floor);
                            let users = (older..floor)
                                .filter(|&n| model.records[n].is_some())
                                .count();
                            let loaded = model.records[older..floor].iter();
                            for (mark, record) in shown[older..floor].iter_mut().zip(loaded) {
                                *mark = record.map_or(0, |(_, version)| version);
                            }
                            for (bound, _) in owed.values_mut() {
                                *bound += 2 * users;
                            }
                            floor = older;
                        }
                    }
                }
            } else {
                parts = [0; PARTS.len()];
            }
            // The ids of the entries changed in place, in `resent`.
            parts[Part::Resent as usize] = if in_place > 0 { rng.range(12, 200) } else { 0 };
            parts[Part::Entries as usize] = in_place;

            // The poll: the new records that fit beside the rest of the page.
            let mut new_end = held_end;
            let besides: usize = parts.iter().sum();
            let mut new_bytes = 0;
            while let Some(record) = model.records.get(new_end) {
                let size = record.map_or(500, |(size, _)| size);
                if FIXED + besides + new_bytes + size > ORIGIN_REPLAY_REPLY_BUDGET {
                    break;
                }
                new_bytes += size;
                new_end += 1;
            }
            parts[Part::Entries as usize] += new_bytes;
            let transient: usize = parts.iter().sum();
            let rest = FIXED + transient;
            let least = FIXED
                + parts
                    .iter()
                    .zip(counted)
                    .filter(|&(_, &counted)| counted)
                    .map(|(&bytes, _)| bytes)
                    .sum::<usize>();
            let users = (floor..held_end)
                .filter(|&n| model.records[n].is_some())
                .count();
            let held = model.records[floor..held_end]
                .iter()
                .zip(&shown[floor..held_end]);
            for (n, (record, &mark)) in (floor..).zip(held) {
                if let Some((_, version)) = record.filter(|&(size, _)| size <= CARRY) {
                    if mark != version {
                        owed.entry(n).or_insert((2 * users, 0));
                    }
                }
            }
            let replay = Replay::owed(
                carried,
                served != prompts,
                floor as u32,
                issued_floor as u32,
                held_end as u32,
            );
            let mut budget = Budget::new(rest, least);
            model.walked.clear();
            let (resent, next) = match replay {
                Some(replay) => replay
                    .walk(floor as u32, &mut budget, &mut model, model_len)
                    .map_err(|_| format!("poll {poll}: the replay failed"))?,
                None => (Vec::new(), None),
            };
            // A replay left for the next poll stopped at the last record it
            // rendered: that one is not walked yet.
            let mut walked = std::mem::take(&mut model.walked);
            if next.is_some() {
                walked.pop();
            }
            let bytes = rest + model_len(&resent);
            if !resent.is_empty() && bytes > ORIGIN_REPLAY_REPLY_BUDGET {
                return Err(format!("poll {poll}: the replay made a {bytes}-byte reply"));
            }
            if replay.is_some() && resent.is_empty() && transient == 0 && next == replay {
                return Err(format!(
                    "poll {poll}: a poll with nothing but its cursor left {replay:?} as it was"
                ));
            }
            let numbers: Vec<usize> = resent
                .iter()
                .map(|entry| entry.id()[1..].parse().unwrap_or(usize::MAX))
                .collect();
            if numbers.windows(2).any(|pair| pair[0] >= pair[1])
                || numbers.iter().any(|&n| !(floor..held_end).contains(&n))
            {
                return Err(format!(
                    "poll {poll}: re-sent {numbers:?} of {floor}..{held_end}"
                ));
            }

            // The client takes the reply and acknowledges its cursor.
            for (entry, &n) in resent.iter().zip(&numbers) {
                shown[n] = model_fields(entry).1;
            }
            shown.extend(
                model.records[held_end..new_end]
                    .iter()
                    .map(|record| record.map_or(0, |(_, version)| version)),
            );
            held_end = new_end;
            served = prompts;
            issued_floor = floor;
            carried = next;

            let mut late = None;
            owed.retain(|&n, (bound, since)| {
                let fixed = model.records[n].map(|(_, version)| version) == Some(shown[n]);
                // Walked before its fix: the records ahead of it on the poll
                // that sent it (none when older history brought its mark),
                // else all this poll walked.
                *since += match (fixed, walked.iter().position(|&m| m == n)) {
                    (true, Some(ahead)) => ahead,
                    (true, None) => 0,
                    (false, _) => walked.len(),
                };
                if *since >= *bound {
                    late = Some(format!(
                        "u{n}'s mark is stale after {since} walked records, bound {bound}"
                    ));
                }
                !fixed
            });
            if let Some(late) = late {
                return Err(format!("poll {poll}: {late} (replay {carried:?})"));
            }
            poll += 1;
        }
    }

    /// The replay state machine under seeded random poll sequences (see
    /// [`replay_case`]); a failure names the seed that replays it.
    #[test]
    fn the_replay_keeps_its_bound_under_random_polls() {
        const CASES: u64 = 400;
        let counted = PARTS.map(counted);
        for case in 0..CASES {
            let seed = 0x6c62_272e_07bb_0142 ^ case.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            if let Err(failure) = replay_case(seed, &counted) {
                panic!("replay case {case} (seed {seed:#018x}): {failure}");
            }
        }
    }
}
