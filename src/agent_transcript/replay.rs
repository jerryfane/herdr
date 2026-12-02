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

/// An origin replay under way: the held records `resume..end` go first, then,
/// with `revisit`, `floor..revisit` once more.
///
/// The cursor only knows the prompts changed, not which marks did, so a change
/// owes every held entry another pass. One that comes before the replay is
/// done does not start it over from the floor: the replay carries on forward
/// to the newest held record, then comes round to the entries it had already
/// passed. Every held entry thus gets the marks of the latest change within
/// one lap, however often the prompts change meanwhile.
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
        if changed {
            let resume = carried.map_or(floor, |replay| replay.resume);
            return Some(Self {
                resume,
                end: held_end,
                revisit: (floor < resume).then_some(resume),
            });
        }
        if floor >= issued_floor {
            return carried;
        }
        let widened = issued_floor.min(held_end);
        Some(match carried {
            None => Self {
                resume: floor,
                end: widened,
                revisit: None,
            },
            Some(replay) => Self {
                revisit: Some(
                    replay
                        .revisit
                        .map_or(widened, |revisit| revisit.max(widened)),
                ),
                ..replay
            },
        })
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
/// first in its entries (in page order) and in its `resent`. Returns the
/// replay the next poll continues, if any is left. `advances`: the page
/// brings new records, so its cursor moves on whatever the replay does, and a
/// later poll goes without its entries.
pub(super) fn resend(
    page: &mut Page,
    replay: Replay,
    floor: u32,
    advances: bool,
    held: &mut impl Held,
) -> Result<Option<Replay>, TranscriptError> {
    let fresh = if advances { json_len(&page.entries) } else { 0 };
    let mut budget = Budget::new(reply_len(page), fresh);
    let mut ahead = Vec::new();
    let mut behind = Vec::new();
    let mut next = lap(held, &mut budget, replay.resume..replay.end, &mut ahead)?
        .map(|resume| Replay { resume, ..replay });
    if let (None, Some(revisit)) = (next, replay.revisit) {
        next = lap(held, &mut budget, floor..revisit, &mut behind)?.map(|resume| Replay {
            resume,
            end: revisit,
            revisit: None,
        });
    }
    // `floor..revisit` lies before `resume..end`.
    behind.append(&mut ahead);
    if let Some(resent) = page.resent.as_mut() {
        resent.splice(0..0, behind.iter().map(|entry| entry.id().to_owned()));
    }
    page.entries.splice(0..0, behind);
    Ok(next)
}

/// Walks the user records of `range` within `budget`; returns the number of
/// the one it stopped at, `None` when it reached the end.
fn lap(
    held: &mut impl Held,
    budget: &mut Budget,
    range: Range<u32>,
    entries: &mut Vec<TranscriptEntry>,
) -> Result<Option<u32>, TranscriptError> {
    for position in held.position(range.start)..held.position(range.end) {
        let Some(mut rendered) = held.user_entries(position)? else {
            continue;
        };
        // Each entry and its id in `resent`, with their commas.
        let size = rendered
            .iter()
            .map(|entry| json_len(entry) + json_len(&entry.id()) + 2)
            .sum();
        match budget.admit(size) {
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
    /// What the rest would leave without the page's new entries: the most
    /// any later poll can leave.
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
    /// `rest`: the reply's JSON bytes without the replay; `fresh`: the part
    /// of them a later poll goes without.
    fn new(rest: usize, fresh: usize) -> Self {
        let left = ORIGIN_REPLAY_REPLY_BUDGET.saturating_sub(rest);
        Self {
            room: left.min(ORIGIN_REPLAY_BYTE_BUDGET),
            left,
            most: ORIGIN_REPLAY_REPLY_BUDGET.saturating_sub(rest.saturating_sub(fresh)),
            used: 0,
        }
    }

    /// Whether a held record of `size` bytes goes in this reply. Records go
    /// while they fit `room`. A record larger than all of it goes alone when
    /// the rest of the reply leaves it room, and otherwise waits for a poll
    /// without new entries. A record that would not fit even then can never
    /// cross the federation proxy, as its own page could not: it is passed
    /// over, and the client keeps the mark it holds for it. So each poll
    /// either brings new records or moves the replay on.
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

/// JSON bytes of `page` in its reply, not counting what
/// [`ORIGIN_REPLAY_REPLY_BUDGET`] keeps aside (field names, the reply's
/// envelope, the cursor's replay fields).
fn reply_len(page: &Page) -> usize {
    json_len(&page.session_id)
        + json_len(&page.entries)
        + json_len(&page.before)
        + json_len(&page.after)
        + json_len(&page.pending_ask)
        + json_len(&page.working)
        + json_len(&page.model)
        + json_len(&page.plan)
        + json_len(&page.recap)
        + json_len(&page.subagents)
        + json_len(&page.resent)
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
        let next = resend(&mut busy, replay, 0, true, &mut held).unwrap();
        assert_eq!(ids(&busy), ["new"], "it waits beside the new entries");
        assert_eq!(next, Some(replay));

        let mut quiet = after_page();
        let next = resend(&mut quiet, replay, 0, false, &mut held)
            .unwrap()
            .unwrap();
        assert_eq!(ids(&quiet), ["u0"], "it goes alone");
        assert!(json_len(&quiet.entries) > ORIGIN_REPLAY_BYTE_BUDGET);

        let mut last = after_page();
        let done = resend(&mut last, next, 0, false, &mut held).unwrap();
        assert_eq!(ids(&last), ["u1", "u3"], "the one too big is passed over");
        assert_eq!(done, None);
    }
}
