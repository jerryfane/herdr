//! Origin changes of entries a client already holds, sent as small
//! `{id, origin}` items (`origin_updates` on an `after` page).
//!
//! A user turn's origin can change after a page delivered it: herdr confirms
//! a brokered prompt after the client read its turn, or retention forgets a
//! prompt and its turn loses the mark (#641 fails closed: no mark). An `after`
//! cursor carries the origins its client holds ([`HeldOrigins`]); each poll
//! sends the held entries whose origin differs now, at most
//! [`ORIGIN_UPDATE_LIMIT`] of them, and the cursor keeps the rest owed for the
//! next poll.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::api::schema::TranscriptOriginUpdate;
use crate::terminal::TurnOrigin;

use super::{MarkedTurn, TranscriptError, ORIGIN_UPDATE_LIMIT};

/// The records a reader's origin updates walk, by position.
pub(super) trait HeldUsers {
    /// Position of the first record numbered `number` or later.
    fn position(&self, number: u32) -> usize;
    /// Number of the record at `position`.
    fn number(&self, position: usize) -> u32;
    /// Number of records.
    fn len(&self) -> usize;
    /// Id of the user entry the record at `position` renders, if it renders
    /// one.
    fn user_id(&self, position: usize) -> Result<Option<String>, TranscriptError>;
}

/// The origins a client holds for the user entries before its `after`
/// cursor, from the oldest record it holds on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct HeldOrigins {
    /// Held records before this one went out under origins the cursor does
    /// not know (history scrolled in, or a cursor from before origin
    /// updates): each owes its origin now.
    known_from: u32,
    /// From `known_from` on, the records the client holds marked, oldest
    /// first; it holds every other user entry from there unmarked.
    marks: Vec<(u32, TurnOrigin)>,
    /// Changes past the last reply's cap are still owed.
    more: bool,
}

impl HeldOrigins {
    /// A client holding every record before `record` under origins the
    /// cursor does not know, and none after it.
    pub(super) fn unknown_before(record: u32) -> Self {
        Self {
            known_from: record,
            ..Self::default()
        }
    }

    /// The cursor form: `known_from`, `+` when changes are still owed, then
    /// ` <gap><m|o>` per mark, each gap counted from the record before.
    pub(super) fn encode(&self) -> String {
        let mut out = self.known_from.to_string();
        if self.more {
            out.push('+');
        }
        let mut previous = self.known_from;
        for &(record, origin) in &self.marks {
            let origin = match origin {
                TurnOrigin::Mine => 'm',
                TurnOrigin::Other => 'o',
            };
            let _ = write!(out, " {}{origin}", record.saturating_sub(previous));
            previous = record;
        }
        out
    }

    /// `None` for anything [`Self::encode`] did not write; the reader then
    /// treats the cursor as one from before origin updates, whose held
    /// origins are all unknown.
    pub(super) fn decode(text: &str) -> Option<Self> {
        let mut tokens = text.split(' ');
        let first = tokens.next()?;
        let (known_from, more) = match first.strip_suffix('+') {
            Some(known_from) => (known_from, true),
            None => (first, false),
        };
        let known_from: u32 = known_from.parse().ok()?;
        let mut previous = known_from;
        let mut marks = Vec::new();
        for token in tokens {
            let origin = match token.as_bytes().last()? {
                b'm' => TurnOrigin::Mine,
                b'o' => TurnOrigin::Other,
                _ => return None,
            };
            let gap: u32 = token[..token.len() - 1].parse().ok()?;
            if gap == 0 && !marks.is_empty() {
                return None;
            }
            previous = previous.checked_add(gap)?;
            marks.push((previous, origin));
        }
        Some(Self {
            known_from,
            marks,
            more,
        })
    }

    /// Fits the view to what the client holds now: the records from `floor`
    /// (the oldest it says it holds) up to `seen`. History newly held below
    /// the view joins the records whose origins are unknown.
    pub(super) fn hold(&mut self, floor: u32, seen: u32) {
        self.known_from = self.known_from.clamp(floor, seen.max(floor));
        let known_from = self.known_from;
        self.marks
            .retain(|&(record, _)| record >= known_from && record < seen);
    }

    /// Whether this view owes updates whatever the marks do now: changes
    /// left over from the last reply, or held records of unknown origin.
    /// Call after [`Self::hold`].
    pub(super) fn owes(&self, floor: u32) -> bool {
        self.more || self.known_from > floor
    }

    /// The updates this poll owes, oldest entry first, at most
    /// [`ORIGIN_UPDATE_LIMIT`]; the view becomes what the client holds once
    /// it applies them. `marks` are the user turns' marks now, by position
    /// (see [`super::View::marked_user_turns`]), oldest first. Changes in
    /// the known records go first, then the unknown records newest first, so
    /// a long scrolled-in history cannot hold back what the client just read.
    pub(super) fn update(
        &mut self,
        floor: u32,
        seen: u32,
        marks: &[MarkedTurn],
        held: &impl HeldUsers,
    ) -> Result<Vec<TranscriptOriginUpdate>, TranscriptError> {
        self.hold(floor, seen);
        let now: Vec<(u32, &str, TurnOrigin)> = marks
            .iter()
            .map(|(position, id, origin)| (held.number(*position), id.as_str(), *origin))
            .filter(|&(record, ..)| record >= floor && record < seen)
            .collect();
        let origin_now = |record: u32| {
            now.binary_search_by_key(&record, |&(record, ..)| record)
                .ok()
                .map(|found| now[found].2)
        };
        let mut view: BTreeMap<u32, TurnOrigin> = self.marks.drain(..).collect();
        let mut changed: BTreeMap<u32, (Option<&str>, Option<TurnOrigin>)> = BTreeMap::new();
        for &(record, id, origin) in &now {
            if record >= self.known_from && view.get(&record) != Some(&origin) {
                changed.insert(record, (Some(id), Some(origin)));
            }
        }
        for &record in view.keys() {
            if origin_now(record).is_none() {
                changed.insert(record, (None, None));
            }
        }
        self.more = changed.len() > ORIGIN_UPDATE_LIMIT;
        let mut owed = Vec::new();
        for (record, (id, origin)) in changed.into_iter().take(ORIGIN_UPDATE_LIMIT) {
            match origin {
                Some(origin) => view.insert(record, origin),
                None => view.remove(&record),
            };
            let id = match id {
                Some(id) => Some(id.to_owned()),
                None => {
                    let position = held.position(record);
                    if position < held.len() && held.number(position) == record {
                        held.user_id(position)?
                    } else {
                        None
                    }
                }
            };
            if let Some(id) = id {
                owed.push((record, TranscriptOriginUpdate { id, origin }));
            }
        }
        let lowest = held.position(floor);
        let mut position = held.position(self.known_from);
        while position > lowest && owed.len() < ORIGIN_UPDATE_LIMIT {
            position -= 1;
            let record = held.number(position);
            self.known_from = record;
            let Some(id) = held.user_id(position)? else {
                continue;
            };
            let origin = origin_now(record);
            if let Some(origin) = origin {
                view.insert(record, origin);
            }
            owed.push((record, TranscriptOriginUpdate { id, origin }));
        }
        if position <= lowest {
            self.known_from = floor;
        }
        self.marks = view.into_iter().collect();
        owed.sort_by_key(|&(record, _)| record);
        Ok(owed.into_iter().map(|(_, update)| update).collect())
    }

    /// Adds the marks of the user entries a page delivered: its records from
    /// `from` (the view's end) up to `to`.
    pub(super) fn deliver(
        &mut self,
        marks: &[MarkedTurn],
        held: &impl HeldUsers,
        from: u32,
        to: u32,
    ) {
        for &(position, _, origin) in marks {
            let record = held.number(position);
            if record >= from && record < to {
                self.marks.push((record, origin));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records `0..len`; `users` are the user records, with id `u<record>`.
    struct Records {
        len: u32,
        users: Vec<u32>,
    }

    impl HeldUsers for Records {
        fn position(&self, number: u32) -> usize {
            number.min(self.len) as usize
        }

        fn number(&self, position: usize) -> u32 {
            position as u32
        }

        fn len(&self) -> usize {
            self.len as usize
        }

        fn user_id(&self, position: usize) -> Result<Option<String>, TranscriptError> {
            let record = position as u32;
            Ok(self
                .users
                .binary_search(&record)
                .is_ok()
                .then(|| format!("u{record}")))
        }
    }

    fn marked(marks: &[(u32, TurnOrigin)]) -> Vec<MarkedTurn> {
        marks
            .iter()
            .map(|&(record, origin)| (record as usize, format!("u{record}"), origin))
            .collect()
    }

    fn update(id: u32, origin: Option<TurnOrigin>) -> TranscriptOriginUpdate {
        TranscriptOriginUpdate {
            id: format!("u{id}"),
            origin,
        }
    }

    #[test]
    fn the_cursor_form_round_trips() {
        let held = HeldOrigins {
            known_from: 7,
            marks: vec![
                (7, TurnOrigin::Mine),
                (9, TurnOrigin::Other),
                (40, TurnOrigin::Mine),
            ],
            more: true,
        };
        assert_eq!(held.encode(), "7+ 0m 2o 31m");
        assert_eq!(HeldOrigins::decode(&held.encode()), Some(held));
        let plain = HeldOrigins::unknown_before(3);
        assert_eq!(plain.encode(), "3");
        assert_eq!(HeldOrigins::decode("3"), Some(plain));
    }

    #[test]
    fn a_cursor_form_this_did_not_write_decodes_to_none() {
        for garbled in [
            "",
            "x",
            "4 2",
            "4 2x",
            "4 1o 0m",
            "4 m",
            "4  1o",
            "1 3 5",
            "4294967295 1o",
        ] {
            assert_eq!(HeldOrigins::decode(garbled), None, "{garbled:?}");
        }
    }

    #[test]
    fn a_held_turn_marked_late_goes_once() {
        let records = Records {
            len: 10,
            users: vec![2, 5, 8],
        };
        let mut held = HeldOrigins::unknown_before(0);
        held.deliver(&marked(&[]), &records, 0, 10);
        let now = marked(&[(5, TurnOrigin::Other)]);
        let updates = held.update(0, 10, &now, &records).unwrap();
        assert_eq!(updates, vec![update(5, Some(TurnOrigin::Other))]);
        assert!(held.update(0, 10, &now, &records).unwrap().is_empty());
        // Forgotten: the mark clears, once.
        let updates = held.update(0, 10, &[], &records).unwrap();
        assert_eq!(updates, vec![update(5, None)]);
        assert!(held.update(0, 10, &[], &records).unwrap().is_empty());
    }

    #[test]
    fn unknown_history_owes_every_user_entry_once_newest_first_under_the_cap() {
        let len = ORIGIN_UPDATE_LIMIT as u32 * 2 + 10;
        let records = Records {
            len,
            users: (0..len).collect(),
        };
        let now = marked(&[(3, TurnOrigin::Mine)]);
        let mut held = HeldOrigins::unknown_before(len);
        held.hold(0, len);
        assert!(held.owes(0));
        let mut seen = Vec::new();
        let mut replies = 0;
        while held.owes(0) {
            let updates = held.update(0, len, &now, &records).unwrap();
            assert!(updates.len() <= ORIGIN_UPDATE_LIMIT);
            seen.extend(updates);
            replies += 1;
            assert!(replies < 10, "never finishes");
        }
        assert_eq!(replies, 3);
        assert_eq!(seen.len(), len as usize, "each entry once");
        assert!(seen.contains(&update(3, Some(TurnOrigin::Mine))));
        assert!(seen.contains(&update(len - 1, None)));
        assert!(held.update(0, len, &now, &records).unwrap().is_empty());
    }

    /// A tiny deterministic PRNG (xorshift64*), so the property test needs
    /// no dependency and replays the same cases.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % n.max(1)
        }
    }

    /// Random sessions, marks that change between polls, history scrolled in
    /// and cursors replayed: no poll errors or sends more than the cap, no
    /// item names an entry twice, and once the marks stop changing the
    /// client's origins match the marks for every entry it holds.
    #[test]
    fn the_client_view_converges_under_random_polls() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for case in 0..400 {
            let len = 1 + rng.below(3000) as u32;
            let users: Vec<u32> = (0..len).filter(|_| rng.below(3) == 0).collect();
            let records = Records {
                len,
                users: users.clone(),
            };
            let random_marks = |rng: &mut Rng| -> Vec<(u32, TurnOrigin)> {
                let mut marks = Vec::new();
                for &record in &users {
                    if rng.below(2) == 0 {
                        let origin = match rng.below(2) {
                            0 => TurnOrigin::Mine,
                            _ => TurnOrigin::Other,
                        };
                        marks.push((record, origin));
                    }
                }
                marks
            };
            // The client read the newest page from `floor`, unmarked.
            let floor = rng.below(len as u64) as u32;
            let mut client: BTreeMap<u32, Option<TurnOrigin>> =
                users.iter().map(|&record| (record, None)).collect();
            let mut held = HeldOrigins::unknown_before(floor);
            held.deliver(&[], &records, floor, len);
            let mut held_from = floor;
            let mut now = Vec::new();
            for poll in 0..12 {
                if poll < 6 {
                    now = random_marks(&mut rng);
                    if rng.below(3) == 0 {
                        held_from = rng.below(held_from as u64 + 1) as u32;
                    }
                }
                // A replayed cursor (the reply was lost) owes as much again.
                let mut cursor = HeldOrigins::decode(&held.encode()).expect("own form");
                let updates = cursor
                    .update(held_from, len, &marked(&now), &records)
                    .unwrap_or_else(|_| panic!("case {case}: error"));
                assert!(updates.len() <= ORIGIN_UPDATE_LIMIT, "case {case}");
                let mut ids: Vec<_> = updates.iter().map(|update| &update.id).collect();
                ids.sort();
                ids.dedup();
                assert_eq!(ids.len(), updates.len(), "case {case}: an id twice");
                if rng.below(4) == 0 {
                    continue;
                }
                for update in updates {
                    let record: u32 = update.id[1..].parse().unwrap();
                    client.insert(record, update.origin);
                }
                held = cursor;
            }
            // Marks settled: drain what is owed.
            let mut drains = 0;
            loop {
                let updates = held
                    .update(held_from, len, &marked(&now), &records)
                    .unwrap();
                if updates.is_empty() && !held.owes(held_from) {
                    break;
                }
                for update in updates {
                    let record: u32 = update.id[1..].parse().unwrap();
                    client.insert(record, update.origin);
                }
                drains += 1;
                assert!(drains < 10, "case {case}: never settles");
            }
            for &record in users.iter().filter(|&&record| record >= held_from) {
                let expected = now
                    .iter()
                    .find(|(marked, _)| *marked == record)
                    .map(|&(_, origin)| origin);
                assert_eq!(client[&record], expected, "case {case}: record {record}");
            }
        }
    }
}
