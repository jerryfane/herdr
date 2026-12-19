//! Origin changes of entries a client already holds, sent as small
//! `{id, origin}` items (`origin_updates` on an `after` page).
//!
//! A user turn's origin can change after a page delivered it: herdr confirms
//! a brokered prompt after the client read its turn, or retention forgets a
//! prompt and its turn loses the mark (#641 fails closed: no mark). An `after`
//! cursor carries the origins its client holds ([`HeldOrigins`]); each poll
//! sends the held entries whose origin differs now, at most
//! [`ORIGIN_UPDATE_LIMIT`] of them and only as many as the reply has room for
//! after its entries ([`super::ReplyLimit`]), and the cursor keeps the rest
//! owed for the next poll.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::api::schema::TranscriptOriginUpdate;
use crate::terminal::TurnOrigin;

use super::{json_len, MarkedTurn, Page, ReplyLimit, TranscriptError, ORIGIN_UPDATE_LIMIT};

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
    /// the view joins the records whose origins are unknown. A `guest` holds
    /// no `mine` mark: a cursor from before #666 may carry the owner's, but
    /// no guest page ever showed them, so none is owed a clear.
    pub(super) fn prepare(mut self, floor: u32, seen: u32, guest: bool) -> Prepared {
        self.known_from = self.known_from.clamp(floor, seen.max(floor));
        let known_from = self.known_from;
        self.marks.retain(|&(record, origin)| {
            record >= known_from && record < seen && !(guest && origin == TurnOrigin::Mine)
        });
        Prepared {
            held: self,
            floor,
            seen,
        }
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

/// A view fitted to the records the client holds now (see
/// [`HeldOrigins::prepare`]).
#[derive(Debug)]
pub(super) struct Prepared {
    held: HeldOrigins,
    floor: u32,
    seen: u32,
}

impl Prepared {
    /// Whether this view owes updates whatever the marks do now: changes
    /// left over from the last reply, or held records of unknown origin.
    pub(super) fn owes(&self) -> bool {
        self.held.more || self.held.known_from > self.floor
    }

    /// Nothing owed: the client's origins are as served.
    pub(super) fn settled(self) -> OwedUpdates {
        OwedUpdates::none(self.held)
    }

    /// The updates this poll owes, at most [`ORIGIN_UPDATE_LIMIT`], in the
    /// order they are worth sending: changes in the known records first,
    /// then the unknown records newest first, so a long scrolled-in history
    /// cannot hold back what the client just read. `marks` are the user
    /// turns' marks now, by position (see [`super::View::marked_user_turns`]),
    /// oldest first.
    pub(super) fn plan(
        self,
        marks: &[MarkedTurn],
        held: &impl HeldUsers,
    ) -> Result<OwedUpdates, TranscriptError> {
        let Self {
            held: base,
            floor,
            seen,
        } = self;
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
        let view: BTreeMap<u32, TurnOrigin> = base.marks.iter().copied().collect();
        let mut changed: BTreeMap<u32, (Option<&str>, Option<TurnOrigin>)> = BTreeMap::new();
        for &(record, id, origin) in &now {
            if record >= base.known_from && view.get(&record) != Some(&origin) {
                changed.insert(record, (Some(id), Some(origin)));
            }
        }
        for &record in view.keys() {
            if origin_now(record).is_none() {
                changed.insert(record, (None, None));
            }
        }
        let beyond = changed.len() > ORIGIN_UPDATE_LIMIT;
        let mut steps = Vec::new();
        let mut sent = 0;
        for (record, (id, origin)) in changed.into_iter().take(ORIGIN_UPDATE_LIMIT) {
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
            sent += usize::from(id.is_some());
            steps.push(Step {
                record,
                origin,
                walked: false,
                id,
            });
        }
        let lowest = held.position(floor);
        let mut position = held.position(base.known_from);
        while position > lowest && sent < ORIGIN_UPDATE_LIMIT {
            position -= 1;
            let record = held.number(position);
            let id = held.user_id(position)?;
            sent += usize::from(id.is_some());
            steps.push(Step {
                record,
                origin: origin_now(record),
                walked: true,
                id,
            });
        }
        Ok(OwedUpdates {
            base,
            steps,
            beyond,
            known_from_all: (position <= lowest).then_some(floor),
        })
    }
}

/// One change a poll owes the client's view, and the update telling it.
#[derive(Debug)]
struct Step {
    record: u32,
    /// The record's origin now.
    origin: Option<TurnOrigin>,
    /// The unknown-origin walk reached the record: it and everything
    /// after it are known once this is sent.
    walked: bool,
    /// The user entry the update names; `None` when the record renders
    /// none, so only the view changes.
    id: Option<String>,
}

/// The origin updates a poll owes, in the order they are worth sending (see
/// [`Prepared::plan`]). A reply admits a prefix of them; the cursor it
/// returns keeps the rest owed.
#[derive(Debug)]
pub(super) struct OwedUpdates {
    /// The view before any of them.
    base: HeldOrigins,
    steps: Vec<Step>,
    /// Changes past [`ORIGIN_UPDATE_LIMIT`] are owed too.
    beyond: bool,
    /// The walk reached the oldest held record: with every step sent, the
    /// view knows the records from here on.
    known_from_all: Option<u32>,
}

impl OwedUpdates {
    /// Nothing owed: the cursor carries `held` as it is.
    pub(super) fn none(held: HeldOrigins) -> Self {
        Self {
            base: held,
            steps: Vec::new(),
            beyond: false,
            known_from_all: None,
        }
    }

    /// The view once the client applies the first `count` updates, and those
    /// updates, oldest entry first. Unsent changes stay owed.
    fn admit(&self, count: usize) -> (HeldOrigins, Vec<TranscriptOriginUpdate>) {
        let mut view: BTreeMap<u32, TurnOrigin> = self.base.marks.iter().copied().collect();
        let mut known_from = self.base.known_from;
        let mut sent = Vec::new();
        let mut stopped = false;
        for step in &self.steps {
            if step.id.is_some() && sent.len() == count {
                stopped = true;
                break;
            }
            if step.walked {
                known_from = step.record;
            }
            match step.origin {
                Some(origin) => view.insert(step.record, origin),
                None => view.remove(&step.record),
            };
            if let Some(id) = &step.id {
                sent.push((
                    step.record,
                    TranscriptOriginUpdate {
                        id: id.clone(),
                        origin: step.origin,
                    },
                ));
            }
        }
        if !stopped {
            known_from = self.known_from_all.unwrap_or(known_from);
        }
        sent.sort_by_key(|&(record, _)| record);
        let held = HeldOrigins {
            known_from,
            marks: view.into_iter().collect(),
            more: self.beyond || stopped,
        };
        (held, sent.into_iter().map(|(_, update)| update).collect())
    }

    /// Sets the page's `origin_updates` and its `after` cursor, which
    /// `cursor` encodes from the client's view once it applies them. With a
    /// `reply` limit the reply keeps everything else and admits the longest
    /// prefix of the updates, the most worth sending first, whose measured
    /// reply (cursor included) still fits; the rest stay owed, so a reply
    /// whose entries alone fill it still advances.
    pub(super) fn fill(
        &self,
        page: &mut Page,
        reply: Option<&ReplyLimit>,
        cursor: impl Fn(HeldOrigins) -> String,
    ) {
        let owed: Vec<_> = self.steps.iter().filter(|step| step.id.is_some()).collect();
        let set = |page: &mut Page, count: usize| {
            let (held, updates) = self.admit(count);
            page.after = cursor(held);
            page.origin_updates = updates;
        };
        // The count the page carries now.
        let mut shown = owed.len();
        set(page, shown);
        let Some(reply) = reply else {
            return;
        };
        let mut over = (reply.measure)(page).saturating_sub(reply.max_bytes);
        if shown == 0 || over == 0 {
            return;
        }
        // `fitting` updates fit (none always does: the reply keeps the rest
        // regardless), `too_many` do not.
        let mut fitting = 0;
        let mut too_many = shown;
        // Shrink by estimate: each update takes its JSON and a comma. Leaving
        // updates owed can shrink the cursor too, so the estimate can skip a
        // count that fits; every count it lands on is measured.
        let mut admitted = shown;
        loop {
            let mut freed = 0;
            while admitted > 0 && freed < over {
                admitted -= 1;
                freed += json_len(&TranscriptOriginUpdate {
                    id: owed[admitted].id.clone().unwrap_or_default(),
                    origin: owed[admitted].origin,
                }) + 1;
            }
            if admitted == 0 {
                break;
            }
            set(page, admitted);
            shown = admitted;
            over = (reply.measure)(page).saturating_sub(reply.max_bytes);
            if over == 0 {
                fitting = admitted;
                break;
            }
            too_many = admitted;
        }
        // Then search the counts between for the most that measure in.
        while too_many - fitting > 1 {
            let count = fitting + (too_many - fitting) / 2;
            set(page, count);
            shown = count;
            if (reply.measure)(page) <= reply.max_bytes {
                fitting = count;
            } else {
                too_many = count;
            }
        }
        if shown != fitting {
            set(page, fitting);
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

    /// One poll whose reply admits `count` of the owed updates; the client's
    /// view becomes the returned cursor's.
    fn poll_some(
        held: &mut HeldOrigins,
        floor: u32,
        seen: u32,
        marks: &[MarkedTurn],
        records: &Records,
        count: usize,
    ) -> Vec<TranscriptOriginUpdate> {
        let owed = std::mem::take(held)
            .prepare(floor, seen, false)
            .plan(marks, records)
            .unwrap();
        let (next, updates) = owed.admit(count);
        *held = next;
        updates
    }

    fn poll(
        held: &mut HeldOrigins,
        floor: u32,
        seen: u32,
        marks: &[MarkedTurn],
        records: &Records,
    ) -> Vec<TranscriptOriginUpdate> {
        poll_some(held, floor, seen, marks, records, usize::MAX)
    }

    fn owes(held: &HeldOrigins, floor: u32, seen: u32) -> bool {
        held.clone().prepare(floor, seen, false).owes()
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
        let updates = poll(&mut held, 0, 10, &now, &records);
        assert_eq!(updates, vec![update(5, Some(TurnOrigin::Other))]);
        assert!(poll(&mut held, 0, 10, &now, &records).is_empty());
        // Forgotten: the mark clears, once.
        let updates = poll(&mut held, 0, 10, &[], &records);
        assert_eq!(updates, vec![update(5, None)]);
        assert!(poll(&mut held, 0, 10, &[], &records).is_empty());
    }

    /// A reply with room for only some updates sends the most worth sending
    /// (changed marks before unknown history) and owes the rest, which the
    /// next polls send, each once.
    #[test]
    fn updates_a_reply_has_no_room_for_stay_owed() {
        let records = Records {
            len: 10,
            users: vec![1, 3, 5, 7, 9],
        };
        let mut held = HeldOrigins::unknown_before(6);
        held.deliver(&[], &records, 6, 10);
        let now = marked(&[(3, TurnOrigin::Other), (7, TurnOrigin::Mine)]);
        let first = poll_some(&mut held, 0, 10, &now, &records, 1);
        assert_eq!(first, vec![update(7, Some(TurnOrigin::Mine))]);
        assert!(owes(&held, 0, 10));
        assert!(poll_some(&mut held, 0, 10, &now, &records, 0).is_empty());
        assert!(owes(&held, 0, 10), "an empty reply still owes");
        let second = poll_some(&mut held, 0, 10, &now, &records, 2);
        assert_eq!(
            second,
            vec![update(3, Some(TurnOrigin::Other)), update(5, None)]
        );
        let third = poll(&mut held, 0, 10, &now, &records);
        assert_eq!(third, vec![update(1, None)]);
        assert!(!owes(&held, 0, 10));
        assert!(poll(&mut held, 0, 10, &now, &records).is_empty());
    }

    /// Leaving an update owed can shrink the cursor as well as the reply's
    /// updates. A reply with room for exactly one of two updates admits it,
    /// though an estimate from the updates' JSON alone frees too little for
    /// one and skips past it to none, with the same choice on every poll.
    #[test]
    fn a_reply_admits_the_one_update_that_fits_once_the_cursor_shrinks() {
        fn page() -> Page {
            Page {
                session_id: String::new(),
                entries: Vec::new(),
                before: None,
                after: String::new(),
                pending_ask: None,
                working: None,
                compacting: None,
                model: None,
                plan: None,
                recap: None,
                subagents: None,
                reviews: None,
                ci_checks: Vec::new(),
                resent: None,
                origin_updates: Vec::new(),
                relay_entries: false,
                background_work: Default::default(),
            }
        }
        // Each mark the client's view holds takes 40 cursor bytes.
        fn cursor(held: HeldOrigins) -> String {
            "m".repeat(40 * held.marks.len())
        }
        fn measure(page: &Page) -> usize {
            1000 + page.after.len() + json_len(&page.origin_updates)
        }
        let records = Records {
            len: 10,
            users: vec![3, 7],
        };
        let mut held = HeldOrigins::unknown_before(0);
        held.deliver(&[], &records, 0, 10);
        let now = marked(&[(3, TurnOrigin::Other), (7, TurnOrigin::Other)]);
        let owed = held.prepare(0, 10, false).plan(&now, &records).unwrap();
        let admitted = |count| {
            let (held, updates) = owed.admit(count);
            let mut page = page();
            page.after = cursor(held);
            page.origin_updates = updates;
            page
        };
        let one = measure(&admitted(1));
        let two = admitted(2);
        let estimate = json_len(&two.origin_updates[0]) + 1;
        assert!(
            measure(&two) - one > estimate,
            "the update alone frees less than the reply's room needs"
        );

        let reply = ReplyLimit {
            max_bytes: one,
            measure: std::sync::Arc::new(measure),
        };
        let mut sent = page();
        owed.fill(&mut sent, Some(&reply), cursor);
        assert_eq!(sent.origin_updates.len(), 1, "{sent:?}");
        assert_eq!(measure(&sent), one, "the reply takes its room exactly");
        assert_eq!(sent, admitted(1));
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
        assert!(owes(&held, 0, len));
        let mut seen = Vec::new();
        let mut replies = 0;
        while owes(&held, 0, len) {
            let updates = poll(&mut held, 0, len, &now, &records);
            assert!(updates.len() <= ORIGIN_UPDATE_LIMIT);
            seen.extend(updates);
            replies += 1;
            assert!(replies < 10, "never finishes");
        }
        assert_eq!(replies, 3);
        assert_eq!(seen.len(), len as usize, "each entry once");
        assert!(seen.contains(&update(3, Some(TurnOrigin::Mine))));
        assert!(seen.contains(&update(len - 1, None)));
        assert!(poll(&mut held, 0, len, &now, &records).is_empty());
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
                // A replayed cursor (the reply was lost) owes as much again;
                // a reply may have room for only some updates.
                let mut cursor = HeldOrigins::decode(&held.encode()).expect("own form");
                let room = match rng.below(3) {
                    0 => rng.below(4) as usize,
                    _ => usize::MAX,
                };
                let updates = poll_some(&mut cursor, held_from, len, &marked(&now), &records, room);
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
                let updates = poll(&mut held, held_from, len, &marked(&now), &records);
                if updates.is_empty() && !owes(&held, held_from, len) {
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
