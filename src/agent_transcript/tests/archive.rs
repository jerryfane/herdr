//! Paging on into what omp archived out of a long session, over synthetic
//! sessions archived the way omp does it.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::{
    call, request, suggest, suggestion_state, text, the_suggestion, user_origins, user_texts,
    Fixture,
};
use crate::agent_transcript::archive::ARCHIVED;
use crate::agent_transcript::index::SessionIndex;
use crate::agent_transcript::inline_images::ReplyImage;
use crate::agent_transcript::seekable_zst::{SeekableFile, UNPACKED};
use crate::agent_transcript::{
    archive, contains_reply_image, read_omp_assistant_replies_incremental, read_page,
    BrokeredPrompt, Cursor, ImageScope, LiveBranchPrefix, Page, PageRequest,
};
use crate::api::schema::{TopicSuggestionState, TranscriptEntry};
use crate::terminal::TurnOrigin;

fn part_path(session: &Path, part: u32) -> PathBuf {
    session
        .with_extension("")
        .join(format!("archive/part-{part:04}.jsonl"))
}

fn compressed_path(session: &Path, part: u32) -> PathBuf {
    part_path(session, part).with_extension("jsonl.zst")
}

/// A packed zstd frame, the size of its text and the text's checksum.
type Frame = (Vec<u8>, u32, u32);

/// `text` in frames of `size` bytes each.
fn frames(text: &[u8], size: usize) -> Vec<Frame> {
    use ruzstd::encoding::{compress_to_vec, CompressionLevel};
    text.chunks(size)
        .map(|text| {
            let packed = compress_to_vec(text, CompressionLevel::Fastest);
            (packed, text.len() as u32, checksum(text))
        })
        .collect()
}

fn checksum(text: &[u8]) -> u32 {
    twox_hash::XxHash64::oneshot(0, text) as u32
}

/// The zstd seekable format: the frames, then their sizes.
fn seekable(frames: &[Frame], checksums: bool) -> Vec<u8> {
    let mut file: Vec<u8> = frames
        .iter()
        .flat_map(|(packed, ..)| packed.clone())
        .collect();
    let sizes: Vec<(u32, u32)> = frames
        .iter()
        .map(|(packed, text, _)| (packed.len() as u32, *text))
        .collect();
    let sums: Vec<u32> = frames.iter().map(|&(_, _, checksum)| checksum).collect();
    file.extend(seek_table(&sizes, if checksums { &sums } else { &[] }));
    file
}

fn seek_table(sizes: &[(u32, u32)], checksums: &[u32]) -> Vec<u8> {
    let mut entries = Vec::new();
    for (frame, (packed, text)) in sizes.iter().enumerate() {
        entries.extend(packed.to_le_bytes());
        entries.extend(text.to_le_bytes());
        entries.extend(
            checksums
                .get(frame)
                .into_iter()
                .flat_map(|c| c.to_le_bytes()),
        );
    }
    let mut table = 0x184D_2A5E_u32.to_le_bytes().to_vec();
    table.extend((entries.len() as u32 + 9).to_le_bytes());
    table.extend(entries);
    table.extend((sizes.len() as u32).to_le_bytes());
    table.push(if checksums.is_empty() { 0 } else { 0x80 });
    table.extend(0x8F92_EAB1_u32.to_le_bytes());
    table
}

/// Writes part `part` in frames of `size` bytes beside the plain file.
fn write_compressed(session: &Path, part: u32, size: usize) {
    let text = std::fs::read(part_path(session, part)).unwrap();
    let file = seekable(&frames(&text, size), part == 2);
    std::fs::write(compressed_path(session, part), file).unwrap();
}

/// Replaces part `part` by its compressed form, as omp does.
fn compress(session: &Path, part: u32, size: usize) {
    write_compressed(session, part, size);
    std::fs::remove_file(part_path(session, part)).unwrap();
}

/// Archives everything before `kept_from` as part `part`, as omp does: the
/// entries `carried` stay as copies, the entries `protected` (ancestors of a
/// side branch) stay instead of going to the part.
fn archive_before(
    session: &Fixture,
    part: u32,
    kept_from: &str,
    carried: &[&str],
    protected: &[&str],
) {
    let content = std::fs::read_to_string(&session.path).unwrap();
    let mut lines: Vec<Value> = content
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let mut tail = lines.split_off(
        lines
            .iter()
            .position(|line| line["id"] == *kept_from)
            .unwrap(),
    );
    let older = lines.split_off(2);
    let is_segment = |line: &Value| line["customType"] == "session-archive-segment";
    let named = |line: &Value, ids: &[&str]| ids.iter().any(|id| line["id"] == **id);

    let mut archived = vec![
        lines[0].clone(),
        json!({"type": "session", "version": 3, "id": format!("part-{part}"), "archivedFrom": "sess-1"}),
    ];
    archived.extend(
        older
            .iter()
            .filter(|line| !is_segment(line) && !named(line, protected))
            .cloned(),
    );

    let segment = format!("arch-seg-{part:04}-abcd");
    let now = tail.last().unwrap()["timestamp"].clone();
    let mut kept: Vec<Value> = older
        .iter()
        .filter(|line| named(line, protected))
        .cloned()
        .collect();
    let mut last = kept
        .last()
        .map_or(json!(segment), |line| line["id"].clone());
    for line in older
        .iter()
        .filter(|line| is_segment(line) || named(line, carried))
    {
        let mut line = line.clone();
        line["parentId"] = last;
        last = line["id"].clone();
        kept.push(line);
    }
    let tail_ids: Vec<Value> = tail.iter().map(|line| line["id"].clone()).collect();
    let mut links = Vec::new();
    for line in &mut tail {
        let parent = line["parentId"].clone();
        if parent.is_null()
            || tail_ids.contains(&parent)
            || protected.iter().any(|id| parent == **id)
        {
            continue;
        }
        links.push(json!({"entryId": line["id"], "originalParentId": parent}));
        line["parentId"] = last.clone();
    }
    lines.push(json!({
        "type": "custom", "customType": "session-archive-segment", "id": segment,
        "parentId": null, "timestamp": now,
        // Where the entry says the part is does not count.
        "data": {"file": "/nowhere/part-0009.jsonl", "part": part, "reparentedLinks": links},
    }));
    lines.extend(kept);
    lines.extend(tail);
    for line in &mut lines[3..] {
        if line["parentId"].is_null() {
            line["parentId"] = json!(segment);
        }
    }

    let jsonl = |lines: &[Value]| {
        lines
            .iter()
            .map(|line| format!("{line}\n"))
            .collect::<String>()
    };
    let path = part_path(&session.path, part);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, jsonl(&archived)).unwrap();
    let rewritten = session.path.with_extension("tmp");
    std::fs::write(&rewritten, jsonl(&lines)).unwrap();
    std::fs::rename(&rewritten, &session.path).unwrap();
}

/// The pages from the newest one (or from before `from`) to the start.
fn pages(session: &Fixture, from: Option<&str>, base: &PageRequest) -> Vec<Page> {
    let mut before = from.map(str::to_owned);
    let mut pages = Vec::new();
    loop {
        let request = PageRequest {
            before: before.take(),
            ..base.clone()
        };
        let page = read_page(&session.path, &request).unwrap();
        before.clone_from(&page.before);
        pages.push(page);
        if before.is_none() {
            return pages;
        }
        assert!(pages.len() < 100, "paging never ends");
    }
}

fn entries(pages: &[Page]) -> Vec<TranscriptEntry> {
    pages
        .iter()
        .rev()
        .flat_map(|page| page.entries.clone())
        .collect()
}

fn walk(session: &Fixture, base: &PageRequest) -> Vec<TranscriptEntry> {
    entries(&pages(session, None, base))
}

fn turns(limit: u32) -> PageRequest {
    request(None, None, Some(limit))
}

/// Four turns; the second and the third go on where [`archived_twice`] cuts.
struct Conversation {
    session: Fixture,
    reminder: String,
    todo: String,
    first_kept: String,
    second_kept: String,
}

fn conversation(tag: &str) -> Conversation {
    let mut session = Fixture::new(tag);
    session.user("prompt one");
    session.assistant(
        vec![call("c1", "bash", Some("Checking"), json!({}))],
        "toolUse",
    );
    session.result("c1", "bash", false, json!({}));
    session.assistant(vec![text("reply one ![plot](/tmp/plot.png)")], "stop");
    let reminder = session.push(json!({"type": "custom", "customType": "reminder", "data": {}}));
    session.user("prompt two");
    session.assistant(
        vec![
            call("t2", "todo", None, json!({})),
            call("c2", "bash", Some("Building"), json!({})),
        ],
        "toolUse",
    );
    let todo = session.result(
        "t2",
        "todo",
        false,
        json!({"phases": [{"name": "Work", "tasks": [{"content": "build", "status": "pending"}]}]}),
    );
    session.result("c2", "bash", true, json!({}));
    let first_kept = session.assistant(vec![text("still on two")], "stop");
    session.push(json!({"type": "compaction", "summary": "s", "tokensBefore": 50_000}));
    session.user("prompt three");
    session.assistant(vec![text("three breaks off")], "error");
    let second_kept = session.assistant(vec![text("three after a retry")], "stop");
    session.push(json!({"type": "compaction", "summary": "s", "tokensBefore": 80_000}));
    session.user("prompt four");
    session.assistant(vec![text("reply four")], "stop");
    Conversation {
        session,
        reminder,
        todo,
        first_kept,
        second_kept,
    }
}

impl Conversation {
    fn archive_first(&self) {
        let carried = [&*self.reminder, &*self.todo];
        archive_before(&self.session, 1, &self.first_kept, &carried, &[]);
    }

    fn archive_second(&self) {
        let carried = [&*self.reminder, &*self.todo];
        archive_before(&self.session, 2, &self.second_kept, &carried, &[]);
    }
}

fn archived_twice(tag: &str) -> Conversation {
    let conversation = conversation(tag);
    conversation.archive_first();
    conversation.archive_second();
    conversation
}

/// A turn of [`chat`], from 1, and which of its four entries: the prompt, a
/// tool call, its result or the reply.
type Place = (usize, usize);

/// Six turns. With a pair of places the first four are archived, each to its
/// own part, and the later place has the id of the earlier one.
struct Chat {
    session: Fixture,
    ids: Vec<String>,
    /// A custom entry and a todo result of turn 1: omp keeps copies of them.
    carried: [String; 2],
}

fn nth((turn, slot): Place) -> usize {
    (turn - 1) * 4 + slot
}

fn chat(tag: &str, pair: Option<[Place; 2]>) -> Chat {
    let mut chat = Chat {
        session: Fixture::new(tag),
        ids: Vec::new(),
        carried: Default::default(),
    };
    for turn in 1..=6 {
        let name = format!("c{turn}");
        for slot in 0..4 {
            let session = &mut chat.session;
            let mut id = match slot {
                0 => session.user(&format!("prompt {turn}")),
                1 => session.assistant(
                    vec![call(&name, "bash", Some("Checking"), json!({}))],
                    "toolUse",
                ),
                2 => session.result(&name, "bash", false, json!({})),
                _ => session.assistant(vec![text(&format!("reply {turn}"))], "stop"),
            };
            if let Some([older, _]) = pair.filter(|pair| pair[1] == (turn, slot)) {
                id.clone_from(&chat.ids[nth(older)]);
                rename_last(session, &id);
            }
            chat.ids.push(id);
            if (turn, slot) == (1, 2) {
                let reminder =
                    session.push(json!({"type": "custom", "customType": "reminder", "data": {}}));
                session.assistant(vec![call("t1", "todo", None, json!({}))], "toolUse");
                let tasks = json!([{"content": "build", "status": "pending"}]);
                let phases = json!({"phases": [{"name": "Work", "tasks": tasks}]});
                chat.carried = [reminder, session.result("t1", "todo", false, phases)];
            }
        }
        if pair.is_some() && (2..=5).contains(&turn) {
            chat.archive_up_to(turn);
        }
    }
    chat
}

/// Gives the newest entry the id `id`.
fn rename_last(session: &mut Fixture, id: &str) {
    let content = std::fs::read_to_string(&session.path).unwrap();
    let (before, last) = content.trim_end().rsplit_once('\n').unwrap();
    let mut last: Value = serde_json::from_str(last).unwrap();
    last["id"] = json!(id);
    std::fs::write(&session.path, format!("{before}\n{last}\n")).unwrap();
    session.last = Some(id.to_owned());
}

impl Chat {
    /// Archives the turn before `turn`, the oldest in the file.
    fn archive_up_to(&self, turn: usize) {
        let carried = [&*self.carried[0], &*self.carried[1]];
        let kept_from = &self.ids[nth((turn, 0))];
        archive_before(&self.session, turn as u32 - 1, kept_from, &carried, &[]);
    }
}

fn as_json(entries: &[TranscriptEntry]) -> Vec<String> {
    entries
        .iter()
        .map(|entry| serde_json::to_string(entry).unwrap())
        .collect()
}

/// What [`chat`] with `pair` must show: the same as in one file.
fn chat_entries([older, newer]: [Place; 2]) -> Vec<String> {
    let whole = chat("same-id-whole", None);
    let [id, renamed] = [older, newer].map(|place| &*whole.ids[nth(place)]);
    as_json(&walk(&whole.session, &turns(50)))
        .iter()
        .map(|entry| entry.replace(renamed, id))
        .collect()
}

/// A page per turn, and a page per entry that shows something.
fn page_sizes() -> [PageRequest; 2] {
    let smallest = PageRequest {
        max_bytes: Some(1),
        ..turns(50)
    };
    [turns(1), smallest]
}

fn pages_every_entry_once(pair: [Place; 2]) {
    let expected = chat_entries(pair);
    let plans = |entries: &[String]| {
        let plan = |entry: &&String| entry.contains("\"plan\"");
        entries.iter().filter(plan).count()
    };
    assert_eq!(plans(&expected), 1);
    for base in page_sizes() {
        let session = chat("same-id", Some(pair)).session;
        for parts in ["read while paging", "all read before"] {
            let all = as_json(&walk(&session, &base));
            assert_eq!(all, expected, "{pair:?}, parts {parts}, {base:?}");
        }
        // The agent's file list reads the same history.
        let prefix = LiveBranchPrefix::default();
        let read = read_omp_assistant_replies_incremental(&session.path, &prefix, None).unwrap();
        let mut replies: Vec<String> = read
            .archived_replies
            .into_iter()
            .flatten()
            .chain(read.new_live_replies)
            .map(|(_, text)| text)
            .filter(|text| text.starts_with("reply"))
            .collect();
        replies.sort();
        let every: Vec<String> = (1..=6).map(|turn| format!("reply {turn}")).collect();
        assert_eq!(replies, every, "{pair:?}");
    }
}

#[test]
fn two_archived_entries_with_one_id_are_both_shown_once() {
    for older in 0..8 {
        for newer in 0..4 {
            pages_every_entry_once([(older / 4 + 1, older % 4), (4, newer)]);
        }
    }
}

#[test]
fn an_archived_and_a_live_entry_with_one_id_are_both_shown_once() {
    for older in [(1, 0), (2, 0), (2, 2), (2, 3), (3, 3)] {
        for newer in [(5, 0), (5, 3), (6, 2)] {
            pages_every_entry_once([older, newer]);
        }
    }
}

/// The id of the entry a `before` cursor names, and its number.
fn named(before: &str) -> (String, u32) {
    match Cursor::decode(before, "sess-1").unwrap() {
        Cursor::Before { record, id } => (id, record),
        cursor => panic!("not a before cursor: {cursor:?}"),
    }
}

#[test]
fn a_page_can_start_at_either_of_two_entries_with_one_id() {
    // One page per entry starts at every slot but the reply, which shares its
    // page with the result before it.
    let [by_turn, by_entry] = page_sizes();
    for (slot, base) in [
        (0, by_turn),
        (0, by_entry.clone()),
        (1, by_entry.clone()),
        (2, by_entry),
    ] {
        for newer in [4, 5] {
            let pair = [(2, slot), (newer, slot)];
            let expected = chat_entries(pair);
            let chat = chat("same-id-edge", Some(pair));
            let pages = pages(&chat.session, None, &base);
            let mut cursors = Vec::new();
            for (at, page) in pages.iter().enumerate() {
                let Some(before) = &page.before else { continue };
                let rest = as_json(&entries(&pages[at + 1..]));
                assert!(expected.starts_with(&rest));
                let again = walk_from(&chat.session, before, &base);
                assert_eq!(again, rest, "{pair:?}, page {at}");

                let (id, record) = named(before);
                let twin = id == chat.ids[nth(pair[0])];
                if twin {
                    cursors.push(before);
                }
                // One from before archived entries had their time in it.
                if record & ARCHIVED != 0 {
                    let record = u32::MAX;
                    let old = Cursor::Before { record, id }.encode("sess-1");
                    let again = walk_from(&chat.session, &old, &base);
                    assert!(expected.starts_with(&again));
                    // It can only mean the newer of two: that repeats entries,
                    // the other would skip some.
                    assert!(again.len() == rest.len() || twin && again.len() > rest.len());
                }
            }
            assert_eq!(cursors.len(), 2, "{pair:?}");
            assert_ne!(cursors[0], cursors[1]);
        }
    }
}

fn walk_from(session: &Fixture, before: &str, base: &PageRequest) -> Vec<String> {
    as_json(&entries(&pages(session, Some(before), base)))
}

#[test]
fn a_cursor_at_one_of_two_entries_with_one_id_survives_its_archiving() {
    let pair = [(2, 0), (5, 0)];
    let chat = chat("same-id-held", Some(pair));
    let mut read = Vec::new();
    let mut before: Option<String> = None;
    for _ in 0..2 {
        let page = chat.session.page(before.as_deref(), None, Some(1));
        before.clone_from(&page.before);
        read.push(page);
    }
    assert_eq!(named(before.as_deref().unwrap()).0, chat.ids[nth(pair[0])]);
    chat.archive_up_to(6);
    read.extend(pages(&chat.session, before.as_deref(), &turns(1)));
    assert_eq!(as_json(&entries(&read)), chat_entries(pair));
}

#[test]
fn a_cursor_at_an_entry_omp_kept_a_copy_of_means_the_original() {
    let chat = chat("same-id-copy", Some([(2, 0), (4, 0)]));
    let cursor = Cursor::Before {
        record: u32::MAX,
        id: chat.carried[1].clone(),
    };
    let before = cursor.encode("sess-1");
    let older = entries(&pages(&chat.session, Some(&before), &turns(1)));
    assert_eq!(user_texts(&older), ["prompt 1"]);
}

#[test]
fn a_session_archived_twice_pages_like_one_file() {
    let whole = conversation("archive-whole").session;
    let all = walk(&whole, &turns(50));
    assert!(all
        .iter()
        .any(|entry| matches!(entry, TranscriptEntry::Plan { .. })));

    // Each part plain, or compressed in frames of that size: shorter than an
    // entry, holding a few, or holding them all.
    for forms in [
        [None, None],
        [Some(50), Some(700)],
        [Some(1 << 20), None],
        [None, Some(1 << 20)],
    ] {
        let archived = archived_twice("archive-twice").session;
        for (part, size) in (1..).zip(forms) {
            if let Some(size) = size {
                compress(&archived.path, part, size);
            }
        }
        pages_like(&archived, &all);
    }
}

/// Every way of paging through `archived` gives `all`.
fn pages_like(archived: &Fixture, all: &[TranscriptEntry]) {
    for limit in [1, 2, 50] {
        let pages = pages(archived, None, &turns(limit));
        assert_eq!(entries(&pages), all, "limit {limit}");
        // Older entries were promised only where there were some.
        assert!(pages.iter().all(|page| !page.entries.is_empty()));
    }
    for max_bytes in [1, 400, 100_000] {
        let budget = PageRequest {
            max_bytes: Some(max_bytes),
            ..turns(50)
        };
        assert_eq!(walk(archived, &budget), all, "max_bytes {max_bytes}");
    }

    // The newest page ends where the file does, and says there is more.
    let newest = read_page(&archived.path, &turns(50)).unwrap();
    assert_eq!(user_texts(&newest.entries), ["prompt four"]);
    assert!(newest.before.is_some());
    // The same page again has the same cursors.
    let again = |before: &Option<String>| {
        let request = request(before.as_deref(), None, Some(1));
        read_page(&archived.path, &request).unwrap().before
    };
    assert!(again(&newest.before).is_some());
    assert_eq!(again(&newest.before), again(&newest.before));
}

#[test]
fn a_cursor_survives_archiving_while_paging() {
    let whole = conversation("archive-mid-whole").session;
    let all = walk(&whole, &turns(1));
    for held in 1..=3 {
        for archivings in 1..=2 {
            let conversation = conversation("archive-mid");
            let session = &conversation.session;
            let mut before = None;
            let mut read = Vec::new();
            for _ in 0..held {
                let page = session.page(before.as_deref(), None, Some(1));
                before.clone_from(&page.before);
                read.push(page);
            }
            conversation.archive_first();
            if archivings == 2 {
                conversation.archive_second();
            }
            read.extend(pages(session, before.as_deref(), &turns(1)));
            assert_eq!(
                entries(&read),
                all,
                "archived {archivings} times after {held} pages"
            );
        }
    }
}

#[test]
fn a_side_branch_kept_in_the_file_leaves_no_gap() {
    let build = |tag| {
        let mut session = Fixture::new(tag);
        let first = session.user("prompt one");
        let fork = session.assistant(vec![text("reply one")], "stop");
        session.user("prompt two");
        session.assistant(vec![text("reply two")], "stop");
        let kept = session.user("prompt three");
        let tip = session.assistant(vec![text("reply three")], "stop");
        let aside = json!({"type": "custom", "customType": "label", "data": {}});
        session.push_under(aside.clone(), Some(&fork));
        session.push_under(aside, Some(&tip));
        session.user("prompt four");
        (session, first, fork, kept)
    };
    let (whole, ..) = build("archive-fork-whole");
    let (archived, first, fork, kept) = build("archive-fork");
    archive_before(&archived, 1, &kept, &[], &[&first, &fork]);
    assert_eq!(walk(&archived, &turns(1)), walk(&whole, &turns(1)));
}

#[test]
fn a_suggestion_shown_from_the_archive_is_resent_when_its_state_changes() {
    let mut session = Fixture::new("archive-suggestion");
    session.user("prompt one");
    suggest(&mut session, "sg_first", &[]);
    let second = session.user("prompt two");
    suggest(&mut session, "sg_second", &[]);
    let third = session.user("prompt three");
    session.assistant(vec![text("reply three")], "stop");
    archive_before(&session, 1, &second, &[], &[]);
    archive_before(&session, 2, &third, &[], &[]);

    let newest = session.newest();
    assert_eq!(user_texts(&newest.entries), ["prompt three"]);
    let older = session.page(newest.before.as_deref(), None, Some(1));
    assert_eq!(user_texts(&older.entries), ["prompt two"]);
    let state = |entries: &[TranscriptEntry], id| match the_suggestion(entries, id) {
        Some(TranscriptEntry::TopicSuggestion { state, .. }) => Some(state),
        _ => None,
    };
    assert_eq!(
        state(&older.entries, "sg_second"),
        Some(TopicSuggestionState::Open)
    );

    for id in ["sg_second", "sg_first"] {
        let data = json!({"id": id, "state": "dismissed", "by": "owner"});
        suggestion_state(&mut session, data);
    }
    let poll = |after: &str, held_from: Option<&str>| {
        let request = PageRequest {
            held_from: held_from.map(str::to_owned),
            ..request(None, Some(after), None)
        };
        read_page(&session.path, &request).unwrap()
    };
    // Each client gets the suggestions it holds, whatever is indexed by then.
    let held_older = older.before.as_deref();
    let cases: [(Option<&str>, &[&str]); 5] = [
        (None, &[]),
        (newest.before.as_deref(), &[]),
        (held_older, &["sg_second"]),
        (Some(""), &["sg_second", "sg_first"]),
        (held_older, &["sg_second"]),
    ];
    for (held_from, resent) in cases {
        let page = poll(&newest.after, held_from);
        assert_eq!(page.resent.unwrap(), resent, "{held_from:?}");
        assert_eq!(page.entries.len(), resent.len());
        for &id in resent {
            assert_eq!(
                state(&page.entries, id),
                Some(TopicSuggestionState::Dismissed)
            );
        }
        // Nothing changed since: nothing is sent again.
        let quiet = poll(&page.after, held_from);
        assert_eq!(quiet.resent, Some(Vec::new()), "{held_from:?}");
    }
}

#[test]
fn history_ends_at_a_part_that_cannot_be_read() {
    let users = |session: &Fixture| {
        let entries = walk(session, &turns(1));
        user_texts(&entries)
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    type Damage<'a> = (&'a str, &'a dyn Fn(&Path));
    // Writes the part at `plain` compressed after `change`, without the plain file.
    let recompress = |plain: &Path, change: &dyn Fn(&mut Vec<Frame>)| {
        let mut frames = frames(&std::fs::read(plain).unwrap(), 500);
        change(&mut frames);
        std::fs::write(plain.with_extension("jsonl.zst"), seekable(&frames, false)).unwrap();
        std::fs::remove_file(plain).unwrap();
    };
    let cut = |plain: &Path, from_end: u64| {
        recompress(plain, &|_| {});
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(plain.with_extension("jsonl.zst"))
            .unwrap();
        file.set_len(file.metadata().unwrap().len() - from_end)
            .unwrap();
    };
    let damage: [Damage<'_>; 9] = [
        ("compressed, cut off", &|part| cut(part, 1)),
        ("compressed, without table", &|part| {
            let frames = frames(&std::fs::read(part).unwrap(), 500);
            let packed: Vec<u8> = frames.into_iter().flat_map(|(packed, ..)| packed).collect();
            std::fs::write(part.with_extension("jsonl.zst"), packed).unwrap();
            std::fs::remove_file(part).unwrap();
        }),
        ("compressed, truncated last frame", &|part| {
            recompress(part, &|frames| {
                let (packed, ..) = frames.last_mut().unwrap();
                packed.truncate(packed.len() - 3);
            })
        }),
        ("compressed, sizes of other frames", &|part| {
            recompress(part, &|frames| frames[1].1 -= 1)
        }),
        ("compressed, no zstd in a frame", &|part| {
            recompress(part, &|frames| frames[1].0.fill(0))
        }),
        ("compressed, empty", &|part| {
            std::fs::write(part.with_extension("jsonl.zst"), "").unwrap();
            std::fs::remove_file(part).unwrap();
        }),
        ("missing", &|part| std::fs::remove_file(part).unwrap()),
        ("garbled", &|part| {
            std::fs::write(part, "{\"type\":\n\0\n").unwrap()
        }),
        ("folder", &|part| {
            std::fs::remove_file(part).unwrap();
            std::fs::create_dir(part).unwrap();
        }),
    ];
    for (name, damage) in damage {
        let session = archived_twice("archive-damaged").session;
        // The parts are indexed before the first one is lost.
        assert_eq!(users(&session).len(), 4);
        damage(&part_path(&session.path, 1));
        assert_eq!(users(&session), ["prompt three", "prompt four"], "{name}");
        damage(&part_path(&session.path, 2));
        assert_eq!(users(&session), ["prompt four"], "{name}");
    }
}

#[test]
fn a_part_compressed_while_paging_neither_repeats_nor_loses_turns() {
    for size in [60, 1 << 20] {
        let session = archived_twice("archive-compressed-later").session;
        let all = walk(&session, &turns(1));
        let digest = || archive::archive_parts_digest(&session.path).unwrap();
        let plain = digest();
        let newest = read_page(&session.path, &turns(1)).unwrap();
        // While both are there the plain one counts, and a part counts once.
        for part in [1, 2] {
            let damaged = compressed_path(&session.path, part);
            std::fs::write(damaged, "not read").unwrap();
        }
        assert_eq!(walk(&session, &turns(1)), all);
        assert_eq!(digest(), plain);

        for part in [2, 1] {
            let before = digest();
            compress(&session.path, part, size);
            assert_ne!(digest(), before);
            let mut seen = entries(&pages(&session, newest.before.as_deref(), &turns(1)));
            seen.extend(newest.entries.clone());
            assert_eq!(seen, all, "part {part}, frames of {size}");
            assert_eq!(walk(&session, &turns(50)), all);
        }
        // A damaged one is read again once it is another file.
        let good = compressed_path(&session.path, 2);
        let bytes = std::fs::read(&good).unwrap();
        std::fs::write(&good, &bytes[..bytes.len() - 1]).unwrap();
        assert_eq!(user_texts(&walk(&session, &turns(1))), ["prompt four"]);
        std::fs::write(&good, &bytes).unwrap();
        assert_eq!(walk(&session, &turns(1)), all);
    }
}

#[test]
fn a_page_unpacks_a_frame_once_however_many_entries_it_holds() {
    let session = archived_twice("archive-unpacked-once").session;
    compress(&session.path, 1, 1 << 20);
    compress(&session.path, 2, 1 << 20);
    let all = walk(&session, &turns(50));
    // The parts are indexed now, what remains is reading their entries.
    let newest = read_page(&session.path, &turns(50)).unwrap();
    UNPACKED.set(0);
    let older = request(newest.before.as_deref(), None, Some(50));
    let older = read_page(&session.path, &older).unwrap();
    assert!(older.entries.len() > 5 && older.before.is_none());
    assert_eq!(older.entries.len() + newest.entries.len(), all.len());
    assert_eq!(UNPACKED.get(), 2);
}

/// Numbered lines of changing length, some 20 KB.
fn sample() -> Vec<u8> {
    (0..400)
        .map(|n| format!("line {n} {}\n", "abc".repeat(n * 7 % 31)))
        .collect::<String>()
        .into_bytes()
}

fn open_bytes(folder: &Fixture, bytes: &[u8]) -> std::io::Result<SeekableFile> {
    let path = folder.path.with_file_name("text.zst");
    std::fs::write(&path, bytes).unwrap();
    SeekableFile::open(std::fs::File::open(path).unwrap())
}

#[test]
fn compressed_text_reads_the_same_at_every_offset() {
    use std::io::Read;

    let folder = Fixture::new("seekable-offsets");
    let text = sample();
    let mut packed = frames(&text, 1000);
    let count = packed.len();
    // Frames without text are allowed.
    packed.insert(3, (Vec::new(), 0, 0));
    packed.push((Vec::new(), 0, 0));
    for checksums in [false, true] {
        let mut file = open_bytes(&folder, &seekable(&packed, checksums)).unwrap();
        let mut whole = Vec::new();
        file.read_to_end(&mut whole).unwrap();
        assert_eq!(whole, text);

        // Shorter than a frame, and longer than two.
        for len in [70, 2300] {
            let at: Vec<usize> = (0..text.len()).step_by(len).collect();
            let forwards: Vec<usize> = at.clone();
            let backwards: Vec<usize> = at.into_iter().rev().collect();
            for order in [forwards, backwards] {
                let mut file = open_bytes(&folder, &seekable(&packed, checksums)).unwrap();
                // Start at the side the order starts at.
                let first = order[0];
                UNPACKED.set(0);
                let last_byte = if first == 0 { 0 } else { text.len() - 1 };
                file.read_at(last_byte as u64, 1).unwrap();
                for from in order {
                    let to = text.len().min(from + len);
                    let piece = file.read_at(from as u64, (to - from) as u32).unwrap();
                    assert_eq!(piece, text[from..to], "{from}..{to}");
                }
                assert_eq!(UNPACKED.get(), count, "pieces of {len} from {first}");
            }
        }
        assert!(file.read_at(0, 0).unwrap().is_empty());
        for (at, len) in [(text.len() as u64, 1), (0, u32::MAX), (u64::MAX, 2)] {
            assert!(file.read_at(at, len).is_err());
        }
    }
    let mut empty = open_bytes(&folder, &seekable(&[], false)).unwrap();
    assert_eq!(empty.read(&mut [0; 4]).unwrap(), 0);
}

#[test]
fn a_seek_table_that_cannot_be_true_is_refused() {
    const MIB: u32 = 1024 * 1024;
    let folder = Fixture::new("seekable-table");
    let refused = |name: &str, bytes: &[u8]| {
        let error = open_bytes(&folder, bytes).err().expect(name);
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{name}");
    };
    let packed = frames(&sample(), 1000);
    let good = seekable(&packed, false);
    assert!(open_bytes(&folder, &good).is_ok());
    for end in 0..good.len() {
        if end % 97 == 0 || end + 40 > good.len() {
            refused("cut off", &good[..end]);
        }
    }
    let changed = |from_end: usize, byte: u8| {
        let mut bytes = good.clone();
        let at = bytes.len() - from_end;
        assert_ne!(bytes[at], byte);
        bytes[at] = byte;
        bytes
    };
    refused("magic number", &changed(1, 0));
    refused("reserved bit", &changed(5, 4));
    refused("checksums it does not have", &changed(5, 0x80));
    refused("one frame less", &changed(9, packed.len() as u8 - 1));
    refused("more frames than fit the file", &changed(8, 0xff));
    refused("more frames than allowed", &changed(6, 0xff));

    refused("frame too large", &seek_table(&[(0, 4 * MIB + 1)], &[]));
    refused("packed too large", &seek_table(&[(5 * MIB, 1)], &[]));
    refused("more than the file", &seek_table(&[(1, 1)], &[]));
    refused("sums", &seek_table(&[(u32::MAX, u32::MAX); 3], &[]));
    assert!(open_bytes(&folder, &seek_table(&[(0, 4 * MIB); 1024], &[])).is_ok());
    refused("text too large", &seek_table(&[(0, 4 * MIB); 1025], &[]));
    refused("bytes before the frames", &[&[0; 5], &*good].concat());
}

/// A frame that declares a window of `1 << (10 + exponent)` bytes and holds one
/// block of `len` times the same byte.
fn repeated(exponent: u8, len: u32) -> Vec<u8> {
    let mut frame = vec![0x28, 0xB5, 0x2F, 0xFD, 0, exponent << 3];
    // The last block, run-length encoded.
    frame.extend(&((len << 3) | 0b011).to_le_bytes()[..3]);
    frame.push(b'x');
    frame
}

#[test]
fn a_frame_that_does_not_hold_what_the_table_says_is_refused() {
    let folder = Fixture::new("seekable-frame");
    let read_with = |packed: Vec<u8>, text: u32, checksum: Option<u32>| {
        let frame = (packed, text, checksum.unwrap_or_default());
        open_bytes(&folder, &seekable(&[frame], checksum.is_some()))
            .unwrap()
            .read_at(0, text)
    };
    let read = |packed, text| read_with(packed, text, None);
    assert_eq!(read(repeated(7, 1000), 1000).unwrap(), [b'x'; 1000]);
    for (name, packed, text) in [
        ("more text", repeated(7, 1000), 999),
        ("less text", repeated(7, 1000), 1001),
        ("window of 16 MiB", repeated(14, 1000), 1000),
        ("more frames", repeated(7, 1000).repeat(2), 1000),
    ] {
        let error = read(packed, text).expect_err(name);
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{name}");
    }

    // The checksum omp's own writer gives this text.
    let sum = Some(0x9cb7_00e1);
    assert!(read_with(repeated(7, 1000), 1000, sum).is_ok());
    let error = read_with(repeated(7, 1000), 1000, sum.map(|sum| sum ^ 1)).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);

    // One flipped byte gives an error or other text, and never a panic. With a
    // checksum it never gives other text.
    let text = &sample()[..3000];
    let [(packed, _, sum)] = &frames(text, 3000)[..] else {
        panic!("one frame");
    };
    assert!(packed.len() < 2000, "is not compressed");
    let mut errors = 0;
    for at in 0..packed.len() {
        for flip in [0x01, 0x10, 0x80, 0xff] {
            let mut packed = packed.clone();
            packed[at] ^= flip;
            if let Ok(read) = read_with(packed.clone(), text.len() as u32, Some(*sum)) {
                assert!(read == text, "other text with byte {at} changed");
            }
            match read(packed, text.len() as u32) {
                Ok(read) => assert_eq!(read.len(), text.len()),
                Err(_) => errors += 1,
            }
        }
    }
    assert!(errors > 0);
}

#[test]
fn a_part_with_an_endless_line_is_refused() {
    let index = |max| SessionIndex::of_part(Path::new("s.jsonl"), &b"{}\n{\"a\":1}\n{"[..], max);
    assert!(index(8).is_ok());
    assert!(index(7).is_err());
}

#[cfg(unix)]
#[test]
fn a_part_that_was_unreadable_for_a_moment_comes_back() {
    use std::os::unix::fs::PermissionsExt;

    let session = archived_twice("archive-unreadable").session;
    let part = part_path(&session.path, 2);
    let allow = |mode| {
        std::fs::set_permissions(&part, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let users = || user_texts(&walk(&session, &turns(1))).len();
    allow(0o000);
    if std::fs::File::open(&part).is_ok() {
        return; // root reads it anyway
    }
    assert_eq!(users(), 1);
    allow(0o644);
    assert_eq!(users(), 4);
}

#[cfg(unix)]
#[test]
fn links_out_of_the_archive_folder_are_refused() {
    let read = |session: &Fixture| walk(session, &turns(50));
    for linked in [
        "archive/part-0002.jsonl",
        "archive/part-0002.jsonl.zst",
        "archive",
        "",
    ] {
        let session = archived_twice("archive-linked").session;
        if linked.ends_with(".zst") {
            compress(&session.path, 2, 500);
        }
        let own = session.path.with_extension("");
        let path = if linked.is_empty() {
            own.clone()
        } else {
            own.join(linked)
        };
        let elsewhere = session.path.with_file_name("elsewhere");
        std::fs::rename(&path, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        assert_eq!(user_texts(&read(&session)), ["prompt four"], "{linked}");
        let newest = read_page(&session.path, &turns(50)).unwrap();
        assert_eq!(newest.before, None);
    }
}

#[test]
fn a_guest_sees_the_same_of_archived_history_as_of_one_file() {
    let image = &ReplyImage::Local("/tmp/plot.png".into());
    let build = |tag, clear: bool| {
        let mut session = Fixture::new(tag);
        session.user("prompt one");
        session.assistant(vec![text("reply one ![plot](/tmp/plot.png)")], "stop");
        if clear {
            session.push(json!({"type": "reset_boundary"}));
        }
        session.user("prompt two");
        session.assistant(vec![text("reply two")], "stop");
        session.user("prompt three");
        let kept = session.assistant(vec![text("reply three")], "stop");
        session.user("prompt four");
        (session, kept)
    };
    for (clear, compressed) in [(false, false), (true, false), (false, true), (true, true)] {
        let (whole, _) = build("archive-guest-whole", clear);
        let (archived, kept) = build("archive-guest", clear);
        archive_before(&archived, 1, &kept, &[], &[]);
        if compressed {
            compress(&archived.path, 1, 300);
        }
        let at = |n| whole.ms(n);
        let shift = u32::from(clear);
        let prompts = vec![
            BrokeredPrompt::new("prompt two", at(3 + shift), TurnOrigin::Mine),
            BrokeredPrompt::new("prompt three", at(5 + shift), TurnOrigin::Other),
        ];
        for guest in [false, true] {
            let base = PageRequest {
                brokered_prompts: prompts.clone(),
                guest,
                ..turns(1)
            };
            let mut seen = walk(&archived, &base);
            assert_eq!(seen, walk(&whole, &base));
            let mut page = archived.newest();
            page.entries = std::mem::take(&mut seen);
            let mut origins = vec![
                (
                    "prompt two".to_owned(),
                    (!guest).then_some(TurnOrigin::Mine),
                ),
                ("prompt three".to_owned(), Some(TurnOrigin::Other)),
                ("prompt four".to_owned(), None),
            ];
            if !clear {
                origins.insert(0, ("prompt one".to_owned(), None));
            }
            assert_eq!(user_origins(&page), origins);
        }
        // An image is served where its reply is shown.
        let shown = contains_reply_image(&archived.path, &ImageScope::default(), image).unwrap();
        assert_eq!(shown, !clear);
    }
}

#[test]
fn live_reads_never_wait_for_the_archive() {
    let mut session = archived_twice("archive-live").session;
    let path = session.path.clone();
    // As if another client's first page into a huge part were being indexed.
    let (after, newest) = archive::with_archive(&path, |_| {
        let newest = session.newest();
        session.assistant(vec![text("one more")], "stop");
        (session.page(None, Some(&newest.after), None), newest)
    });
    assert_eq!(user_texts(&newest.entries), ["prompt four"]);
    assert!(matches!(
        &after.entries[..],
        [TranscriptEntry::Reply { text, .. }, TranscriptEntry::TurnEnd { .. }] if text == "one more"
    ));
}

/// Time and memory of the first page into a 500 MB part, and of the next.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "writes a 500 MB file"]
fn first_page_into_a_huge_part() {
    use std::io::Write as _;

    let mut session = Fixture::new("archive-huge");
    let first = session.user("prompt one");
    let kept = session.user("prompt two");
    archive_before(&session, 1, &kept, &[], &[]);
    let part = part_path(&session.path, 1);
    let mut file = std::io::BufWriter::new(
        std::fs::OpenOptions::new()
            .append(true)
            .open(&part)
            .unwrap(),
    );
    let output = "some output of a tool\\n".repeat(1_000);
    let mut parent = first;
    for n in 0..80_000 {
        let id = format!("{:08x}", 0x1000_0000 + n);
        let message = match n % 4 {
            0 => r#"{"role":"user","content":[{"type":"text","text":"go on"}]}"#.to_owned(),
            1 => format!(
                r#"{{"role":"assistant","stopReason":"toolUse","content":[{{"type":"toolCall","id":"toolu_{n:026}","name":"bash","arguments":{{}}}}]}}"#
            ),
            2 => format!(
                r#"{{"role":"toolResult","toolCallId":"toolu_{:026}","toolName":"bash","content":[{{"type":"text","text":"{output}"}}]}}"#,
                n - 1
            ),
            _ => r#"{"role":"assistant","stopReason":"stop","content":[{"type":"text","text":"done"}]}"#.to_owned(),
        };
        writeln!(
            file,
            r#"{{"type":"message","id":"{id}","parentId":"{parent}","timestamp":"2026-10-23T10:00:00.000Z","message":{message}}}"#
        )
        .unwrap();
        parent = id;
    }
    file.into_inner().unwrap().sync_all().unwrap();
    // The kept entry continues the last archived one.
    let content = std::fs::read_to_string(&session.path).unwrap();
    let link = format!(r#""originalParentId":"{parent}""#);
    let old = format!(r#""originalParentId":"{}""#, "00000001");
    assert!(content.contains(&old));
    std::fs::write(&session.path, content.replace(&old, &link)).unwrap();

    let resident = || {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = |name: &str| {
            let line = status.lines().find(|line| line.starts_with(name)).unwrap();
            line.split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u64>()
                .unwrap()
                / 1024
        };
        (line("VmRSS:"), line("VmHWM:"))
    };
    let newest = session.newest();
    let before_mb = resident();
    let mut before = newest.before;
    for page in ["first", "second", "third"] {
        let started = std::time::Instant::now();
        let read = session.page(before.as_deref(), None, None);
        eprintln!(
            "{page} page into {} MB: {:?}, {} entries, resident MB (now, peak) {:?} -> {:?}",
            std::fs::metadata(&part).unwrap().len() / 1_000_000,
            started.elapsed(),
            read.entries.len(),
            before_mb,
            resident(),
        );
        assert_eq!(user_texts(&read.entries).len(), 20);
        before = read.before;
    }
}

#[test]
fn agent_files_keeps_archived_files_pages_and_caches_unchanged_history() {
    let dir = std::env::temp_dir().join(format!(
        "herdr-archive-agent-files-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let early_png = dir.join("plot.png");
    let early_pdf = dir.join("brief.pdf");
    let recent_csv = dir.join("summary.csv");
    std::fs::write(&early_png, b"\x89PNG\r\n\x1a\npng").unwrap();
    std::fs::write(&early_pdf, b"%PDF-1.4\npdf").unwrap();
    std::fs::write(&recent_csv, b"a,b\n1,2\n").unwrap();

    let mut session = Fixture::new("archive-agent-files");
    session.user("turn 1");
    session.assistant_at(
        vec![text(&format!("Early chart: {}", early_png.display()))],
        "stop",
        1_000,
    );
    session.user("turn 2");
    session.assistant_at(
        vec![text(&format!("Early brief: {}", early_pdf.display()))],
        "stop",
        2_000,
    );
    let kept = session.user("turn 3");
    session.assistant_at(
        vec![text(&format!("Recent data: {}", recent_csv.display()))],
        "stop",
        3_000,
    );

    // Before archiving: all 3 files present.
    let before_archive = crate::agent_transcript::agent_files::list_files_for_omp(
        &session.path,
        None,
        &[],
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(before_archive.files.len(), 3);

    // Archive everything before `kept` into part-0001.jsonl.
    archive_before(&session, 1, &kept, &[], &[]);

    // After archiving: all 3 files must STILL be present, newest first.
    let after_archive = crate::agent_transcript::agent_files::list_files_for_omp(
        &session.path,
        None,
        &[],
        None,
        None,
        None,
    )
    .unwrap();
    let paths: Vec<&str> = after_archive
        .files
        .iter()
        .map(|f| f.path.as_str())
        .collect();
    assert_eq!(
        paths,
        vec![
            recent_csv.to_string_lossy().as_ref(),
            early_pdf.to_string_lossy().as_ref(),
            early_png.to_string_lossy().as_ref(),
        ],
        "archived files must remain in agent.files"
    );

    // Unchanged long history must not be re-read on subsequent calls.
    let reads_before = crate::agent_transcript::agent_files::transcript_read_count_for_test();
    let cached = crate::agent_transcript::agent_files::list_files_for_omp(
        &session.path,
        None,
        &[],
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        crate::agent_transcript::agent_files::transcript_read_count_for_test(),
        reads_before,
        "unchanged archived history must hit cache with zero transcript reads"
    );
    assert_eq!(cached, after_archive);

    // Paging reaches into archived files cleanly.
    let p1 = crate::agent_transcript::agent_files::list_files_for_omp(
        &session.path,
        None,
        &[],
        None,
        None,
        Some(2),
    )
    .unwrap();
    assert_eq!(p1.files.len(), 2);
    assert!(p1.before.is_some());
    let p2 = crate::agent_transcript::agent_files::list_files_for_omp(
        &session.path,
        None,
        &[],
        None,
        p1.before.as_deref(),
        Some(2),
    )
    .unwrap();
    assert_eq!(p2.files.len(), 1);
    assert_eq!(p2.files[0].path, early_png.to_string_lossy());
    assert!(p2.before.is_none());

    // The same files once the part is compressed.
    compress(&session.path, 1, 100);
    let compressed = crate::agent_transcript::agent_files::list_files_for_omp(
        &session.path,
        None,
        &[],
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(compressed.files, after_archive.files);

    let _ = std::fs::remove_dir_all(&dir);
}
